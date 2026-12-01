"""
BeeIA — Backend principal (FastAPI).

Endpoints REST:
  GET  /api/stats
  GET  /api/attacks          ?limit &offset &attack_type &honeypot
  GET  /api/attacks/search   filtros de backend/filtros.py + sort &order &limit &offset
  GET  /api/attacks/group    filtros + by &limit (contagem por dimensão)
  GET  /api/attacks/filters  valores existentes para os seletores da tela
  GET  /api/attacks/{session_id}/log  eventos brutos da sessão no log do honeypot
  GET  /api/attacks/chart    ?hours
  GET  /api/attacks/top-ips  ?limit
  GET  /api/geo
  GET  /api/blocked
  GET  /api/report          ?hours (relatório em linguagem natural via LLM)
  POST /api/chat            pergunta à IA, resposta em streaming NDJSON (ver chat.py)
  POST /api/block/{ip}
  DEL  /api/block/{ip}
  GET  /api/rotulagem/sessoes | /api/rotulagem/progresso | /api/rotulagem/{revisor}
  PUT  /api/rotulagem/{revisor}/{session_id}   (revisao cega, ver rotulagem.py)
  GET  /api/lab/presets | /api/lab/runs | /api/lab/runs/{run_id}/events (SSE)
  POST /api/lab/runs        dispara um preset contra a outra VM (ver lab.py)
  GET  /__lab/health        sonda vinda da outra VM, autenticada por HMAC

WebSocket:
  WS /ws  → emite { type: "new_attack"|"stats", data: {...} }

Segurança (ver backend/auth.py, backend/ratelimit.py e
md-usotcc/proteger-dashboard.md antes de expor publicamente):
  - Todas as rotas acima e o /ws exigem o header `X-API-Key` (ou ?api_key=
    no WS) quando BEEIA_API_KEY está definida no .env. Sem a variável, a API
    fica sem autenticação (modo dev local).
  - CORS restrito às origens em CORS_ORIGINS (.env), não mais "*".
  - Rate limit por IP: global + limite mais estrito em /api/report (custa
    chamada de API paga).
  - Este backend não deve ser exposto diretamente à internet — coloque atrás
    de um proxy reverso autenticado (ver docker/nginx/dist/conf/beeia.conf).

Iniciar:
  uvicorn main:app --reload --host 0.0.0.0 --port 8000
"""

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

import chat
import database
import firewall
import geo
import lab
import llm
import rotulagem
import sessao_log
from filtros import GroupParams, SearchParams
from auth import (auth_enabled, configured_key, login_enabled, require_api_key,
                  verify_login, ws_key_is_valid)
from classifier import classifier as cowrie_classifier
from dionaea_classifier import classifier as dionaea_classifier
from log_watcher import LogWatcher
from ratelimit import RateLimiter

# ── WebSocket manager ─────────────────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self._clients: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self._clients.append(ws)

    def disconnect(self, ws: WebSocket):
        self._clients.discard(ws) if hasattr(self._clients, "discard") else None
        try:
            self._clients.remove(ws)
        except ValueError:
            pass

    async def broadcast(self, payload: dict):
        dead = []
        for ws in list(self._clients):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()
_event_loop: Optional[asyncio.AbstractEventLoop] = None

# ── callback do LogWatcher (thread de background) ─────────────────────────────

AUTO_BLOCK_THRESHOLD = float(os.getenv("AUTO_BLOCK_THRESHOLD", "0.95"))


def _finalize_attack(attack: dict, confidence: float):
    """Persiste, transmite via WebSocket e aciona auto-bloqueio — comum a
    qualquer honeypot (Cowrie ou Dionaea) após a classificação de uma sessão."""
    database.insert_attack(attack)
    src_ip = attack["src_ip"]
    print(f"[Attack] {src_ip:<18} {attack['attack_type']:<22} "
          f"conf={confidence:.0%}  [{attack['honeypot']}]")

    if _event_loop and not _event_loop.is_closed():
        asyncio.run_coroutine_threadsafe(
            ws_manager.broadcast({"type": "new_attack", "data": attack}),
            _event_loop,
        )

    if confidence >= AUTO_BLOCK_THRESHOLD and src_ip not in ("unknown", "127.0.0.1"):
        ok, msg = firewall.block_ip(src_ip)
        if ok:
            database.block_ip(src_ip, reason=f"Auto ({attack['honeypot']}): {attack['attack_type']}")
            print(f"[Firewall] Bloqueado {src_ip} — {msg}")
            if _event_loop and not _event_loop.is_closed():
                asyncio.run_coroutine_threadsafe(
                    ws_manager.broadcast({"type": "ip_blocked", "data": {"ip": src_ip}}),
                    _event_loop,
                )


def _on_session(session_id: str, events: list):
    """Callback do LogWatcher do Cowrie — sessão SSH/Telnet encerrada."""
    connect_ev = next((e for e in events if e["eventid"] == "cowrie.session.connect"), None)
    src_ip     = connect_ev.get("src_ip", "unknown") if connect_ev else "unknown"
    timestamp  = connect_ev.get("timestamp", "")    if connect_ev else ""

    result = cowrie_classifier.predict(events)
    if not result:
        return

    feat     = result["features"]
    location = geo.get_location(src_ip) or {}

    attack = {
        "session_id":          session_id,
        "honeypot":            "cowrie",
        "src_ip":              src_ip,
        "attack_type":         result["attack_type"],
        "confidence":          result["confidence"],
        "timestamp":           timestamp,
        "login_attempts":      feat["login_attempt_count"],
        "login_success":       feat["login_success"],
        "command_count":       feat["command_count"],
        "session_duration_s":  feat["session_duration_s"],
        "has_reverse_shell":   feat["has_reverse_shell"],
        "has_wget_curl":       feat["has_wget_curl"],
        "has_recon_commands":  feat["has_recon_commands"],
        "has_file_download":   feat["has_file_download"],
        "country":             location.get("country"),
        "city":                location.get("city"),
        "latitude":            location.get("latitude"),
        "longitude":           location.get("longitude"),
        "blocked":             0,
    }

    _finalize_attack(attack, result["confidence"])


def _on_dionaea_session(session_id: str, events: list):
    """Callback do LogWatcher do Dionaea — janela de conexoes de um IP encerrada.

    `session_id` aqui e o IP de origem: o log real do Dionaea nao tem campo
    `session`, entao o agrupamento e sintetizado pelo watcher e fechado por
    inatividade. Como o mesmo IP volta a atacar depois, o identificador
    persistido combina IP e horario para nao colidir entre janelas.
    """
    first     = events[0]
    src_ip    = first.get("src_ip", session_id)
    timestamp = first.get("timestamp", "")

    result = dionaea_classifier.predict(events)
    if not result:
        return

    feat     = result["features"]
    location = geo.get_location(src_ip) or {}

    attack = {
        "session_id":          f"{src_ip}-{timestamp}" if timestamp else session_id,
        "honeypot":            "dionaea",
        "src_ip":              src_ip,
        "attack_type":         result["attack_type"],
        "confidence":          result["confidence"],
        "timestamp":           timestamp,
        "protocol":            feat.get("protocol"),
        "connection_count":    feat["connection_count"],
        "unique_ports":        feat["unique_ports"],
        "has_shellcode":       0,   # emu_profiles vazia em captura real
        "has_file_download":   0,   # registrado so no dionaea.sqlite
        "session_duration_s":  feat["session_duration_s"],
        "login_attempts":      feat["login_attempt_count"],
        "country":             location.get("country"),
        "city":                location.get("city"),
        "latitude":            location.get("latitude"),
        "longitude":           location.get("longitude"),
        "blocked":             0,
    }

    _finalize_attack(attack, result["confidence"])


# ── lifecycle ─────────────────────────────────────────────────────────────────

cowrie_watcher = LogWatcher(
    on_session=_on_session,
    log_path=os.getenv("COWRIE_LOG_PATH"),
)
# O log real do Dionaea nao tem campo `session` nem evento de encerramento:
# sao conexoes soltas. A sessao e sintetizada por IP de origem e fechada apos
# DIONAEA_SESSION_TIMEOUT_S sem novos eventos daquele IP — mesmo criterio usado
# na analise offline (data_pipeline/extract_dionaea_real.py).
DIONAEA_SESSION_TIMEOUT_S = float(os.getenv("DIONAEA_SESSION_TIMEOUT_S", "300"))

dionaea_watcher = LogWatcher(
    on_session=_on_dionaea_session,
    log_path=os.getenv("DIONAEA_LOG_PATH"),
    default_log=Path(__file__).parent.parent / "data" / "dionaea" / "log" / "dionaea.json",
    label="DionaeaWatcher",
    thread_name="dionaea-watcher",
    session_key=lambda ev: ev.get("src_ip"),
    session_timeout_s=DIONAEA_SESSION_TIMEOUT_S,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _event_loop
    _event_loop = asyncio.get_event_loop()

    database.init()
    lab.init()
    cowrie_classifier.load()
    try:
        dionaea_classifier.load()
        dionaea_watcher.start()
    except FileNotFoundError as e:
        print(f"[BeeIA] Dionaea desabilitado: {e}")
    cowrie_watcher.start()
    print("[BeeIA] Backend pronto.")

    yield

    cowrie_watcher.stop()
    dionaea_watcher.stop()
    print("[BeeIA] Backend encerrado.")


# ── app ───────────────────────────────────────────────────────────────────────

# Com BEEIA_API_KEY configurada, desliga a documentação automática (/docs,
# /redoc, /openapi.json) para não expor o formato da API sem necessidade.
_docs_kwargs = {"docs_url": None, "redoc_url": None, "openapi_url": None} if auth_enabled() else {}

app = FastAPI(
    title="BeeIA API",
    version="1.0.0",
    lifespan=lifespan,
    **_docs_kwargs,
)

CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

if not auth_enabled():
    print("[BeeIA] AVISO: BEEIA_API_KEY nao configurada — API rodando sem autenticacao (modo dev local).")

# `require_api_key`/`_global_rate_limit` só fazem sentido para requisições
# HTTP normais — um APIRouter dedicado evita que sejam avaliadas também para
# a rota WebSocket (que usa checagem própria, ver ws_key_is_valid).
_global_rate_limit = RateLimiter(max_calls=60, period_s=60)   # 60 req/min por IP em qualquer rota
# Limite adicional (mais estrito) só para /api/report, que dispara uma
# chamada paga à API da Anthropic — soma-se ao _global_rate_limit acima.
_report_rate_limit = RateLimiter(max_calls=5, period_s=600)   # 5 a cada 10 min por IP
# O chat também é pago, mas é conversa: o limite precisa caber num uso normal.
_chat_rate_limit = RateLimiter(max_calls=30, period_s=600)    # 30 perguntas a cada 10 min por IP

api_router = APIRouter(dependencies=[Depends(require_api_key), Depends(_global_rate_limit)])

# ── login ─────────────────────────────────────────────────────────────────────
#
# Fica FORA do api_router de proposito: e a unica rota que precisa responder a
# quem ainda nao tem a chave. O limite e por IP e bem mais apertado que o
# global — junto com o custo do PBKDF2, e o que torna a forca bruta cara.
_login_rate_limit = RateLimiter(max_calls=5, period_s=300)   # 5 tentativas a cada 5 min por IP


class LoginRequest(BaseModel):
    username: str = Field(max_length=200)
    password: str = Field(max_length=1024)


@app.post("/api/login", dependencies=[Depends(_login_rate_limit)])
def login(body: LoginRequest):
    if not login_enabled():
        raise HTTPException(
            status_code=503,
            detail="Login por usuario e senha nao esta configurado no servidor.",
        )
    if not verify_login(body.username, body.password):
        # Mesma mensagem para usuario inexistente e senha errada.
        raise HTTPException(status_code=401, detail="Usuario ou senha invalidos.")
    return {"key": configured_key()}


# ── rotas ─────────────────────────────────────────────────────────────────────

@api_router.get("/api/stats")
def stats():
    return database.get_stats()


@api_router.get("/api/attacks")
def attacks(
    limit:       int            = Query(50,   ge=1, le=200),
    offset:      int            = Query(0,    ge=0),
    attack_type: Optional[str]  = Query(None),
    honeypot:    Optional[str]  = Query(None, description="cowrie | dionaea"),
):
    return database.get_attacks(limit=limit, offset=offset, attack_type=attack_type, honeypot=honeypot)


@api_router.get("/api/attacks/search")
def attacks_search(p: Annotated[SearchParams, Query()]):
    """Busca com filtros para a Central de ataques: total, recorte por tipo e a página pedida."""
    return database.search_attacks(p.to_db(), sort=p.sort, order=p.order, limit=p.limit, offset=p.offset)


@api_router.get("/api/attacks/group")
def attacks_group(p: Annotated[GroupParams, Query()]):
    return database.group_attacks(p.to_db(), by=p.by, limit=p.limit)


@api_router.get("/api/attacks/filters")
def attacks_filters():
    return database.get_filter_options()


@api_router.get("/api/attacks/{session_id}/log")
def attack_log(session_id: str):
    """O que o honeypot registrou na sessão: logins, comandos, conexões (ver sessao_log.py)."""
    ataque = database.get_attack(session_id)
    if not ataque:
        raise HTTPException(status_code=404, detail="Sessão não encontrada.")
    try:
        log = sessao_log.log_da_sessao(ataque)
    except (OSError, ValueError) as e:
        raise HTTPException(status_code=503, detail=f"Não foi possível ler o log do honeypot: {e}")
    return {"sessao": ataque, **log}


@api_router.get("/api/attacks/chart")
def chart(hours: int = Query(24, ge=1, le=168)):
    return database.get_chart_data(hours=hours)


@api_router.get("/api/attacks/heatmap")
def heatmap(
    hours:    int                                    = Query(168),
    honeypot: Optional[Literal["cowrie", "dionaea"]] = Query(None),
):
    """Mapa de calor: sessões por categoria e janela de tempo (horário de Brasília)."""
    if hours not in database.HEATMAP_PERIODOS:
        raise HTTPException(status_code=422, detail="Use hours = 24, 168 ou 720.")
    return database.get_heatmap(hours=hours, honeypot=honeypot)


@api_router.get("/api/attacks/top-ips")
def top_ips(limit: int = Query(10, ge=1, le=50)):
    return database.get_top_ips(limit=limit)


@api_router.get("/api/ip/{ip}")
def ip_detail(ip: str, limit: int = Query(200, ge=1, le=1000)):
    """Tudo o que um IP tentou: resumo, tipos de ataque e sessoes uma a uma."""
    detail = database.get_ip_detail(ip, limit=limit)
    if not detail:
        raise HTTPException(status_code=404, detail="Nenhum registro para este IP.")
    return detail


@api_router.get("/api/geo")
def geo_data():
    return database.get_geo_data()


@api_router.get("/api/blocked")
def blocked():
    return database.get_blocked_ips()


@api_router.get("/api/report", dependencies=[Depends(_report_rate_limit)])
def report(hours: int = Query(24, ge=1, le=168)):
    data = database.get_report_data(hours=hours)
    try:
        text = llm.generate_report(data)
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Erro ao gerar relatório: {e}")
    return {"report": text, "data": data}


class ChatMessage(BaseModel):
    role:    Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=40)


@api_router.post("/api/chat", dependencies=[Depends(_chat_rate_limit)])
def chat_endpoint(body: ChatRequest):
    if body.messages[0].role != "user" or body.messages[-1].role != "user":
        raise HTTPException(status_code=422, detail="A conversa precisa começar e terminar com uma pergunta.")
    if not chat.disponivel():
        raise HTTPException(status_code=503, detail="ANTHROPIC_API_KEY não configurada no servidor.")
    historico = [m.model_dump() for m in body.messages]
    # X-Accel-Buffering: sem isto o nginx segura a resposta inteira e o
    # streaming vira uma espera muda até o fim.
    return StreamingResponse(chat.responder(historico), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@api_router.post("/api/block/{ip}")
def block(ip: str):
    ok, msg = firewall.block_ip(ip)
    if ok:
        database.block_ip(ip, reason="Manual")
    return {"success": ok, "message": msg}


@api_router.delete("/api/block/{ip}")
def unblock(ip: str):
    ok, msg = firewall.unblock_ip(ip)
    if ok:
        database.unblock_ip(ip)
    return {"success": ok, "message": msg}


# ── rotulagem cega (ver backend/rotulagem.py) ────────────────────────────────

class RotuloRequest(BaseModel):
    rotulo:         Optional[str] = Field(None, max_length=40)
    comportamentos: Optional[list[str]] = Field(None, max_length=10)
    observacao:     Optional[str] = Field(None, max_length=rotulagem.MAX_OBSERVACAO)


def _rotulagem(funcao, *args):
    try:
        return funcao(*args)
    except rotulagem.RotulagemIndisponivel as e:
        raise HTTPException(status_code=503, detail=str(e))
    except rotulagem.RotuloInvalido as e:
        raise HTTPException(status_code=422, detail=str(e))


@api_router.get("/api/rotulagem/sessoes")
def rotulagem_sessoes():
    return {"sessoes": _rotulagem(rotulagem.sessoes)}


@api_router.get("/api/rotulagem/progresso")
def rotulagem_progresso():
    return _rotulagem(rotulagem.progresso)


@api_router.get("/api/rotulagem/{revisor}")
def rotulagem_do_revisor(revisor: str):
    return _rotulagem(rotulagem.rotulos_de, revisor)


@api_router.put("/api/rotulagem/{revisor}/{session_id}")
def rotulagem_marca(revisor: str, session_id: str, body: RotuloRequest):
    return _rotulagem(rotulagem.marca, revisor, session_id, body.rotulo, body.observacao,
                      body.comportamentos)


api_router.include_router(lab.router)
app.include_router(api_router)
# Fora do api_router: a outra VM nao tem a API key, autentica por HMAC.
app.include_router(lab.peer_router)

# ── WebSocket (fora do api_router — usa checagem própria, ver ws_key_is_valid) ─

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    if not ws_key_is_valid(ws):
        await ws.close(code=1008)  # policy violation
        return

    await ws_manager.connect(ws)
    # Envia snapshot de stats ao conectar
    await ws.send_json({"type": "stats", "data": database.get_stats()})
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
