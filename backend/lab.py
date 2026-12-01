"""
Laboratório: diagnóstico entre as duas VMs do BeeIA.

As duas VMs rodam este mesmo código. Cada uma aponta para a outra em
LAB_PEER_URL; quem clica em "executar" no painel dispara uma sonda contra a
outra, que responde com o IP que ela própria observou. As duas gravam a
execução com o mesmo run_id, então os dois painéis mostram a mesma execução.

    VM A (painel)  POST /api/lab/runs        → run_id
    VM A (worker)  GET  B/__lab/health        assinado com HMAC
    VM B           grava a sonda recebida, devolve IP observado (assinado)
    VM A           grava os eventos; o painel lê por SSE

Por que HMAC e não só TLS: sem domínio, o nginx usa certificado
autoassinado e a verificação TLS costuma ficar desligada (LAB_PEER_CA=off).
O segredo compartilhado assina a requisição E a resposta, então nem um
terceiro dispara sondas na VM, nem uma resposta forjada aparece no console.

O que o navegador pode pedir é só um preset do catálogo fixo abaixo. Destino,
caminho, cabeçalhos, volume e timeout vêm daqui e do .env, nunca da requisição.

Variáveis (.env):
  LAB_ENABLED=true             desligado por padrão
  LAB_SHARED_SECRET=...        igual nas duas VMs, mínimo 32 caracteres
  LAB_PEER_URL=https://IP:64298  a OUTRA VM
  LAB_PEER_CA=off|<arquivo.pem>  vazio = CAs do sistema (quando houver domínio)

Os dados ficam em data/lab.db, separados do beeia.db: sondas de laboratório
nunca entram na coleta real nem na amostra de avaliação.
"""

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
import sqlite3
import statistics
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal, Optional

import requests
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ratelimit import RateLimiter, client_ip

DB_PATH = Path(__file__).parent.parent / "data" / "lab.db"

PROBE_PATH = "/__lab/health"
PROBE_TIMEOUT_S = 3.0
LATENCY_PROBES = 5
LATENCY_INTERVAL_S = 0.2
CLOCK_SKEW_S = 30          # tolerância entre os relógios das duas VMs
MIN_SECRET_LEN = 32
SSE_HEARTBEAT_S = 15
SSE_MAX_S = 180
SSE_POLL_S = 0.25
FINAL = ("completed", "failed")


# ── configuração ──────────────────────────────────────────────────────────────

def enabled() -> bool:
    return os.getenv("LAB_ENABLED", "").strip().lower() in ("1", "true", "on", "yes")


def _secret() -> str:
    return os.getenv("LAB_SHARED_SECRET", "")


def _secret_ok() -> bool:
    return len(_secret()) >= MIN_SECRET_LEN


def _peer_url() -> str:
    return os.getenv("LAB_PEER_URL", "").strip().rstrip("/")


def _peer_verify():
    valor = os.getenv("LAB_PEER_CA", "").strip()
    if valor.lower() == "off":
        return False
    return valor or True


def config_status() -> dict:
    problemas = []
    if not enabled():
        problemas.append("LAB_ENABLED não está ligado no .env.")
    if not _secret_ok():
        problemas.append(f"LAB_SHARED_SECRET ausente ou com menos de {MIN_SECRET_LEN} caracteres.")
    if not _peer_url():
        problemas.append("LAB_PEER_URL não aponta para a outra VM.")
    return {"pronto": not problemas, "problemas": problemas, "destino": _peer_url() or None}


# ── catálogo ──────────────────────────────────────────────────────────────────

PRESETS = {
    "health": {
        "titulo": "Saúde do destino",
        "mede": "Uma requisição assinada ao endpoint de diagnóstico da outra VM.",
        "esperado": "HTTP 200, o IP público desta VM visto pelo destino e os IDs de correlação.",
        "rede": True,
    },
    "latency": {
        "titulo": "Latência",
        "mede": f"{LATENCY_PROBES} requisições seguidas, cronometradas aqui e no destino.",
        "esperado": "Tempo de ida e volta (mín/mediana/máx) e o tempo de processamento no destino.",
        "rede": True,
    },
    "demo-timeout": {
        "titulo": "Demonstração de timeout",
        "mede": "Nada na rede: reproduz localmente a sequência de um timeout.",
        "esperado": "As linhas de um timeout real, todas marcadas como synthetic.",
        "rede": False,
        "synthetic": True,
    },
}
ATTACK_DEMOS = {
    "demo-hydra": {
        "honeypot": "cowrie",
        "titulo": "Hydra · tentativas de login SSH",
        "mede": "Hydra automatiza tentativas de autenticação. Falhas de login em sequência ilustram um possível sinal de força bruta.",
        "esperado": "O log fictício do Cowrie mostra tentativas de login recusadas.",
    },
    "demo-metasploit": {
        "honeypot": "cowrie",
        "titulo": "Metasploit · tentativa de injeção de comando",
        "mede": "Metasploit reúne módulos de testes de segurança. Este cenário ilustra a tentativa de fazer um serviço interpretar dados recebidos como comandos.",
        "esperado": "O log fictício mostra uma entrada suspeita, conforme o cenário de injeção descrito no TCC1.",
    },
    "demo-brute-force": {
        "honeypot": "cowrie",
        "titulo": "Força bruta · Cowrie",
        "mede": "Demonstra como falhas repetidas de autenticação podem sinalizar adivinhação de senhas.",
        "esperado": "Alerta sintético de tentativas repetidas de login.",
    },
    "demo-port-scan": {
        "honeypot": "dionaea",
        "titulo": "Varredura de portas · Dionaea",
        "mede": "Demonstra como contatos com portas diferentes podem indicar descoberta de serviços.",
        "esperado": "Alerta sintético de atividade em múltiplas portas.",
    },
    "demo-command": {
        "honeypot": "cowrie",
        "titulo": "Comandos suspeitos · Cowrie",
        "mede": "Demonstra como uma sequência de comandos incomum pode indicar atividade suspeita em uma sessão.",
        "esperado": "Alerta sintético de atividade suspeita após o login.",
    },
}
PRESETS.update({key: {**demo, "rede": True, "synthetic": True}
                for key, demo in ATTACK_DEMOS.items()})
COMMANDS = {f"run {p}": p for p in PRESETS}
FREE_TEXT_SCENARIOS = {"cowrie": "demo-command", "dionaea": "demo-port-scan"}


class SimulationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    honeypot: Literal["cowrie", "dionaea"]
    text: Annotated[str, Field(min_length=1, max_length=512)]

    @field_validator("text")
    @classmethod
    def validate_text(cls, value: str) -> str:
        value = value.strip()
        if not value or any(not char.isprintable() and char not in "\n\r\t" for char in value):
            raise ValueError("Informe texto de demonstração válido.")
        return value


# ── armazenamento ─────────────────────────────────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    preset      TEXT NOT NULL,
    direction   TEXT NOT NULL,          -- outgoing: disparada aqui; incoming: recebida da outra VM
    status      TEXT NOT NULL,          -- queued | running | completed | failed
    peer        TEXT,
    operator_ip TEXT,
    created_at  TEXT NOT NULL,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS events (
    run_id TEXT    NOT NULL,
    seq    INTEGER NOT NULL,
    type   TEXT    NOT NULL,
    data   TEXT    NOT NULL,
    ts     TEXT    NOT NULL,
    PRIMARY KEY (run_id, seq)
);
"""

_lock = threading.Lock()


def _agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@contextmanager
def _conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init():
    with _lock, _conn() as c:
        c.executescript(_SCHEMA)
        # Execuções que estavam no meio quando o backend caiu não vão terminar.
        presas = [r["run_id"] for r in c.execute(
            "SELECT run_id FROM runs WHERE status IN ('queued','running')")]
    for run_id in presas:
        _finaliza(run_id, "failed", {"message": "backend reiniciado durante a execução"})


def _append(c, run_id: str, tipo: str, data: dict) -> int:
    seq = c.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE run_id = ?",
                    (run_id,)).fetchone()[0]
    c.execute("INSERT INTO events (run_id, seq, type, data, ts) VALUES (?,?,?,?,?)",
              (run_id, seq, tipo, json.dumps(data, ensure_ascii=False), _agora()))
    return seq


def append(run_id: str, tipo: str, data: Optional[dict] = None) -> int:
    with _lock, _conn() as c:
        return _append(c, run_id, tipo, data or {})


def _set_status(run_id: str, status: str):
    with _lock, _conn() as c:
        c.execute("UPDATE runs SET status = ? WHERE run_id = ?", (status, run_id))


def _finaliza(run_id: str, status: str, data: Optional[dict] = None):
    # Evento final e status na mesma transação: o SSE lê o status antes dos
    # eventos, então quando vê "final" todos os eventos já estão gravados.
    with _lock, _conn() as c:
        if status == "failed" and data and data.get("message"):
            _append(c, run_id, "error", data)
        _append(c, run_id, status, {} if status == "failed" else (data or {}))
        c.execute("UPDATE runs SET status = ?, finished_at = ? WHERE run_id = ?",
                  (status, _agora(), run_id))


def enqueue(preset: str, operator_ip: str) -> str:
    """Grava a execução como queued; recusa se já houver uma ativa (uma por vez)."""
    run_id = str(uuid.uuid4())
    with _lock, _conn() as c:
        ativa = c.execute("SELECT run_id FROM runs WHERE direction = 'outgoing' "
                          "AND status IN ('queued','running') LIMIT 1").fetchone()
        if ativa:
            raise HTTPException(409, f"Já existe uma execução em andamento ({ativa['run_id']}).")
        c.execute("INSERT INTO runs (run_id, preset, direction, status, peer, operator_ip, created_at) "
                  "VALUES (?,?,?,?,?,?,?)",
                  (run_id, preset, "outgoing", "queued",
                   _peer_url() if PRESETS[preset]["rede"] else None, operator_ip, _agora()))
        _append(c, run_id, "queued", {"preset": preset})
    return run_id


def get_run(run_id: str) -> Optional[dict]:
    with _conn() as c:
        r = c.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    return dict(r) if r else None


def list_runs(limit: int = 30) -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,))]


def events_after(run_id: str, after: int) -> list[dict]:
    with _conn() as c:
        return [{"seq": r["seq"], "type": r["type"], "data": json.loads(r["data"]), "ts": r["ts"]}
                for r in c.execute("SELECT seq, type, data, ts FROM events "
                                   "WHERE run_id = ? AND seq > ? ORDER BY seq", (run_id, after))]


# ── assinatura ────────────────────────────────────────────────────────────────

def _hmac(secret: str, msg: bytes) -> str:
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def request_signature(secret: str, run_id: str, probe: int, ts: int, scenario: str = "",
                      transcript: str = "") -> str:
    fields = ["req", "GET", PROBE_PATH, run_id, str(probe), str(ts)]
    if scenario:
        fields.append(scenario)
    if transcript:
        fields.append(transcript)
    return _hmac(secret, "\n".join(fields).encode())


def response_signature(secret: str, body: bytes) -> str:
    return _hmac(secret, b"resp\n" + body)


# Cada (run_id, sonda) só vale uma vez dentro da janela de relógio.
_vistos: dict[tuple[str, int], float] = {}
_vistos_lock = threading.Lock()


def _primeira_vez(run_id: str, probe: int) -> bool:
    agora = time.time()
    with _vistos_lock:
        for k in [k for k, exp in _vistos.items() if exp < agora]:
            del _vistos[k]
        if (run_id, probe) in _vistos:
            return False
        _vistos[(run_id, probe)] = agora + 2 * CLOCK_SKEW_S
        return True


# ── endpoint de diagnóstico (chamado pela OUTRA VM) ───────────────────────────
#
# Fica fora do api_router: quem chama é o worker da outra VM, que não tem a
# API key do painel — a autenticação aqui é a assinatura HMAC.

peer_router = APIRouter()
_peer_rate_limit = RateLimiter(max_calls=60, period_s=60)


def _registra_recebida(run_id: str, observation: dict):
    with _lock, _conn() as c:
        local = c.execute("SELECT direction FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if local is None:
            c.execute("INSERT INTO runs (run_id, preset, direction, status, peer, created_at, finished_at) "
                      "VALUES (?,?,?,?,?,?,?)",
                      (run_id, observation.get("scenario", "probe"), "incoming", "completed",
                       observation["observed_source_ip"], _agora(), _agora()))
        elif local["direction"] == "incoming":
            c.execute("UPDATE runs SET finished_at = ? WHERE run_id = ?", (_agora(), run_id))
        # direction == outgoing: LAB_PEER_URL aponta para esta mesma VM (teste
        # numa máquina só). A sonda entra na própria execução.
        _append(c, run_id, "probe_received", observation)
        scenario = observation.get("scenario")
        if scenario and (local is None or local["direction"] == "incoming"):
            _append(c, run_id, "attack_demo", {
                **observation, "source": "synthetic", "scenario": scenario,
                **ATTACK_DEMOS[scenario],
            })


@peer_router.get(PROBE_PATH, dependencies=[Depends(_peer_rate_limit)])
def lab_health(
    request: Request,
    x_lab_run_id: Annotated[str, Header(max_length=36)],
    x_lab_probe: Annotated[int, Header(ge=1, le=LATENCY_PROBES)],
    x_lab_timestamp: Annotated[int, Header()],
    x_lab_signature: Annotated[str, Header(max_length=64)],
    x_lab_scenario: Annotated[str, Header(max_length=32)] = "",
    x_lab_transcript: Annotated[str, Header(max_length=3000)] = "",
):
    started = time.perf_counter()
    if not (enabled() and _secret_ok()):
        raise HTTPException(404)
    try:
        run_id = str(uuid.UUID(x_lab_run_id))
    except ValueError:
        raise HTTPException(422, "X-Lab-Run-ID inválido.")
    if abs(time.time() - x_lab_timestamp) > CLOCK_SKEW_S:
        raise HTTPException(401, "Relógios das VMs fora de sincronia (mais de 30 s).")
    if x_lab_scenario and x_lab_scenario not in ATTACK_DEMOS:
        raise HTTPException(422, "Cenário fora do catálogo.")
    esperado = request_signature(_secret(), run_id, x_lab_probe, x_lab_timestamp,
                                 x_lab_scenario, x_lab_transcript)
    if not hmac.compare_digest(esperado, x_lab_signature):
        raise HTTPException(401, "Assinatura inválida — confira LAB_SHARED_SECRET nas duas VMs.")
    simulation = None
    if x_lab_transcript:
        try:
            decoded = base64.b64decode(x_lab_transcript, validate=True).decode("utf-8")
            simulation = SimulationInput.model_validate_json(decoded)
            if FREE_TEXT_SCENARIOS[simulation.honeypot] != x_lab_scenario:
                raise ValueError("Cenário divergente.")
        except (ValueError, binascii.Error):
            raise HTTPException(422, "Sessão de demonstração inválida.")
    if not _primeira_vez(run_id, x_lab_probe):
        raise HTTPException(409, "Sonda repetida.")

    observation = {
        "run_id": run_id,
        "probe": x_lab_probe,
        "request_id": str(uuid.uuid4()),
        "observed_source_ip": client_ip(request),
        "server_time": _agora(),
    }
    if x_lab_scenario:
        observation["scenario"] = x_lab_scenario
    _registra_recebida(run_id, {**observation, "simulation": simulation.model_dump()}
                       if simulation else observation)
    if simulation:
        observation["transcript_sha256"] = hashlib.sha256(x_lab_transcript.encode()).hexdigest()
    observation["server_ms"] = round((time.perf_counter() - started) * 1000, 2)
    print(f"[Lab] sonda recebida run={run_id} probe={x_lab_probe} "
          f"origem={observation['observed_source_ip']} request_id={observation['request_id']}")

    body = json.dumps(observation, separators=(",", ":")).encode()
    return Response(body, media_type="application/json",
                    headers={"X-Lab-Signature": response_signature(_secret(), body)})


# ── worker ────────────────────────────────────────────────────────────────────

class ProbeError(Exception):
    pass


def _peer_get(url: str, headers: dict) -> requests.Response:
    """Isolado para os testes trocarem a rede por uma chamada local."""
    return requests.get(url, headers=headers, timeout=PROBE_TIMEOUT_S,
                        allow_redirects=False, verify=_peer_verify())


def _probe(run_id: str, probe: int, total: int, scenario: str = "", transcript: str = "") -> dict:
    url = _peer_url() + PROBE_PATH
    ts = int(time.time())
    headers = {
        "X-Lab-Run-ID": run_id,
        "X-Lab-Probe": str(probe),
        "X-Lab-Timestamp": str(ts),
        "X-Lab-Signature": request_signature(_secret(), run_id, probe, ts, scenario, transcript),
    }
    if scenario:
        headers["X-Lab-Scenario"] = scenario
    if transcript:
        headers["X-Lab-Transcript"] = transcript
    append(run_id, "request_started", {"probe": probe, "total": total, "url": url, "source": "generator"})
    started = time.perf_counter()
    try:
        resp = _peer_get(url, headers)
    except requests.exceptions.Timeout:
        raise ProbeError(f"timeout: o destino não respondeu em {PROBE_TIMEOUT_S:g} s")
    except requests.exceptions.SSLError:
        raise ProbeError("falha de TLS — sem domínio, use LAB_PEER_CA=off (o HMAC continua protegendo)")
    except requests.exceptions.ConnectionError:
        raise ProbeError("sem conexão com o destino — confira LAB_PEER_URL e o grupo de segurança")
    rtt = round((time.perf_counter() - started) * 1000, 1)
    append(run_id, "response_received", {"probe": probe, "status": resp.status_code, "round_trip_ms": rtt})

    if resp.status_code != 200:
        try:
            detalhe = str(resp.json().get("detail", ""))[:200]
        except ValueError:
            detalhe = ""
        if resp.status_code == 404:
            detalhe = detalhe or "laboratório desligado na outra VM (LAB_ENABLED)"
        raise ProbeError(f"HTTP {resp.status_code}" + (f": {detalhe}" if detalhe else ""))

    assinatura = resp.headers.get("X-Lab-Signature", "")
    if not hmac.compare_digest(response_signature(_secret(), resp.content), assinatura):
        raise ProbeError("resposta sem assinatura válida — descartada")
    try:
        obs = json.loads(resp.content)
        if (obs.get("run_id") != run_id or obs.get("probe") != probe
                or obs.get("scenario", "") != scenario):
            raise ProbeError("resposta de outra execução — descartada")
        if transcript and obs.get("transcript_sha256") != hashlib.sha256(transcript.encode()).hexdigest():
            raise ProbeError("O destino não confirmou o texto da simulação.")
        observado = {
            "probe": probe,
            "observed_source_ip": str(obs["observed_source_ip"]),
            "request_id": str(obs["request_id"]),
            "server_ms": float(obs["server_ms"]),
            "server_time": str(obs["server_time"]),
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ProbeError("resposta fora do formato esperado")
    append(run_id, "destination_observed", observado)
    if scenario:
        append(run_id, "attack_demo", {
            **observado, "scenario": scenario, "source": "synthetic", **ATTACK_DEMOS[scenario],
        })
    return {"rtt": rtt, "server_ms": observado["server_ms"]}


def _demo_timeout(run_id: str):
    url = (_peer_url() or "https://destino") + PROBE_PATH
    append(run_id, "request_started", {"probe": 1, "total": 1, "url": url, "source": "synthetic"})
    for s in range(1, int(PROBE_TIMEOUT_S) + 1):
        time.sleep(1)
        append(run_id, "waiting", {"elapsed_s": s, "source": "synthetic"})
    _finaliza(run_id, "failed", {"message": f"timeout: o destino não respondeu em {PROBE_TIMEOUT_S:g} s",
                                 "source": "synthetic"})


def _executa(run_id: str, preset: str, transcript: str = ""):
    try:
        _set_status(run_id, "running")
        if preset == "demo-timeout":
            _demo_timeout(run_id)
            return
        total = LATENCY_PROBES if preset == "latency" else 1
        medidas = []
        for i in range(1, total + 1):
            if i > 1:
                time.sleep(LATENCY_INTERVAL_S)
            medidas.append(_probe(run_id, i, total, preset if preset in ATTACK_DEMOS else "", transcript))
        resumo = {}
        if preset == "latency":
            rtts = [m["rtt"] for m in medidas]
            resumo = {
                "round_trip_ms": {"min": min(rtts), "median": round(statistics.median(rtts), 1),
                                  "max": max(rtts)},
                "server_ms_median": round(statistics.median(m["server_ms"] for m in medidas), 2),
            }
        _finaliza(run_id, "completed", resumo)
    except ProbeError as e:
        _finaliza(run_id, "failed", {"message": str(e)})
    except Exception as e:  # nunca deixar a execução presa em running
        _finaliza(run_id, "failed", {"message": f"erro interno: {type(e).__name__}"})


def start_worker(run_id: str, preset: str, transcript: str = "") -> threading.Thread:
    t = threading.Thread(target=_executa, args=(run_id, preset, transcript), name=f"lab-{run_id[:8]}", daemon=True)
    t.start()
    return t


# ── API do painel (dentro do api_router: exige a API key) ─────────────────────

router = APIRouter(prefix="/api/lab")
_run_rate_limit = RateLimiter(max_calls=20, period_s=600)


def _exige_pronto():
    st = config_status()
    if not st["pronto"]:
        raise HTTPException(503, "Laboratório desabilitado: " + " ".join(st["problemas"]))


class RunInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    preset_id: Optional[Annotated[str, Field(max_length=32)]] = None
    command: Optional[Annotated[str, Field(max_length=32)]] = None


def resolve_preset(body: RunInput) -> str:
    if (body.preset_id is None) == (body.command is None):
        raise HTTPException(422, "Envie preset_id ou command, um dos dois.")
    preset = body.preset_id or COMMANDS.get(body.command.strip())
    if preset not in PRESETS:
        raise HTTPException(422, "Comando fora do catálogo. Use: " + ", ".join(COMMANDS))
    return preset


@router.get("/presets")
def presets():
    return {**config_status(), "comandos": list(COMMANDS),
            "presets": [{"id": k, "comando": f"run {k}", **v} for k, v in PRESETS.items()]}


@router.post("/runs", status_code=202, dependencies=[Depends(_run_rate_limit)])
def create_run(body: RunInput, request: Request):
    preset = resolve_preset(body)
    _exige_pronto()
    run_id = enqueue(preset, client_ip(request))
    start_worker(run_id, preset)
    return {"run_id": run_id, "preset": preset}


@router.get("/runs")
def runs(limit: int = Query(30, ge=1, le=100)):
    return list_runs(limit)


@router.post("/simulations", status_code=202, dependencies=[Depends(_run_rate_limit)])
def create_simulation(body: SimulationInput, request: Request):
    _exige_pronto()
    preset = FREE_TEXT_SCENARIOS[body.honeypot]
    transcript = base64.b64encode(body.model_dump_json().encode("utf-8")).decode("ascii")
    run_id = enqueue(preset, client_ip(request))
    start_worker(run_id, preset, transcript)
    return {"run_id": run_id, "preset": preset}


@router.get("/simulations")
def incoming_simulations():
    with _conn() as c:
        rows = c.execute(
            "SELECT e.run_id, e.ts, e.data FROM events e JOIN runs r USING (run_id) "
            "WHERE r.direction = 'incoming' AND e.type = 'attack_demo' "
            "ORDER BY e.ts DESC LIMIT 30"
        )
        return [{"run_id": row["run_id"], "ts": row["ts"], **json.loads(row["data"])}
                for row in rows]


def _sse(seq: int, tipo: str, data) -> str:
    return f"id: {seq}\nevent: {tipo}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


async def _stream(run_id: str, after: int):
    inicio = ultimo_envio = time.monotonic()
    while True:
        status = (get_run(run_id) or {}).get("status")
        for e in events_after(run_id, after):
            after = e["seq"]
            yield _sse(e["seq"], e["type"], {**e["data"], "ts": e["ts"]})
            ultimo_envio = time.monotonic()
        if status in FINAL:
            yield f"event: end\ndata: {json.dumps({'status': status})}\n\n"
            return
        agora = time.monotonic()
        if agora - inicio > SSE_MAX_S:
            yield f"event: end\ndata: {json.dumps({'status': status, 'motivo': 'tempo máximo do stream'})}\n\n"
            return
        if agora - ultimo_envio > SSE_HEARTBEAT_S:
            yield ": ping\n\n"
            ultimo_envio = agora
        await asyncio.sleep(SSE_POLL_S)


@router.get("/runs/{run_id}/events")
def run_events(
    run_id: uuid.UUID,
    last_event_id: Annotated[Optional[int], Header(ge=0)] = None,
    after: int = Query(0, ge=0),
):
    rid = str(run_id)
    if not get_run(rid):
        raise HTTPException(404, "Execução não encontrada.")
    inicio = last_event_id if last_event_id is not None else after
    return StreamingResponse(_stream(rid, inicio), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
