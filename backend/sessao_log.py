"""
BeeIA — Log bruto de uma sessão, para a tela de terminal do painel.

Reencontra no log do honeypot os eventos de uma sessão já gravada no banco,
com o mesmo critério do export da revisão (data_pipeline/exportar_evidencias_revisao.py):

  cowrie    pelo campo `session`, idêntico ao `session_id` do banco.
  dionaea   o log real não tem sessão: mesmo IP na janela
            [início, início + duração] gravada na sessão, com folga de 1 s.

Os logs atuais têm centenas de MB e crescem em ordem cronológica, então em vez
de varrer o arquivo inteiro a cada clique a leitura começa por uma busca binária
pelo horário da sessão e lê só a janela dela. Sessões anteriores ao primeiro
evento do arquivo atual são procuradas nos rotacionados (.gz), que são pequenos.
"""

import datetime as dt
import glob
import gzip
import json
import os
from pathlib import Path

_RAIZ = Path(__file__).parent.parent / "data"
COWRIE_LOG = Path(os.getenv("COWRIE_LOG_PATH") or _RAIZ / "cowrie" / "log" / "cowrie.json")
DIONAEA_LOG = Path(os.getenv("DIONAEA_LOG_PATH") or _RAIZ / "dionaea" / "log" / "dionaea.json")

MAX_EVENTOS = 400
FOLGA_DIONAEA_S = 1.0
# O Cowrie grava o connect alguns ms antes do `timestamp` da sessão e o closed
# depois da duração; a folga cobre isso e eventos atrasados de log.
FOLGA_COWRIE_S = 120.0
# Teto de leitura por consulta: uma sessão longa de flood não pode travar a rota.
MAX_BYTES_LIDOS = 64 * 1024 * 1024
_BLOCO_MINIMO = 64 * 1024

# Campos do Cowrie que dizem o que aconteceu (o resto é kex, uuid, sensor).
CAMPOS_COWRIE = ("username", "password", "input", "url", "outfile", "shasum", "version",
                 "dst_port", "src_port", "protocol", "duration", "arch", "size", "destfile",
                 "filename", "message")


def instante(marca) -> float:
    """ISO com ou sem Z/offset -> epoch UTC. O Dionaea grava sem fuso, em UTC."""
    valor = dt.datetime.fromisoformat(str(marca).strip().replace("Z", "+00:00"))
    if valor.tzinfo is None:
        valor = valor.replace(tzinfo=dt.timezone.utc)
    return valor.timestamp()


def _momento(linha: bytes):
    try:
        evento = json.loads(linha)
        return evento, instante(evento["timestamp"])
    except (ValueError, KeyError, TypeError):
        return None, None


def _primeiro_momento_apos(fluxo, posicao: int):
    """Horário da primeira linha completa a partir de `posicao`."""
    fluxo.seek(posicao)
    if posicao:
        fluxo.readline()   # a linha cortada ao meio
    for _ in range(50):
        linha = fluxo.readline()
        if not linha:
            return None
        _, momento = _momento(linha)
        if momento is not None:
            return momento
    return None


def _inicio_da_janela(fluxo, tamanho: int, alvo: float) -> int:
    """Busca binária: um offset antes do primeiro evento com horário >= alvo."""
    baixo, alto = 0, tamanho
    while alto - baixo > _BLOCO_MINIMO:
        meio = (baixo + alto) // 2
        momento = _primeiro_momento_apos(fluxo, meio)
        if momento is None or momento >= alvo:
            alto = meio
        else:
            baixo = meio
    return baixo


def _linhas_na_janela(caminho: Path, inicio: float, fim: float):
    """Eventos do arquivo atual com horário em [inicio, fim], lidos só nessa faixa."""
    lidos = 0
    with caminho.open("rb") as fluxo:
        tamanho = caminho.stat().st_size
        fluxo.seek(_inicio_da_janela(fluxo, tamanho, inicio))
        if fluxo.tell():
            fluxo.readline()
        for linha in fluxo:
            lidos += len(linha)
            evento, momento = _momento(linha)
            if momento is None:
                continue
            if momento > fim:
                return
            if momento >= inicio:
                yield evento
            if lidos > MAX_BYTES_LIDOS:
                yield {"_parcial": True}
                return


def _rotacionados(caminho: Path):
    for nome in sorted(glob.glob(f"{caminho}.*.gz"), reverse=True):
        with gzip.open(nome, "rb") as fluxo:
            for linha in fluxo:
                evento, momento = _momento(linha)
                if evento is not None:
                    yield evento, momento


def _primeiro_do_arquivo(caminho: Path):
    with caminho.open("rb") as fluxo:
        return _primeiro_momento_apos(fluxo, 0)


def _eventos(caminho: Path, inicio: float, fim: float):
    """Eventos em [inicio, fim] no log atual e, se a janela for anterior a ele, nos rotacionados."""
    primeiro = _primeiro_do_arquivo(caminho) if caminho.is_file() else None
    if primeiro is None or inicio < primeiro:
        for evento, momento in _rotacionados(caminho):
            if inicio <= momento <= fim:
                yield evento
    if primeiro is not None and fim >= primeiro:
        yield from _linhas_na_janela(caminho, inicio, fim)


def resume_cowrie(evento: dict) -> dict:
    item = {"t": evento.get("timestamp"), "ev": str(evento.get("eventid", "")).removeprefix("cowrie.")}
    for campo in CAMPOS_COWRIE:
        if evento.get(campo) not in (None, ""):
            item[campo] = evento[campo]
    return item


def resume_dionaea(evento: dict) -> dict:
    conexao = evento.get("connection") or {}
    item = {"t": evento.get("timestamp"), "protocolo": conexao.get("protocol"),
            "transporte": conexao.get("transport"), "tipo": conexao.get("type"),
            "porta": evento.get("dst_port"), "porta_origem": evento.get("src_port")}
    for chave, valor in evento.items():
        if chave not in ("connection", "timestamp", "dst_ip", "dst_port", "src_ip",
                         "src_port", "src_hostname"):
            item[chave] = valor
    return item


def log_da_sessao(ataque: dict) -> dict:
    """Eventos brutos da sessão `ataque` (uma linha da tabela attacks)."""
    honeypot = ataque.get("honeypot") or "cowrie"
    inicio = instante(ataque["timestamp"])
    fim = inicio + float(ataque.get("session_duration_s") or 0)
    saida = {"honeypot": honeypot, "eventos": [], "total": 0, "truncado": False, "parcial": False}

    if honeypot == "cowrie":
        caminho, sid = COWRIE_LOG, ataque["session_id"]
        janela = _eventos(caminho, inicio - FOLGA_COWRIE_S, fim + FOLGA_COWRIE_S)
        bate = lambda e: e.get("session") == sid
        resume = resume_cowrie
    else:
        caminho, ip = DIONAEA_LOG, ataque["src_ip"]
        janela = _eventos(caminho, inicio - FOLGA_DIONAEA_S, fim + FOLGA_DIONAEA_S)
        bate = lambda e: e.get("src_ip") == ip
        resume = resume_dionaea

    for evento in janela:
        if evento.get("_parcial"):
            saida["parcial"] = True
            break
        if not bate(evento):
            continue
        saida["total"] += 1
        if len(saida["eventos"]) < MAX_EVENTOS:
            saida["eventos"].append(resume(evento))
        if honeypot == "cowrie" and evento.get("eventid") == "cowrie.session.closed":
            break
    saida["truncado"] = saida["total"] > len(saida["eventos"])
    return saida
