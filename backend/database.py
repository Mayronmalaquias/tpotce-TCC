import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).parent.parent / "data" / "beeia.db"

# Colunas comportamentais são um superconjunto: cada honeypot preenche apenas
# o subconjunto relevante (Cowrie: login/comandos/shell; Dionaea: conexões/
# portas/payload). "honeypot" e "protocol" identificam a origem do evento.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS attacks (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT    UNIQUE NOT NULL,
    honeypot         TEXT    NOT NULL DEFAULT 'cowrie',
    src_ip           TEXT    NOT NULL,
    attack_type      TEXT    NOT NULL,
    confidence       REAL    NOT NULL,
    timestamp        TEXT    NOT NULL,
    login_attempts   INTEGER DEFAULT 0,
    login_success    INTEGER DEFAULT 0,
    command_count    INTEGER DEFAULT 0,
    session_duration_s REAL  DEFAULT 0,
    has_reverse_shell  INTEGER DEFAULT 0,
    has_wget_curl      INTEGER DEFAULT 0,
    has_recon_commands INTEGER DEFAULT 0,
    has_file_download  INTEGER DEFAULT 0,
    protocol           TEXT,
    connection_count   INTEGER DEFAULT 0,
    unique_ports        INTEGER DEFAULT 0,
    has_shellcode        INTEGER DEFAULT 0,
    country          TEXT,
    city             TEXT,
    latitude         REAL,
    longitude        REAL,
    blocked          INTEGER DEFAULT 0,
    created_at       TEXT    DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip           TEXT PRIMARY KEY,
    blocked_at   TEXT DEFAULT (datetime('now')),
    attack_count INTEGER DEFAULT 0,
    reason       TEXT
);

-- A busca com filtros (search_attacks) agrupa por IP e recorta por data.
CREATE INDEX IF NOT EXISTS idx_attacks_src_ip     ON attacks(src_ip);
CREATE INDEX IF NOT EXISTS idx_attacks_created_at ON attacks(created_at);
"""

# Agrupamentos da Central de ataques (resumo por tipo e opções dos filtros):
# com eles o SQLite lê só o índice, em vez de varrer a tabela inteira. Criados
# depois de _MIGRATIONS, porque `honeypot` e `protocol` podem ainda não existir
# num banco antigo quando _SCHEMA roda.
_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_attacks_attack_type ON attacks(attack_type);
CREATE INDEX IF NOT EXISTS idx_attacks_hp_type     ON attacks(honeypot, attack_type);
CREATE INDEX IF NOT EXISTS idx_attacks_country     ON attacks(country);
CREATE INDEX IF NOT EXISTS idx_attacks_protocol    ON attacks(protocol);
"""

# Colunas adicionadas após o schema original — aplicadas via ALTER TABLE em
# bancos já existentes (SQLite não suporta "ADD COLUMN IF NOT EXISTS").
_MIGRATIONS = {
    "honeypot":         "TEXT NOT NULL DEFAULT 'cowrie'",
    "protocol":         "TEXT",
    "connection_count": "INTEGER DEFAULT 0",
    "unique_ports":     "INTEGER DEFAULT 0",
    "has_shellcode":    "INTEGER DEFAULT 0",
}

_ATTACK_COLUMNS = [
    "session_id", "honeypot", "src_ip", "attack_type", "confidence", "timestamp",
    "login_attempts", "login_success", "command_count", "session_duration_s",
    "has_reverse_shell", "has_wget_curl", "has_recon_commands", "has_file_download",
    "protocol", "connection_count", "unique_ports", "has_shellcode",
    "country", "city", "latitude", "longitude", "blocked",
]

_ATTACK_DEFAULTS = {
    "honeypot": "cowrie",
    "login_attempts": 0, "login_success": 0, "command_count": 0, "session_duration_s": 0.0,
    "has_reverse_shell": 0, "has_wget_curl": 0, "has_recon_commands": 0, "has_file_download": 0,
    "protocol": None, "connection_count": 0, "unique_ports": 0, "has_shellcode": 0,
    "country": None, "city": None, "latitude": None, "longitude": None, "blocked": 0,
}


@contextmanager
def _db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init():
    with _db() as conn:
        conn.executescript(_SCHEMA)
        existing = {row[1] for row in conn.execute("PRAGMA table_info(attacks)").fetchall()}
        for col, ddl in _MIGRATIONS.items():
            if col not in existing:
                conn.execute(f"ALTER TABLE attacks ADD COLUMN {col} {ddl}")
        conn.executescript(_INDEXES)


def insert_attack(attack: dict) -> bool:
    row = {**_ATTACK_DEFAULTS, **attack}
    with _db() as conn:
        cur = conn.execute(f"""
            INSERT OR IGNORE INTO attacks ({", ".join(_ATTACK_COLUMNS)})
            VALUES ({", ".join(":" + c for c in _ATTACK_COLUMNS)})
        """, row)
        return cur.lastrowid is not None


def get_stats() -> dict:
    with _db() as conn:
        total    = conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
        uniq_ips = conn.execute("SELECT COUNT(DISTINCT src_ip) FROM attacks").fetchone()[0]
        blocked  = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
        last24h  = conn.execute(
            "SELECT COUNT(*) FROM attacks WHERE created_at >= datetime('now','-1 day')"
        ).fetchone()[0]
        type_rows = conn.execute(
            "SELECT attack_type, COUNT(*) FROM attacks GROUP BY attack_type"
        ).fetchall()
        type_counts = {r[0]: r[1] for r in type_rows}
        honeypot_rows = conn.execute(
            "SELECT honeypot, COUNT(*) FROM attacks GROUP BY honeypot"
        ).fetchall()
        honeypot_counts = {r[0]: r[1] for r in honeypot_rows}
        return {
            "total_attacks":      total,
            "unique_ips":         uniq_ips,
            "blocked_count":      blocked,
            "attacks_last_24h":   last24h,
            "attack_type_counts": type_counts,
            "honeypot_counts":    honeypot_counts,
            "top_attack_type":    max(type_counts, key=type_counts.get) if type_counts else "none",
        }


def get_attacks(
    limit: int = 50,
    offset: int = 0,
    attack_type: Optional[str] = None,
    honeypot: Optional[str] = None,
) -> list:
    with _db() as conn:
        where, params = [], []
        if attack_type:
            where.append("attack_type=?")
            params.append(attack_type)
        if honeypot:
            where.append("honeypot=?")
            params.append(honeypot)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        rows = conn.execute(
            f"SELECT * FROM attacks {clause} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        return [dict(r) for r in rows]


# ── busca com filtros (validados em backend/filtros.py) ──────────────────────
#
# `ip_sessions` é quantas sessões o IP tem no histórico inteiro, não só dentro
# do filtro: é o que permite pedir "IPs que voltaram mais de 50 vezes".

_FROM = "attacks a"
_FROM_COM_CONTAGEM = """attacks a JOIN (
    SELECT src_ip, COUNT(*) AS ip_sessions FROM attacks GROUP BY src_ip
) c ON c.src_ip = a.src_ip"""

_SIMPLE_FILTERS = {
    "src_ip":               "a.src_ip = ?",
    "honeypot":             "a.honeypot = ?",
    "since":                "a.created_at >= ?",
    "until":                "a.created_at <= ?",
    "min_confidence":       "a.confidence >= ?",
    "max_confidence":       "a.confidence <= ?",
    "min_ip_sessions":      "c.ip_sessions >= ?",
    "max_ip_sessions":      "c.ip_sessions <= ?",
    "min_login_attempts":   "a.login_attempts >= ?",
    "min_command_count":    "a.command_count >= ?",
    "min_connection_count": "a.connection_count >= ?",
    "min_unique_ports":     "a.unique_ports >= ?",
    "min_duration_s":       "a.session_duration_s >= ?",
    "max_duration_s":       "a.session_duration_s <= ?",
}
_LIST_FILTERS = {"attack_type": "a.attack_type", "country": "a.country", "protocol": "a.protocol"}
_FLAG_FILTERS = ("login_success", "has_reverse_shell", "has_wget_curl",
                 "has_recon_commands", "has_file_download", "blocked")

_SORT_SQL = {
    "created_at": "a.created_at", "confidence": "a.confidence", "src_ip": "a.src_ip",
    "attack_type": "a.attack_type", "country": "a.country", "honeypot": "a.honeypot",
    "login_attempts": "a.login_attempts", "command_count": "a.command_count",
    "connection_count": "a.connection_count", "unique_ports": "a.unique_ports",
    "session_duration_s": "a.session_duration_s", "ip_sessions": "c.ip_sessions",
}
# Dia e hora do dia em horário de Brasília: `created_at` é UTC, e o Brasil
# não tem horário de verão desde 2019, então o deslocamento é fixo.
_GROUP_SQL = {
    "attack_type": "a.attack_type", "honeypot": "a.honeypot", "country": "a.country",
    "src_ip": "a.src_ip", "protocol": "a.protocol",
    "dia": "date(a.created_at, '-3 hours')", "hora": "strftime('%H', a.created_at, '-3 hours')",
}


def _where(f: dict) -> tuple[str, list]:
    cond, params = [], []
    for nome, sql in _SIMPLE_FILTERS.items():
        if nome in f:
            cond.append(sql)
            params.append(f[nome])
    for nome, coluna in _LIST_FILTERS.items():
        if f.get(nome):
            cond.append(f"{coluna} IN ({', '.join('?' * len(f[nome]))})")
            params.extend(f[nome])
    for nome in _FLAG_FILTERS:
        if nome in f:
            cond.append(f"(a.{nome} > 0) = ?")
            params.append(int(bool(f[nome])))
    if "since_hours" in f:
        cond.append("a.created_at >= datetime('now', ?)")
        params.append(f"-{int(f['since_hours'])} hours")
    if f.get("q"):
        termo = f"%{f['q']}%"
        cond.append("(a.src_ip LIKE ? OR a.country LIKE ? OR a.city LIKE ?)")
        params.extend([termo] * 3)
    return (f"WHERE {' AND '.join(cond)}" if cond else ""), params


def _from(f: dict) -> str:
    """O JOIN com a contagem por IP só entra nas agregações quando o filtro pede."""
    return _FROM_COM_CONTAGEM if ("min_ip_sessions" in f or "max_ip_sessions" in f) else _FROM


def search_attacks(filters: dict, sort: str = "created_at", order: str = "desc",
                   limit: int = 50, offset: int = 0) -> dict:
    """Sessões que batem com os filtros, mais o total e o recorte por tipo."""
    where, params = _where(filters)
    coluna = _SORT_SQL[sort]
    direcao = "ASC" if order == "asc" else "DESC"
    # O JOIN com a contagem por IP agrupa a tabela inteira (~190 ms com 150 mil
    # sessões). Só é preciso quando o filtro ou a ordenação usam `ip_sessions`;
    # nos outros casos a página sai pelo índice e a contagem é feita só para os
    # IPs dela, pelo índice de src_ip.
    precisa_join = sort == "ip_sessions" or "min_ip_sessions" in filters or "max_ip_sessions" in filters
    with _db() as conn:
        resumo = conn.execute(
            f"SELECT COUNT(*), COUNT(DISTINCT a.src_ip) FROM {_from(filters)} {where}", params
        ).fetchone()
        por_tipo = conn.execute(
            f"SELECT a.attack_type, COUNT(*) FROM {_from(filters)} {where} "
            f"GROUP BY a.attack_type ORDER BY COUNT(*) DESC", params
        ).fetchall()
        if precisa_join:
            items = [dict(r) for r in conn.execute(
                f"SELECT a.*, c.ip_sessions FROM {_FROM_COM_CONTAGEM} {where} "
                f"ORDER BY {coluna} {direcao}, a.id {direcao} LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()]
        else:
            items = [dict(r) for r in conn.execute(
                f"SELECT a.* FROM {_FROM} {where} "
                f"ORDER BY {coluna} {direcao}, a.id {direcao} LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()]
            ips = sorted({s["src_ip"] for s in items})
            contagem = dict(conn.execute(
                f"SELECT src_ip, COUNT(*) FROM attacks WHERE src_ip IN ({', '.join('?' * len(ips))}) "
                f"GROUP BY src_ip", ips,
            ).fetchall()) if ips else {}
            for s in items:
                s["ip_sessions"] = contagem.get(s["src_ip"], 0)
    return {
        "total":      resumo[0],
        "unique_ips": resumo[1],
        "por_tipo":   {r[0]: r[1] for r in por_tipo},
        "items":      items,
    }


def group_attacks(filters: dict, by: str, limit: int = 20) -> list:
    """Contagem de sessões e de IPs por uma dimensão, dentro dos filtros."""
    expr = _GROUP_SQL[by]
    where, params = _where(filters)
    # Por dia: os N dias mais recentes, devolvidos em ordem cronológica.
    # Por hora do dia: sempre as 24, senão o LIMIT cortaria a noite.
    ordem = {"dia": "valor DESC", "hora": "valor ASC"}.get(by, "count DESC")
    if by == "hora":
        limit = 24
    with _db() as conn:
        rows = conn.execute(
            f"SELECT {expr} AS valor, COUNT(*) AS count, COUNT(DISTINCT a.src_ip) AS ips "
            f"FROM {_from(filters)} {where} GROUP BY valor ORDER BY {ordem} LIMIT ?",
            (*params, limit),
        ).fetchall()
    linhas = [dict(r) for r in rows]
    return linhas[::-1] if by == "dia" else linhas


def get_filter_options() -> dict:
    """Valores que existem no banco, para montar os seletores da tela."""
    with _db() as conn:
        tipos = conn.execute("""
            SELECT honeypot, attack_type, COUNT(*) AS count FROM attacks
            GROUP BY honeypot, attack_type ORDER BY count DESC
        """).fetchall()
        paises = conn.execute("""
            SELECT country, COUNT(*) AS count FROM attacks
            WHERE country IS NOT NULL AND country != ''
            GROUP BY country ORDER BY count DESC
        """).fetchall()
        protocolos = conn.execute("""
            SELECT protocol, COUNT(*) AS count FROM attacks
            WHERE protocol IS NOT NULL AND protocol != ''
            GROUP BY protocol ORDER BY count DESC
        """).fetchall()
    return {
        "attack_types": [dict(r) for r in tipos],
        "countries":    [dict(r) for r in paises],
        "protocols":    [dict(r) for r in protocolos],
    }


def get_attack(session_id: str) -> Optional[dict]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM attacks WHERE session_id = ?", (session_id,)).fetchone()
        return dict(row) if row else None


def get_chart_data(hours: int = 24) -> list:
    with _db() as conn:
        rows = conn.execute("""
            SELECT strftime('%Y-%m-%dT%H:00:00', created_at) AS hour,
                   attack_type, COUNT(*) AS count
            FROM   attacks
            WHERE  created_at >= datetime('now', :delta)
            GROUP  BY hour, attack_type
            ORDER  BY hour
        """, {"delta": f"-{hours} hours"}).fetchall()
        return [dict(r) for r in rows]


# Mapa de calor: categoria (linha) × janela de tempo (coluna), em horário de
# Brasília. Cada período tem o tamanho de janela que cabe numa tela: 24 colunas
# de 1 h, 28 de 6 h ou 30 de 1 dia.
HEATMAP_PERIODOS = {24: 1, 168: 6, 720: 24}   # horas do período -> horas por janela
_BRASILIA = timedelta(hours=-3)


def _janela(hora_local: datetime, passo: int) -> datetime:
    if passo == 24:
        return hora_local.replace(hour=0, minute=0, second=0, microsecond=0)
    return hora_local.replace(hour=hora_local.hour - hora_local.hour % passo,
                              minute=0, second=0, microsecond=0)


def get_heatmap(hours: int = 168, honeypot: Optional[str] = None) -> dict:
    passo = HEATMAP_PERIODOS[hours]
    agora_local = datetime.now(timezone.utc).replace(tzinfo=None) + _BRASILIA
    ultima = _janela(agora_local, passo)
    n = hours // passo
    janelas = [ultima - timedelta(hours=passo * i) for i in range(n - 1, -1, -1)]
    fmt = "%Y-%m-%d" if passo == 24 else "%Y-%m-%dT%H"
    chaves = [j.strftime(fmt) for j in janelas]
    inicio_utc = (janelas[0] - _BRASILIA).strftime("%Y-%m-%d %H:%M:%S")

    local = "datetime(created_at, '-3 hours')"
    if passo == 24:
        janela_sql = f"strftime('%Y-%m-%d', {local})"
    else:
        janela_sql = (f"strftime('%Y-%m-%dT', {local}) || "
                      f"printf('%02d', CAST(strftime('%H', {local}) AS INTEGER) / {passo} * {passo})")
    cond, params = ["created_at >= ?"], [inicio_utc]
    if honeypot:
        cond.append("honeypot = ?")
        params.append(honeypot)
    with _db() as conn:
        rows = conn.execute(f"""
            SELECT {janela_sql} AS janela, attack_type, COUNT(*) AS count
            FROM   attacks
            WHERE  {' AND '.join(cond)}
            GROUP  BY janela, attack_type
        """, params).fetchall()

    validas = set(chaves)
    celulas, por_tipo = {}, {}
    for r in rows:
        if r["janela"] not in validas or not r["attack_type"]:
            continue
        celulas.setdefault(r["attack_type"], {})[r["janela"]] = r["count"]
        por_tipo[r["attack_type"]] = por_tipo.get(r["attack_type"], 0) + r["count"]
    tipos = sorted(por_tipo, key=lambda t: -por_tipo[t])
    return {
        "hours": hours,
        "passo_horas": passo,
        "janelas": chaves,
        "tipos": [{"attack_type": t, "total": por_tipo[t],
                   "contagens": [celulas[t].get(k, 0) for k in chaves]} for t in tipos],
        "total": sum(por_tipo.values()),
        "maximo": max((c for t in celulas.values() for c in t.values()), default=0),
    }


def get_geo_data() -> list:
    with _db() as conn:
        rows = conn.execute("""
            SELECT src_ip, attack_type, honeypot, country, city, latitude, longitude,
                   COUNT(*) AS count, MAX(blocked) AS blocked
            FROM   attacks
            WHERE  latitude IS NOT NULL
            GROUP  BY src_ip
        """).fetchall()
        return [dict(r) for r in rows]


def get_top_ips(limit: int = 10) -> list:
    with _db() as conn:
        rows = conn.execute("""
            SELECT src_ip, COUNT(*) AS count, country,
                   GROUP_CONCAT(DISTINCT attack_type) AS attack_types,
                   MAX(blocked) AS blocked
            FROM   attacks
            GROUP  BY src_ip
            ORDER  BY count DESC
            LIMIT  ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_ip_detail(ip: str, limit: int = 200) -> dict:
    """Tudo o que um IP tentou: resumo, o que ele fez, e as sessoes uma a uma.

    O resumo sai de uma agregacao sobre todas as sessoes do IP, e nao das
    `limit` linhas devolvidas — senao um IP com centenas de sessoes teria
    contagens erradas na tela.
    """
    with _db() as conn:
        resumo = conn.execute("""
            SELECT COUNT(*)                       AS total_sessoes,
                   MIN(timestamp)                 AS primeira,
                   MAX(timestamp)                 AS ultima,
                   MAX(blocked)                   AS blocked,
                   COUNT(DISTINCT honeypot)       AS honeypots,
                   SUM(login_attempts)            AS login_attempts,
                   SUM(login_success)             AS login_success,
                   SUM(command_count)             AS command_count,
                   SUM(connection_count)          AS connection_count,
                   MAX(unique_ports)              AS unique_ports,
                   SUM(session_duration_s)        AS tempo_total_s,
                   MAX(has_reverse_shell)         AS has_reverse_shell,
                   MAX(has_wget_curl)             AS has_wget_curl,
                   MAX(has_recon_commands)        AS has_recon_commands,
                   MAX(has_file_download)         AS has_file_download,
                   MAX(has_shellcode)             AS has_shellcode,
                   MAX(country)                   AS country,
                   MAX(city)                      AS city
            FROM   attacks WHERE src_ip = ?
        """, (ip,)).fetchone()

        if not resumo or not resumo["total_sessoes"]:
            return {}

        por_tipo = conn.execute("""
            SELECT attack_type, COUNT(*) AS count, MAX(confidence) AS max_confidence
            FROM   attacks WHERE src_ip = ?
            GROUP  BY attack_type ORDER BY count DESC
        """, (ip,)).fetchall()

        por_honeypot = conn.execute("""
            SELECT honeypot, COUNT(*) AS count
            FROM   attacks WHERE src_ip = ?
            GROUP  BY honeypot ORDER BY count DESC
        """, (ip,)).fetchall()

        sessoes = conn.execute("""
            SELECT * FROM attacks WHERE src_ip = ?
            ORDER  BY created_at DESC LIMIT ?
        """, (ip, limit)).fetchall()

        return {
            "src_ip":       ip,
            "resumo":       dict(resumo),
            "por_tipo":     [dict(r) for r in por_tipo],
            "por_honeypot": [dict(r) for r in por_honeypot],
            "sessoes":      [dict(r) for r in sessoes],
            "sessoes_truncadas": resumo["total_sessoes"] > len(sessoes),
        }


def block_ip(ip: str, reason: str = "ML detection") -> None:
    with _db() as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM attacks WHERE src_ip=?", (ip,)
        ).fetchone()[0]
        conn.execute(
            "INSERT OR REPLACE INTO blocked_ips (ip, attack_count, reason) VALUES (?,?,?)",
            (ip, count, reason),
        )
        conn.execute("UPDATE attacks SET blocked=1 WHERE src_ip=?", (ip,))


def unblock_ip(ip: str) -> None:
    with _db() as conn:
        conn.execute("DELETE FROM blocked_ips WHERE ip=?", (ip,))
        conn.execute("UPDATE attacks SET blocked=0 WHERE src_ip=?", (ip,))


def get_blocked_ips() -> list:
    with _db() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM blocked_ips ORDER BY blocked_at DESC"
        ).fetchall()]


def is_blocked(ip: str) -> bool:
    with _db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM blocked_ips WHERE ip=?", (ip,)
        ).fetchone()[0] > 0


def get_report_data(hours: int = 24) -> dict:
    """Agrega estatísticas do banco para alimentar o módulo LLM (backend/llm.py)."""
    with _db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
        uniq_ips = conn.execute("SELECT COUNT(DISTINCT src_ip) FROM attacks").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
        attacks_period = conn.execute(
            "SELECT COUNT(*) FROM attacks WHERE created_at >= datetime('now', :delta)",
            {"delta": f"-{hours} hours"},
        ).fetchone()[0]

        type_rows = conn.execute(
            "SELECT attack_type, COUNT(*) FROM attacks GROUP BY attack_type ORDER BY COUNT(*) DESC"
        ).fetchall()
        type_counts = {r[0]: r[1] for r in type_rows}

        honeypot_rows = conn.execute(
            "SELECT honeypot, COUNT(*) FROM attacks GROUP BY honeypot ORDER BY COUNT(*) DESC"
        ).fetchall()
        honeypot_counts = {r[0]: r[1] for r in honeypot_rows}

        country_rows = conn.execute("""
            SELECT country, COUNT(*) AS c FROM attacks
            WHERE country IS NOT NULL AND country != ''
            GROUP BY country ORDER BY c DESC LIMIT 10
        """).fetchall()
        countries = {r[0]: r[1] for r in country_rows}

        avg_row = conn.execute("""
            SELECT AVG(login_attempts), AVG(command_count), AVG(session_duration_s),
                   AVG(has_reverse_shell) * 100, AVG(has_wget_curl) * 100,
                   AVG(has_recon_commands) * 100, AVG(has_file_download) * 100
            FROM attacks
        """).fetchone()

    return {
        "period_hours":             hours,
        "total_attacks":            total,
        "attacks_period":           attacks_period,
        "unique_ips":               uniq_ips,
        "blocked_count":            blocked,
        "attack_type_distribution": type_counts,
        "honeypot_counts":          honeypot_counts,
        "top_ips":                  get_top_ips(limit=5),
        "countries":                countries,
        "avg_features": {
            "avg_login_attempts":     avg_row[0] or 0,
            "avg_command_count":      avg_row[1] or 0,
            "avg_session_duration_s": avg_row[2] or 0,
            "reverse_shell_pct":      avg_row[3] or 0,
            "wget_curl_pct":          avg_row[4] or 0,
            "recon_pct":              avg_row[5] or 0,
            "file_download_pct":      avg_row[6] or 0,
        },
    }
