"""
BeeIA — Filtros da busca de ataques.

Um único modelo descreve o que dá para filtrar. Ele é usado em dois lugares:
  - nas rotas /api/attacks/search e /api/attacks/group (query string);
  - nas ferramentas do chat com IA (backend/chat.py), onde o JSON vem do
    modelo e precisa ser validado antes de virar SQL.

Os nomes dos campos não chegam ao SQL: database.py só aceita colunas de
listas fechadas, e os valores sempre vão como parâmetros.
"""

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

SORT_COLUMNS = Literal[
    "created_at", "confidence", "src_ip", "attack_type", "country", "honeypot",
    "login_attempts", "command_count", "connection_count", "unique_ports",
    "session_duration_s", "ip_sessions",
]

GROUP_COLUMNS = Literal["attack_type", "honeypot", "country", "src_ip", "protocol", "dia", "hora"]


class AttackFilters(BaseModel):
    q: Optional[str] = Field(None, max_length=100, description="Texto contido no IP, país ou cidade.")
    src_ip: Optional[str] = Field(None, max_length=64, description="IP de origem exato.")
    honeypot: Optional[Literal["cowrie", "dionaea"]] = None
    attack_type: Optional[list[str]] = Field(None, max_length=20, description="Um ou mais tipos de ataque.")
    country: Optional[list[str]] = Field(None, max_length=50, description="Um ou mais países, em inglês (ex.: China).")
    protocol: Optional[list[str]] = Field(None, max_length=20, description="Protocolo do Dionaea (ex.: smbd, mssqld).")
    since: Optional[datetime] = Field(None, description="Início do intervalo (ISO 8601).")
    until: Optional[datetime] = Field(None, description="Fim do intervalo (ISO 8601).")
    since_hours: Optional[int] = Field(None, ge=1, le=24 * 366, description="Só as últimas N horas.")
    min_confidence: Optional[float] = Field(None, ge=0, le=1)
    max_confidence: Optional[float] = Field(None, ge=0, le=1)
    min_ip_sessions: Optional[int] = Field(None, ge=1, description="IP com pelo menos N sessões no histórico.")
    max_ip_sessions: Optional[int] = Field(None, ge=1, description="IP com no máximo N sessões no histórico.")
    min_login_attempts: Optional[int] = Field(None, ge=0)
    min_command_count: Optional[int] = Field(None, ge=0)
    min_connection_count: Optional[int] = Field(None, ge=0)
    min_unique_ports: Optional[int] = Field(None, ge=0)
    min_duration_s: Optional[float] = Field(None, ge=0)
    max_duration_s: Optional[float] = Field(None, ge=0)
    login_success: Optional[bool] = None
    has_reverse_shell: Optional[bool] = None
    has_wget_curl: Optional[bool] = None
    has_recon_commands: Optional[bool] = None
    has_file_download: Optional[bool] = None
    blocked: Optional[bool] = None

    def to_db(self) -> dict:
        """Só os filtros preenchidos, com datas já em UTC no formato de `created_at`."""
        dados = self.model_dump(include=set(AttackFilters.model_fields), exclude_none=True)
        for campo in ("since", "until"):
            if campo in dados:
                dados[campo] = _utc_sqlite(dados[campo])
        for campo in ("attack_type", "country", "protocol"):
            valores = [v for v in dados.pop(campo, []) if v]
            if valores:
                dados[campo] = valores
        return dados


class SearchParams(AttackFilters):
    sort:   SORT_COLUMNS = "created_at"
    order:  Literal["asc", "desc"] = "desc"
    limit:  int = Field(50, ge=1, le=200)
    offset: int = Field(0, ge=0)


class GroupParams(AttackFilters):
    by:    GROUP_COLUMNS
    limit: int = Field(20, ge=1, le=100)


# Versões estritas para as ferramentas do chat: uma chave inventada pelo modelo
# vira erro devolvido a ele, em vez de ser ignorada em silêncio.
class ToolSearch(SearchParams):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(15, ge=1, le=25)


class ToolGroup(GroupParams):
    model_config = ConfigDict(extra="forbid")


def _utc_sqlite(valor: datetime) -> str:
    """`created_at` é gravado por datetime('now'): UTC, 'AAAA-MM-DD HH:MM:SS'."""
    if valor.tzinfo is not None:
        valor = valor.astimezone(timezone.utc)
    return valor.strftime("%Y-%m-%d %H:%M:%S")
