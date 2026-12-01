"""
Teste da busca com filtros (Central de ataques) e das ferramentas do chat.

O que precisa valer:
  - cada filtro recorta o que promete, e o total não depende da página;
  - "quantidade" (ip_sessions) conta o histórico inteiro do IP;
  - o agrupamento por dia sai em ordem cronológica e por hora traz as 24;
  - o JSON que o modelo manda às ferramentas é validado antes de virar SQL:
    chave inventada ou valor fora da faixa volta como erro para ele.

    python backend/tests/test_busca.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chat  # noqa: E402
import database  # noqa: E402
from filtros import AttackFilters, SearchParams  # noqa: E402

_n = 0


def sessao(ip, **campos):
    global _n
    _n += 1
    base = {"session_id": f"s{_n}", "src_ip": ip, "attack_type": "brute_force",
            "confidence": 0.9, "timestamp": "2026-11-20T12:00:00Z"}
    base.update(campos)
    return base


def filtros(**campos):
    return AttackFilters(**campos).to_db()


class TesteBusca(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._antes = database.DB_PATH
        database.DB_PATH = Path(self._tmp.name) / "teste.db"
        database.init()
        for _ in range(5):
            database.insert_attack(sessao("203.0.113.1", country="China", login_attempts=4))
        database.insert_attack(sessao("203.0.113.2", attack_type="recon", country="Brazil",
                                      command_count=7, has_recon_commands=1, confidence=0.6))
        database.insert_attack(sessao("198.51.100.9", honeypot="dionaea", attack_type="port_scan",
                                      protocol="smbd", connection_count=40, unique_ports=9))
        with database._db() as conn:
            conn.execute("UPDATE attacks SET created_at = '2026-11-01 10:00:00' WHERE src_ip = '198.51.100.9'")

    def tearDown(self):
        database.DB_PATH = self._antes
        self._tmp.cleanup()

    def busca(self, **campos):
        return database.search_attacks(filtros(**campos))

    def test_sem_filtro_traz_tudo_com_resumo(self):
        r = self.busca()
        self.assertEqual(r["total"], 7)
        self.assertEqual(r["unique_ips"], 3)
        self.assertEqual(r["por_tipo"], {"brute_force": 5, "recon": 1, "port_scan": 1})

    def test_total_nao_depende_da_pagina(self):
        r = database.search_attacks({}, limit=2, offset=0)
        self.assertEqual(r["total"], 7)
        self.assertEqual(len(r["items"]), 2)

    def test_filtros_simples_listas_e_flags(self):
        self.assertEqual(self.busca(honeypot="dionaea")["total"], 1)
        self.assertEqual(self.busca(attack_type=["recon", "port_scan"])["total"], 2)
        self.assertEqual(self.busca(country=["Brazil"])["total"], 1)
        self.assertEqual(self.busca(has_recon_commands=True)["total"], 1)
        self.assertEqual(self.busca(has_recon_commands=False)["total"], 6)
        self.assertEqual(self.busca(min_confidence=0.8)["total"], 6)
        self.assertEqual(self.busca(min_command_count=5)["total"], 1)
        self.assertEqual(self.busca(min_unique_ports=5, protocol=["smbd"])["total"], 1)
        self.assertEqual(self.busca(q="113.2")["total"], 1)

    def test_quantidade_de_sessoes_do_ip(self):
        r = self.busca(min_ip_sessions=3)
        self.assertEqual(r["total"], 5)
        self.assertEqual(r["unique_ips"], 1)
        self.assertTrue(all(s["ip_sessions"] == 5 for s in r["items"]))
        self.assertEqual(self.busca(max_ip_sessions=1)["total"], 2)

    def test_quantidade_conta_o_historico_mesmo_com_outro_filtro(self):
        # O IP tem 5 sessões; o filtro de país não muda isso.
        r = self.busca(country=["China"], min_ip_sessions=5)
        self.assertEqual(r["total"], 5)

    def test_quantidade_sai_certa_sem_o_join(self):
        # Sem filtro nem ordenação por ip_sessions, a contagem é feita só para
        # os IPs da página: tem de bater com o histórico inteiro, mesmo quando a
        # página traz uma única sessão do IP ou outro filtro recorta o resultado.
        uma = database.search_attacks({}, limit=1)["items"][0]
        self.assertEqual(uma["ip_sessions"], {"203.0.113.1": 5}.get(uma["src_ip"], 1))
        r = self.busca(country=["China"], min_confidence=0.85)
        self.assertEqual(r["total"], 5)
        self.assertTrue(all(s["ip_sessions"] == 5 for s in r["items"]))
        por_ip = {s["src_ip"]: s["ip_sessions"] for s in self.busca()["items"]}
        self.assertEqual(por_ip, {"203.0.113.1": 5, "203.0.113.2": 1, "198.51.100.9": 1})

    def test_intervalo_de_datas_em_utc(self):
        r = self.busca(since="2026-10-31T00:00:00Z", until="2026-11-02T00:00:00-03:00")
        self.assertEqual(r["total"], 1)
        self.assertEqual(r["items"][0]["src_ip"], "198.51.100.9")

    def test_ordenacao_por_quantidade(self):
        r = database.search_attacks({}, sort="ip_sessions", order="asc", limit=1)
        self.assertEqual(r["items"][0]["ip_sessions"], 1)

    def test_agrupa_por_pais_e_por_dia(self):
        por_pais = database.group_attacks({}, by="country")
        self.assertEqual(por_pais[0], {"valor": "China", "count": 5, "ips": 1})
        por_dia = database.group_attacks({}, by="dia")
        self.assertEqual([d["valor"] for d in por_dia], sorted(d["valor"] for d in por_dia))
        self.assertEqual(por_dia[0]["valor"], "2026-11-01")

    def test_dia_e_hora_em_horario_de_brasilia(self):
        # 01:30 UTC de 02/11 ainda é 22:30 de 01/11 em Brasília.
        database.insert_attack(sessao("192.0.2.77"))
        with database._db() as conn:
            conn.execute("UPDATE attacks SET created_at = '2026-11-02 01:30:00' WHERE src_ip = '192.0.2.77'")
        f = filtros(src_ip="192.0.2.77")
        self.assertEqual(database.group_attacks(f, by="dia")[0]["valor"], "2026-11-01")
        self.assertEqual(database.group_attacks(f, by="hora")[0]["valor"], "22")

    def test_opcoes_dos_filtros(self):
        op = database.get_filter_options()
        self.assertIn({"country": "China", "count": 5}, op["countries"])
        self.assertEqual(op["protocols"], [{"protocol": "smbd", "count": 1}])

    def test_parametros_da_tela_rejeitam_coluna_fora_da_lista(self):
        with self.assertRaises(Exception):
            SearchParams(sort="1; DROP TABLE attacks")


class TesteFerramentasDoChat(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._antes = database.DB_PATH
        database.DB_PATH = Path(self._tmp.name) / "teste.db"
        database.init()
        database.insert_attack(sessao("203.0.113.1", country="China"))

    def tearDown(self):
        database.DB_PATH = self._antes
        self._tmp.cleanup()

    def test_busca_valida_devolve_sessoes_enxutas(self):
        saida, erro = chat.executar_ferramenta("buscar_sessoes", {"country": ["China"]})
        self.assertFalse(erro)
        dados = json.loads(saida)
        self.assertEqual(dados["total"], 1)
        self.assertNotIn("latitude", dados["items"][0])

    def test_chave_inventada_volta_como_erro(self):
        saida, erro = chat.executar_ferramenta("buscar_sessoes", {"pais": "China"})
        self.assertTrue(erro)
        self.assertIn("parametros_invalidos", saida)

    def test_valor_fora_da_faixa_volta_como_erro(self):
        _, erro = chat.executar_ferramenta("buscar_sessoes", {"limit": 500})
        self.assertTrue(erro)
        _, erro = chat.executar_ferramenta("contar_por", {"by": "senha"})
        self.assertTrue(erro)

    def test_detalhe_ip_e_resumo(self):
        saida, erro = chat.executar_ferramenta("detalhe_ip", {"ip": "203.0.113.1"})
        self.assertFalse(erro)
        self.assertEqual(json.loads(saida)["resumo"]["total_sessoes"], 1)
        saida, erro = chat.executar_ferramenta("detalhe_ip", {"ip": "192.0.2.50"})
        self.assertFalse(erro)
        self.assertIn("Nenhum registro", saida)
        _, erro = chat.executar_ferramenta("detalhe_ip", {"ip": "1.1.1.1", "extra": 1})
        self.assertTrue(erro)
        saida, erro = chat.executar_ferramenta("resumo_geral", {})
        self.assertFalse(erro)
        self.assertEqual(json.loads(saida)["total_attacks"], 1)

    def test_horarios_saem_em_brasilia_para_o_modelo(self):
        # Cowrie grava com Z, Dionaea sem fuso, created_at no formato do SQLite: tudo é UTC.
        self.assertEqual(chat._brasilia("2026-11-26T20:02:00.338944Z"), "2026-11-26T17:02:00-03:00")
        self.assertEqual(chat._brasilia("2026-11-26T20:05:45.228633"), "2026-11-26T17:05:45-03:00")
        self.assertEqual(chat._brasilia("2026-11-26 01:00:00"), "2026-11-25T22:00:00-03:00")
        self.assertEqual(chat._brasilia("lixo"), "lixo")
        saida, _ = chat.executar_ferramenta("detalhe_ip", {"ip": "203.0.113.1"})
        self.assertTrue(json.loads(saida)["sessoes"][0]["timestamp"].endswith("-03:00"))

    def test_ferramenta_desconhecida(self):
        _, erro = chat.executar_ferramenta("apagar_tudo", {})
        self.assertTrue(erro)

    def test_schemas_das_ferramentas_sao_objetos_fechados(self):
        for tool in chat.TOOLS:
            self.assertEqual(tool["input_schema"]["type"], "object", tool["name"])
            self.assertFalse(tool["input_schema"].get("additionalProperties", True), tool["name"])


if __name__ == "__main__":
    unittest.main()
