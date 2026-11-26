"""
Teste da leitura do log bruto de uma sessão (tela de terminal do painel).

O que precisa valer:
  - a busca binária pelo horário acha a sessão no meio de um log grande, sem
    pegar eventos de outra sessão nem de fora da janela;
  - Cowrie casa pelo `session`; Dionaea pelo IP dentro de [início, início + duração];
  - sessão anterior ao log atual é encontrada nos rotacionados (.gz);
  - o horário do Dionaea, gravado sem fuso, é lido como UTC.

    python backend/tests/test_sessao_log.py
"""
import datetime as dt
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import sessao_log  # noqa: E402

T0 = dt.datetime(2026, 11, 20, tzinfo=dt.timezone.utc)


def iso(segundos, z=True):
    marca = (T0 + dt.timedelta(seconds=segundos)).isoformat().replace("+00:00", "")
    return marca + ("Z" if z else "")


def cowrie(sid, segundos, eventid, **campos):
    return {"eventid": f"cowrie.{eventid}", "session": sid, "src_ip": "203.0.113.5",
            "timestamp": iso(segundos), "sensor": "x", **campos}


class TesteLogDaSessao(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self._antes = (sessao_log.COWRIE_LOG, sessao_log.DIONAEA_LOG)
        sessao_log.COWRIE_LOG = base / "cowrie.json"
        sessao_log.DIONAEA_LOG = base / "dionaea.json"

        # ~20 mil eventos de ruído, um a cada 10 s, com a sessão alvo no meio.
        linhas = []
        for i in range(20000):
            linhas.append(cowrie(f"ruido{i}", i * 10, "session.connect"))
            if i == 9000:
                s = i * 10 + 1
                linhas += [
                    cowrie("alvo", s, "session.connect", dst_port=22, protocol="ssh"),
                    cowrie("alvo", s + 1, "login.failed", username="root", password="123456"),
                    cowrie("alvo", s + 2, "login.success", username="root", password="admin"),
                    cowrie("alvo", s + 3, "command.input", input="uname -a"),
                    cowrie("alvo", s + 4, "session.closed", duration=4.0),
                ]
        sessao_log.COWRIE_LOG.write_text("\n".join(json.dumps(l) for l in linhas) + "\n")

        # Rotacionado mais antigo que o log atual.
        with gzip.open(f"{sessao_log.COWRIE_LOG}.1.gz", "wt") as fluxo:
            fluxo.write(json.dumps(cowrie("antiga", -3600, "session.connect")) + "\n")
            fluxo.write(json.dumps(cowrie("antiga", -3590, "command.input", input="ls")) + "\n")

        dionaea = []
        for i in range(5000):
            ip = "198.51.100.7" if 2000 <= i < 2005 else f"192.0.2.{i % 200}"
            dionaea.append({"connection": {"protocol": "smbd", "transport": "tcp", "type": "accept"},
                            "dst_ip": "172.19.0.2", "dst_port": 445, "src_ip": ip, "src_port": 40000 + i,
                            "timestamp": iso(i * 2, z=False)})
        sessao_log.DIONAEA_LOG.write_text("\n".join(json.dumps(l) for l in dionaea) + "\n")

    def tearDown(self):
        sessao_log.COWRIE_LOG, sessao_log.DIONAEA_LOG = self._antes
        self._tmp.cleanup()

    def test_cowrie_acha_a_sessao_no_meio_do_log(self):
        ataque = {"honeypot": "cowrie", "session_id": "alvo", "src_ip": "203.0.113.5",
                  "timestamp": iso(90001), "session_duration_s": 4.0}
        log = sessao_log.log_da_sessao(ataque)
        self.assertEqual([e["ev"] for e in log["eventos"]],
                         ["session.connect", "login.failed", "login.success", "command.input", "session.closed"])
        self.assertEqual(log["eventos"][3]["input"], "uname -a")
        self.assertNotIn("sensor", log["eventos"][0])
        self.assertFalse(log["truncado"])

    def test_cowrie_sessao_antiga_vem_do_rotacionado(self):
        ataque = {"honeypot": "cowrie", "session_id": "antiga", "src_ip": "203.0.113.5",
                  "timestamp": iso(-3600), "session_duration_s": 10}
        log = sessao_log.log_da_sessao(ataque)
        self.assertEqual(log["total"], 2)
        self.assertEqual(log["eventos"][1]["input"], "ls")

    def test_dionaea_casa_ip_na_janela_sem_fuso(self):
        # IP alvo tem conexões em 4000..4008 s; a sessão cobre 4000..4008.
        ataque = {"honeypot": "dionaea", "session_id": "198.51.100.7-x", "src_ip": "198.51.100.7",
                  "timestamp": iso(4000, z=False), "session_duration_s": 8}
        log = sessao_log.log_da_sessao(ataque)
        self.assertEqual(log["total"], 5)
        self.assertEqual(log["eventos"][0]["protocolo"], "smbd")
        self.assertEqual(log["eventos"][0]["porta"], 445)

    def test_sessao_sem_eventos(self):
        ataque = {"honeypot": "cowrie", "session_id": "nao-existe", "src_ip": "203.0.113.5",
                  "timestamp": iso(50000), "session_duration_s": 1}
        self.assertEqual(sessao_log.log_da_sessao(ataque)["total"], 0)

    def test_horario_sem_fuso_e_utc(self):
        self.assertEqual(sessao_log.instante("2026-11-20T00:00:00"), sessao_log.instante("2026-11-20T00:00:00Z"))


if __name__ == "__main__":
    unittest.main()
