"""
Teste do mapa de calor (/api/attacks/heatmap).

O que precisa valer:
  - o número de janelas é fixo por período (24, 28 ou 30), com zeros nas lacunas;
  - cada sessão cai na janela do seu horário de Brasília, não do UTC;
  - sessão fora do período não entra, e o filtro por honeypot recorta;
  - período fora do catálogo volta 422.

    python backend/tests/test_heatmap.py
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop("BEEIA_API_KEY", None)

import database  # noqa: E402

_n = 0


def insere(quando_utc: datetime, **campos):
    global _n
    _n += 1
    base = {"session_id": f"h{_n}", "src_ip": "203.0.113.7", "attack_type": "brute_force",
            "confidence": 0.9, "timestamp": quando_utc.isoformat()}
    base.update(campos)
    database.insert_attack(base)
    with database._db() as conn:
        conn.execute("UPDATE attacks SET created_at = ? WHERE session_id = ?",
                     (quando_utc.strftime("%Y-%m-%d %H:%M:%S"), base["session_id"]))


class TesteHeatmap(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._antes = database.DB_PATH
        database.DB_PATH = Path(self._tmp.name) / "teste.db"
        database.init()
        self.agora = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)

    def tearDown(self):
        database.DB_PATH = self._antes
        self._tmp.cleanup()

    def test_janelas_fixas_com_zeros(self):
        for horas, n in ((24, 24), (168, 28), (720, 30)):
            m = database.get_heatmap(hours=horas)
            self.assertEqual(len(m["janelas"]), n)
            self.assertEqual(m["total"], 0)
            self.assertEqual(m["tipos"], [])

    def test_sessao_cai_na_janela_de_brasilia(self):
        insere(self.agora)
        insere(self.agora, attack_type="recon")
        insere(self.agora - timedelta(hours=2), attack_type="recon")
        m = database.get_heatmap(hours=24)
        local = self.agora - timedelta(hours=3)
        self.assertEqual(m["janelas"][-1], local.strftime("%Y-%m-%dT%H"))
        tipos = {t["attack_type"]: t for t in m["tipos"]}
        self.assertEqual(tipos["brute_force"]["contagens"][-1], 1)
        self.assertEqual(tipos["recon"]["contagens"][-1], 1)
        self.assertEqual(tipos["recon"]["contagens"][-3], 1)
        self.assertEqual(m["tipos"][0]["attack_type"], "recon")   # mais sessões primeiro
        self.assertEqual(m["total"], 3)
        self.assertEqual(m["maximo"], 1)

    def test_periodo_e_filtro_de_honeypot(self):
        insere(self.agora - timedelta(days=3))
        insere(self.agora, honeypot="dionaea", attack_type="port_scan")
        self.assertEqual(database.get_heatmap(hours=24)["total"], 1)
        self.assertEqual(database.get_heatmap(hours=168)["total"], 2)
        so_cowrie = database.get_heatmap(hours=168, honeypot="cowrie")
        self.assertEqual([t["attack_type"] for t in so_cowrie["tipos"]], ["brute_force"])
        dia = database.get_heatmap(hours=720)
        self.assertEqual(sum(dia["tipos"][0]["contagens"]) + sum(dia["tipos"][1]["contagens"]), 2)

    def test_rota_valida_parametros(self):
        from fastapi.testclient import TestClient
        import main
        with TestClient(main.app) as client:
            self.assertEqual(client.get("/api/attacks/heatmap?hours=48").status_code, 422)
            self.assertEqual(client.get("/api/attacks/heatmap?honeypot=x").status_code, 422)
            r = client.get("/api/attacks/heatmap?hours=24&honeypot=cowrie")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(len(r.json()["janelas"]), 24)


if __name__ == "__main__":
    unittest.main()
