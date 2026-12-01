"""
Testes do laboratório (backend/lab.py).

Cobrem o que impede o laboratório de virar um disparador genérico: só presets
do catálogo, sonda sem assinatura válida recusada, sonda repetida recusada,
resposta forjada descartada. E uma execução de ponta a ponta com LAB_PEER_URL
apontando para a própria app (o modo "uma VM só"), lida pelo SSE.

    python backend/tests/test_lab.py
"""
import base64
import os
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import lab  # noqa: E402

SEGREDO = "s" * 40


def app_de_teste() -> FastAPI:
    app = FastAPI()
    app.include_router(lab.router)
    app.include_router(lab.peer_router)
    return app


class Base(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        self._tmp = tempfile.TemporaryDirectory()
        self._db = lab.DB_PATH
        lab.DB_PATH = Path(self._tmp.name) / "lab.db"
        os.environ.update(LAB_ENABLED="true", LAB_SHARED_SECRET=SEGREDO,
                          LAB_PEER_URL="http://peer.local")
        lab._vistos.clear()
        for limiter in (lab._run_rate_limit, lab._peer_rate_limit):
            limiter._hits.clear()
        lab.init()
        self.client = TestClient(app_de_teste())
        # A "rede" vira uma chamada à própria app: LAB_PEER_URL aponta para si.
        self._peer_get = lab._peer_get
        lab._peer_get = lambda url, headers: self.client.get(
            url.replace("http://peer.local", ""), headers=headers)

    def tearDown(self):
        lab._peer_get = self._peer_get
        lab.DB_PATH = self._db
        os.environ.clear()
        os.environ.update(self._env)
        self._tmp.cleanup()

    def espera_final(self, run_id, limite_s=10):
        fim = time.time() + limite_s
        while time.time() < fim:
            run = lab.get_run(run_id)
            if run["status"] in lab.FINAL:
                return run
            time.sleep(0.05)
        self.fail("execução não terminou")

    def sonda(self, run_id=None, probe=1, ts=None, segredo=SEGREDO):
        run_id = run_id or str(uuid.uuid4())
        ts = int(time.time()) if ts is None else ts
        return self.client.get(lab.PROBE_PATH, headers={
            "X-Lab-Run-ID": run_id, "X-Lab-Probe": str(probe), "X-Lab-Timestamp": str(ts),
            "X-Lab-Signature": lab.request_signature(segredo, run_id, probe, ts)})


class TesteCatalogo(Base):
    def test_simulacao_com_texto_aparece_na_lista_do_destino(self):
        run_id = str(uuid.uuid4())
        timestamp = int(time.time())
        scenario = "demo-command"
        body = lab.SimulationInput(honeypot="cowrie", text="sessão fictícia\n<exemplo>")
        transcript = base64.b64encode(body.model_dump_json().encode()).decode()
        headers = {
            "X-Lab-Run-ID": run_id,
            "X-Lab-Probe": "1",
            "X-Lab-Timestamp": str(timestamp),
            "X-Lab-Scenario": scenario,
            "X-Lab-Transcript": transcript,
            "X-Lab-Signature": lab.request_signature(SEGREDO, run_id, 1, timestamp, scenario),
        }
        self.assertEqual(self.client.get(lab.PROBE_PATH, headers=headers).status_code, 401)
        headers["X-Lab-Signature"] = lab.request_signature(
            SEGREDO, run_id, 1, timestamp, scenario, transcript)
        self.assertEqual(self.client.get(lab.PROBE_PATH, headers=headers).status_code, 200)
        received, = self.client.get("/api/lab/simulations").json()
        self.assertEqual(received["run_id"], run_id)
        self.assertEqual(received["source"], "synthetic")
        self.assertEqual(received["simulation"], body.model_dump())

    def test_simulacao_disparada_confirma_entrega(self):
        response = self.client.post("/api/lab/simulations", json={
            "honeypot": "dionaea", "text": "Conexão fictícia a um serviço."
        })
        self.assertEqual(response.status_code, 202)
        self.assertEqual(self.espera_final(response.json()["run_id"])["status"], "completed")
        self.assertEqual(self.client.get("/api/lab/simulations").json(), [])

    def test_demo_remota_registra_cenario_autenticado(self):
        run_id = str(uuid.uuid4())
        ts = int(time.time())
        scenario = "demo-port-scan"
        headers = {
            "X-Lab-Run-ID": run_id,
            "X-Lab-Probe": "1",
            "X-Lab-Timestamp": str(ts),
            "X-Lab-Scenario": scenario,
            "X-Lab-Signature": lab.request_signature(SEGREDO, run_id, 1, ts),
        }
        self.assertEqual(self.client.get(lab.PROBE_PATH, headers=headers).status_code, 401)
        headers["X-Lab-Signature"] = lab.request_signature(SEGREDO, run_id, 1, ts, scenario)
        self.assertEqual(self.client.get(lab.PROBE_PATH, headers=headers).status_code, 200)
        run = lab.get_run(run_id)
        self.assertEqual((run["direction"], run["preset"]), ("incoming", scenario))
        received = lab.events_after(run_id, 0)[-1]
        self.assertEqual(received["type"], "attack_demo")
        self.assertEqual(received["data"]["source"], "synthetic")
        self.assertIn("event: attack_demo", self.client.get(f"/api/lab/runs/{run_id}/events").text)

    def test_demo_disparada_aparece_no_console(self):
        response = self.post({"command": "run demo-command"})
        self.assertEqual(response.status_code, 202)
        run_id = response.json()["run_id"]
        self.assertEqual(self.espera_final(run_id)["status"], "completed")
        demos = [event for event in lab.events_after(run_id, 0) if event["type"] == "attack_demo"]
        self.assertEqual([event["data"]["scenario"] for event in demos], ["demo-command"])

    def post(self, body):
        return self.client.post("/api/lab/runs", json=body)

    def test_comando_fora_do_catalogo(self):
        for cmd in ("run health; rm -rf /", "run   health extra", "curl http://x", "RUN HEALTH"):
            self.assertEqual(self.post({"command": cmd}).status_code, 422, cmd)

    def test_preset_desconhecido_e_campo_extra(self):
        self.assertEqual(self.post({"preset_id": "scan"}).status_code, 422)
        self.assertEqual(self.post({"preset_id": "health", "url": "http://x"}).status_code, 422)
        self.assertEqual(self.post({"preset_id": "health", "command": "run health"}).status_code, 422)
        self.assertEqual(self.post({}).status_code, 422)

    def test_tipo_estrito(self):
        self.assertEqual(self.post({"command": ["run health"]}).status_code, 422)

    def test_desligado_por_padrao(self):
        os.environ.pop("LAB_ENABLED")
        r = self.post({"preset_id": "health"})
        self.assertEqual(r.status_code, 503)
        self.assertFalse(self.client.get("/api/lab/presets").json()["pronto"])
        self.assertEqual(self.sonda().status_code, 404)

    def test_segredo_curto_nao_habilita(self):
        os.environ["LAB_SHARED_SECRET"] = "curto"
        self.assertEqual(self.post({"preset_id": "health"}).status_code, 503)


class TesteSonda(Base):
    def test_sonda_valida_devolve_ip_assinado(self):
        r = self.sonda()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["X-Lab-Signature"], lab.response_signature(SEGREDO, r.content))
        self.assertIn("observed_source_ip", r.json())

    def test_assinatura_errada(self):
        self.assertEqual(self.sonda(segredo="x" * 40).status_code, 401)

    def test_relogio_fora_da_janela(self):
        self.assertEqual(self.sonda(ts=int(time.time()) - 120).status_code, 401)

    def test_replay(self):
        run_id = str(uuid.uuid4())
        self.assertEqual(self.sonda(run_id).status_code, 200)
        self.assertEqual(self.sonda(run_id).status_code, 409)
        self.assertEqual(self.sonda(run_id, probe=2).status_code, 200)

    def test_sonda_recebida_fica_registrada_como_incoming(self):
        run_id = str(uuid.uuid4())
        self.sonda(run_id)
        run = lab.get_run(run_id)
        self.assertEqual(run["direction"], "incoming")
        self.assertEqual([e["type"] for e in lab.events_after(run_id, 0)], ["probe_received"])


class TesteExecucao(Base):
    def eventos_sse(self, run_id, after=0):
        tipos = []
        with self.client.stream("GET", f"/api/lab/runs/{run_id}/events",
                                headers={"Last-Event-ID": str(after)}) as r:
            self.assertEqual(r.headers["content-type"].split(";")[0], "text/event-stream")
            for linha in r.iter_lines():
                if linha.startswith("event: "):
                    tipos.append(linha[7:])
        return tipos

    def test_health_de_ponta_a_ponta(self):
        r = self.client.post("/api/lab/runs", json={"command": "run health"})
        self.assertEqual(r.status_code, 202)
        run_id = r.json()["run_id"]
        self.assertEqual(self.espera_final(run_id)["status"], "completed")
        tipos = self.eventos_sse(run_id)
        self.assertEqual(tipos, ["queued", "request_started", "probe_received", "response_received",
                                 "destination_observed", "completed", "end"])

    def test_reconexao_nao_duplica(self):
        run_id = self.client.post("/api/lab/runs", json={"preset_id": "health"}).json()["run_id"]
        self.espera_final(run_id)
        self.assertEqual(self.eventos_sse(run_id, after=4), ["destination_observed", "completed", "end"])

    def test_latency_resume(self):
        run_id = self.client.post("/api/lab/runs", json={"preset_id": "latency"}).json()["run_id"]
        self.assertEqual(self.espera_final(run_id)["status"], "completed")
        final = lab.events_after(run_id, 0)[-1]
        self.assertEqual(final["type"], "completed")
        self.assertIn("median", final["data"]["round_trip_ms"])

    def test_uma_execucao_por_vez(self):
        primeira = self.client.post("/api/lab/runs", json={"preset_id": "demo-timeout"})
        self.assertEqual(primeira.status_code, 202)
        self.assertEqual(self.client.post("/api/lab/runs", json={"preset_id": "health"}).status_code, 409)
        self.espera_final(primeira.json()["run_id"])

    def test_resposta_forjada_e_descartada(self):
        real = lab._peer_get

        def adulterado(url, headers):
            r = real(url, headers)
            r._content = r.content.replace(b'"observed_source_ip":"', b'"observed_source_ip":"6.6.6.6')
            return r
        lab._peer_get = adulterado
        run_id = self.client.post("/api/lab/runs", json={"preset_id": "health"}).json()["run_id"]
        self.assertEqual(self.espera_final(run_id)["status"], "failed")
        erro = [e for e in lab.events_after(run_id, 0) if e["type"] == "error"][0]
        self.assertIn("assinatura", erro["data"]["message"])

    def test_destino_fora_do_ar(self):
        def cai(url, headers):
            raise lab.requests.exceptions.ConnectionError()
        lab._peer_get = cai
        run_id = self.client.post("/api/lab/runs", json={"preset_id": "health"}).json()["run_id"]
        self.assertEqual(self.espera_final(run_id)["status"], "failed")

    def test_demo_timeout_e_synthetic(self):
        run_id = self.client.post("/api/lab/runs", json={"command": "run demo-timeout"}).json()["run_id"]
        self.assertEqual(self.espera_final(run_id)["status"], "failed")
        evs = lab.events_after(run_id, 0)
        self.assertTrue(all(e["data"].get("source") == "synthetic"
                            for e in evs if e["type"] in ("request_started", "waiting", "error")))
        self.assertFalse(any(e["type"] == "probe_received" for e in evs))

    def test_run_inexistente(self):
        self.assertEqual(self.client.get(f"/api/lab/runs/{uuid.uuid4()}/events").status_code, 404)
        self.assertEqual(self.client.get("/api/lab/runs/nao-e-uuid/events").status_code, 422)


if __name__ == "__main__":
    unittest.main(verbosity=2)
