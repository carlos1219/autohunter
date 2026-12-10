"""Cola de trabajos (ah/jobs.py): encolar, reclamar, cancelar y compatibilidad con los cerrojos de rounds."""
import os
import pytest


@pytest.fixture(autouse=True)
def limpio(monkeypatch):
    from ah import rounds, jobs
    monkeypatch.setattr(rounds, "cfg", lambda: {})
    monkeypatch.delenv("AH_JOB_ID", raising=False)
    for f in rounds.DATA.glob("run*.lock"):
        f.unlink()
    jobs.con().execute("delete from jobs").connection.commit()
    yield
    for f in rounds.DATA.glob("run*.lock"):
        f.unlink()


class FakeProc:
    pid = 999999


def test_encolar_arrancar_y_reclamar(monkeypatch):
    from ah import jobs, rounds
    lanzados = []
    jid = jobs.enqueue("run", "cliente-cola")
    assert jobs.get(jid)["state"] == "queued"
    jobs.start(jid, lambda *a, env=None: lanzados.append((a, env)) or FakeProc())
    assert lanzados == [(("run", "cliente-cola"), {"AH_JOB_ID": str(jid)})]
    assert jobs.get(jid)["pid"] == 999999
    monkeypatch.setenv("AH_JOB_ID", str(jid))          # lo que hace el hijo: hunter.py run → rounds.acquire
    lock, busy = rounds.acquire("cliente-cola")
    j = jobs.get(jid)
    assert lock and not busy and j["state"] == "running" and j["pid"] == os.getpid()
    assert "AH_JOB_ID" not in os.environ and rounds.running() == ["cliente-cola"]
    rounds.release(lock, "done")
    assert jobs.get(jid)["state"] == "done" and rounds.running() == []


def test_tipos_y_ambitos_validados():
    from ah import jobs
    with pytest.raises(ValueError):
        jobs.enqueue("rm", "auto")
    with pytest.raises(ValueError):
        jobs.enqueue("run", "../x")


def test_cancelar_antes_de_arrancar(monkeypatch):
    from ah import jobs, rounds
    jid = jobs.enqueue("run", "cliente-cola")
    assert jobs.cancel("cliente-cola") == []          # aún sin pid
    assert jobs.get(jid)["state"] == "cancelled"
    monkeypatch.setenv("AH_JOB_ID", str(jid))
    lock, busy = rounds.acquire("cliente-cola")        # el hijo llega tarde: no arranca
    assert lock is None and busy == "cancelled" and rounds.running() == []


def test_cancelar_en_marcha_devuelve_pid_y_libera_con_el_cerrojo():
    from ah import jobs, rounds
    lock, _ = rounds.acquire("cliente-cola")
    assert jobs.cancel("cliente-cola") == [os.getpid()]
    lock.unlink()                                       # lo que hace stop_run tras matar el proceso
    assert rounds.running() == [] and jobs.recent(1)[0]["state"] == "cancelled"


def test_bloqueo_por_ambito_y_cerrojo_antiguo_respetado(monkeypatch):
    from ah import jobs, rounds
    rounds.lock_path("auto").write_text("12345")         # cerrojo de una versión anterior, sin fila en la tabla
    jid = jobs.enqueue("run", "pf:ywh")
    monkeypatch.setenv("AH_JOB_ID", str(jid))
    lock, busy = rounds.acquire("pf:ywh")
    assert lock is None and busy == "auto"
    assert jobs.get(jid)["state"] == "cancelled" and "auto" in jobs.get(jid)["error"]
    assert rounds.running() == ["auto"]                 # se sigue respetando
    b, busy = rounds.acquire("cliente-cola")            # pero no bloquea a una empresa
    assert b and not busy
    rounds.release(b)


def test_proceso_muerto_libera_el_ambito(monkeypatch):
    from ah import jobs, rounds
    lock, _ = rounds.acquire("cliente-cola")
    monkeypatch.setattr(jobs, "pid_alive", lambda pid: False)   # el PC se suspendió / mataron el proceso
    assert rounds.running() == [] and not lock.exists()
    assert jobs.recent(1)[0]["state"] == "failed"


def test_start_run_usa_la_cola_con_los_mismos_mensajes(monkeypatch):
    from ah import actions, jobs
    from ah.core import db
    c = db()
    c.execute("insert or ignore into programs(slug,title,first_seen,enrolled) values('cliente-cola','x','x',1)")
    c.commit()
    lanzados = []
    monkeypatch.setattr(actions, "_spawn", lambda *a, env=None: lanzados.append((a, env)) or FakeProc())
    monkeypatch.setattr(actions, "paused", lambda: False)
    assert actions.start_run("cliente-cola") == "▶ Ronda lanzada: cliente-cola."
    assert lanzados[0][0] == ("run", "cliente-cola") and jobs.recent(1)[0]["state"] == "queued"
    lock, _ = __import__("ah.rounds", fromlist=["x"]).acquire("cliente-cola")
    assert actions.start_run("cliente-cola").startswith("Ya hay una ronda en marcha")
    lock.unlink()


def test_pid_alive():
    from ah import jobs
    assert jobs.pid_alive(os.getpid()) and not jobs.pid_alive(None)
