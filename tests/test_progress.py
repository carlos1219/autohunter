"""Progreso en vivo por programa y parada de un solo escaneo."""
import json
import pytest


def test_fases_y_cierre():
    from ah import progress, rounds
    slug = "cliente-prog"
    lock = rounds.lock_path(slug)
    lock.write_text("1")
    progress.start(slug, slug)
    progress.phase(slug, "recon", "dns")
    progress.phase(slug, "sondeo", "httpx")
    p = progress.read(slug)
    st = {x["key"]: x.get("state") for x in p["phases"]}
    assert p["state"] == "running" and p["alive"] and st["recon"] == "done" and st["sondeo"] == "running"
    progress.phase(slug, "inventada")                       # fase desconocida: se ignora
    assert progress.read(slug)["phase"] == "sondeo"
    progress.finish(slug, "terminado", "0 hallazgos")
    p = progress.read(slug)
    assert p["state"] == "terminado" and all(x.get("state") in (None, "done") for x in p["phases"])
    lock.unlink()


def test_sin_ronda_viva_queda_interrumpido():
    from ah import progress
    slug = "cliente-huerfano"
    progress.start(slug, slug)
    assert progress.read(slug)["state"] == "interrumpido"
    progress.phase(slug, "recon")                           # y no se reabre por accidente
    assert progress.read("cliente-nada") is None


def test_estadisticas_de_nuclei():
    from ah import progress, rounds
    from ah.core import pdir
    slug = "cliente-nuc"
    lock = rounds.lock_path(slug)
    lock.write_text("1")
    progress.start(slug, slug)
    progress.phase(slug, "activo", "nuclei")
    (pdir(slug) / "nuclei_stats.jsonl").write_text(
        "ruido\n" + json.dumps({"percent": "40", "requests": "10", "total": "25"}) + "\n" +
        json.dumps({"percent": "64.7", "requests": "16", "total": "25", "matched": "2", "rps": "2"}) + "\n")
    n = progress.read(slug)["nuclei"]
    assert n["percent"] == 64 and n["matched"] == "2"
    lock.unlink()


def test_detener_solo_un_programa_concreto():
    from ah import actions
    with pytest.raises(ValueError):
        actions.stop_run("auto")
    with pytest.raises(ValueError):
        actions.stop_run("pf:ywh")
    with pytest.raises(ValueError):
        actions.stop_run("x; rm -rf /")
    assert "No hay" in actions.stop_run("cliente-quieto")


def test_ronda_viva_sin_progreso_se_ve_como_escaneando(monkeypatch):
    from ah import progress, rounds
    monkeypatch.setattr(progress, "running_tool", lambda slug, ttl=8: "nuclei")
    slug = "cliente-legado"
    assert progress.read(slug) is None
    lock = rounds.lock_path(slug)
    lock.write_text("1")
    p = progress.read(slug)
    assert p["state"] == "running" and p["alive"] and p["untracked"] and "nuclei" in p["detail"]
    progress.start(slug, slug)
    progress.finish(slug, "terminado")                       # terminó DENTRO de esta ronda (que sigue con otros)
    p = progress.read(slug)
    assert p["state"] == "terminado" and not p.get("untracked")
    lock.unlink()
    assert progress.read(slug)["state"] == "terminado"
