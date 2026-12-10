"""Historial de escaneos: progress.py escribe también en SQLite (scans / scan_steps) sin cambiar hacia fuera."""
import json


def _lock(slug):
    from ah import rounds
    p = rounds.lock_path(slug)
    p.write_text("1")
    return p


def test_progreso_queda_en_el_historial():
    from ah import progress, history
    from ah.core import db, pdir, now
    slug = "cliente-hist"
    lock = _lock(slug)
    progress.start(slug, slug)
    progress.phase(slug, "recon", "dns")
    progress.phase(slug, "activo", "nuclei")
    (pdir(slug) / "nuclei_stats.jsonl").write_text(json.dumps({"percent": "100", "requests": "42", "total": "42"}) + "\n")
    c = db()
    c.execute("insert into findings(slug,source,rule,severity,target,detail,first_seen) values(?,?,?,?,?,?,?)",
              (slug, "nuclei", "x", "low", "https://a", "", now()))
    c.commit()
    progress.finish(slug, "terminado", "1 hallazgos en total")
    lock.unlink()
    L = history.scans(slug)
    assert len(L) == 1
    s = L[0]
    assert s["state"] == "terminado" and s["findings_new"] == 1 and s["duration_s"] is not None
    st = {x["phase"]: x for x in s["steps"]}
    assert st["recon"]["state"] == "done" and st["activo"]["state"] == "done"
    assert st["activo"]["metrics"]["nuclei"]["requests"] == "42"
    # hacia fuera progress.json sigue igual (más el scan_id)
    p = progress.read(slug)
    assert p["state"] == "terminado" and p["scan_id"] == s["id"]


def test_escaneo_muerto_sale_interrumpido_y_no_bloquea_el_siguiente():
    from ah import progress, history
    slug = "cliente-hist2"
    progress.start(slug, slug)                       # sin ronda viva: la ronda murió
    assert history.scans(slug)[0]["state"] == "interrumpido"
    lock = _lock(slug)
    progress.start(slug, slug)                       # el siguiente cierra el anterior en la tabla
    L = history.scans(slug)
    assert [x["state"] for x in L] == ["running", "interrumpido"]
    lock.unlink()


def test_historial_nunca_tumba_el_progreso(monkeypatch):
    from ah import progress, history

    def boom(*a, **k):
        raise RuntimeError("db rota")
    monkeypatch.setattr(history, "open_scan", boom)
    monkeypatch.setattr(history, "sync", boom)
    progress.start("cliente-hist3", "cliente-hist3")
    progress.phase("cliente-hist3", "recon")
    p = progress._load("cliente-hist3")                          # el fichero de progreso se sigue escribiendo
    assert p["phase"] == "recon" and p["scan_id"] is None


def test_endpoint_scans_valida_slug():
    import pytest
    import dashboard
    assert isinstance(dashboard.scans_of({"slug": ["cliente-hist"]}), list)
    for bad in ("../x", "", "a b"):
        with pytest.raises(ValueError):
            dashboard.scans_of({"slug": [bad]})
