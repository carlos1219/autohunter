"""Rondas acotadas: escanear una empresa no lanza YesWeHack, y la ronda automática no toca a los clientes."""
import pytest


def test_includes_por_ambito(monkeypatch):
    from ah import rounds
    monkeypatch.setattr(rounds, "cfg", lambda: {})
    assert rounds.includes("auto", "postal-demo") and rounds.includes("auto", "h1-acme")
    assert not rounds.includes("auto", "cliente-acme")                 # clientes: solo cuando tú lo lanzas
    assert rounds.includes("pf:ywh", "postal-demo") and not rounds.includes("pf:ywh", "h1-acme")
    assert rounds.includes("pf:cliente", "cliente-acme") and not rounds.includes("pf:cliente", "postal-demo")
    assert rounds.includes("cliente-acme", "cliente-acme") and not rounds.includes("cliente-acme", "postal-demo")
    monkeypatch.setattr(rounds, "cfg", lambda: {"clients": {"auto_round": True}})
    assert rounds.includes("auto", "cliente-acme")


def test_ambitos_no_validos():
    from ah import rounds
    for bad in ("pf:loquesea", "../etc", "a b", "X" * 200):
        with pytest.raises(ValueError):
            rounds.normalize(bad)
    assert rounds.normalize(None) == "auto" and rounds.normalize("PF:YWH") == "pf:ywh"


def test_watch_solo_de_lo_que_toca():
    from ah import rounds
    assert rounds.watch_platforms("auto") is None
    assert rounds.watch_platforms("pf:ywh") == ["ywh"] and rounds.watch_platforms("pf:hackerone") == ["hackerone"]
    assert rounds.watch_platforms("pf:cliente") == [] and rounds.watch_platforms("cliente-acme") == []
    assert rounds.watch_platforms("pf:secur0") == []


def test_solapes(monkeypatch):
    from ah import rounds
    monkeypatch.setattr(rounds, "cfg", lambda: {})
    assert rounds.overlaps("auto", "pf:ywh") and rounds.overlaps("auto", "postal-demo")
    assert not rounds.overlaps("auto", "cliente-acme") and not rounds.overlaps("auto", "pf:cliente")
    assert not rounds.overlaps("pf:ywh", "cliente-acme") and not rounds.overlaps("pf:ywh", "pf:hackerone")
    assert rounds.overlaps("pf:cliente", "cliente-acme") and rounds.overlaps("cliente-acme", "cliente-acme")
    assert not rounds.overlaps("cliente-acme", "cliente-otra")


def test_cerrojos_independientes(monkeypatch):
    from ah import rounds
    monkeypatch.setattr(rounds, "cfg", lambda: {})
    for f in rounds.DATA.glob("run*.lock"):
        f.unlink()
    a, busy = rounds.acquire("auto")
    assert a and not busy
    b, busy = rounds.acquire("cliente-acme")                # YWH en marcha no impide escanear la empresa
    assert b and not busy and sorted(rounds.running()) == ["auto", "cliente-acme"]
    c, busy = rounds.acquire("pf:ywh")                         # pero sí otra ronda que toca YWH
    assert c is None and busy == "auto"
    d, busy = rounds.acquire("pf:cliente")
    assert d is None and busy == "cliente-acme"
    a.unlink()
    b.unlink()
    assert rounds.running() == []


def test_run_acotado_no_toca_lo_demas(monkeypatch):
    """La ronda de una empresa no llama al watch de YWH ni trabaja otros programas."""
    import hunter
    from ah import stages, policy as pol, signing, mobile
    from ah.core import db
    con = db()
    for s in ("postal-demo", "cliente-acme"):
        con.execute("insert or ignore into programs(slug,title,first_seen,enrolled) values(?,?,?,1)", (s, s, "x"))
        con.execute("update programs set enrolled=1, last_recon='2099-01-01', last_active='x' where slug=?", (s,))
    con.commit()
    llamadas = {"watch": [], "active": [], "nday": None, "mobile": None}
    monkeypatch.setattr(stages, "watch", lambda only=None, **k: llamadas["watch"].append(only) or [])
    monkeypatch.setattr(stages, "active", lambda slug, **k: llamadas["active"].append(slug))
    monkeypatch.setattr(stages, "nday", lambda slugs=None: llamadas.__setitem__("nday", slugs))
    monkeypatch.setattr(stages, "recon", lambda *a, **k: None)
    monkeypatch.setattr(stages, "queue_triage", lambda: None)
    monkeypatch.setattr(signing, "check_pending", lambda: 0)
    monkeypatch.setattr(mobile, "queue", lambda slugs, **k: llamadas.__setitem__("mobile", slugs))
    monkeypatch.setattr(hunter, "_passive_due", lambda slug, days=7: False)
    monkeypatch.setattr(pol, "load", lambda slug: {})
    hunter.run("cliente-acme")
    assert llamadas["watch"] == [] and llamadas["active"] == ["cliente-acme"]
    assert llamadas["nday"] == ["cliente-acme"] and llamadas["mobile"] == ["cliente-acme"]
    llamadas.update(watch=[], active=[])
    hunter.run("pf:ywh")
    assert llamadas["watch"] == [["ywh"]] and "cliente-acme" not in (llamadas["nday"] or [])
    assert "cliente-acme" not in (llamadas["mobile"] or [])


def test_pausa_solo_frena_la_ronda_automatica(monkeypatch):
    """Con la ronda automática en pausa se puede seguir escaneando a mano; pausar no para lo lanzado a mano."""
    from ah import actions
    lanzados, matados = [], []
    monkeypatch.setattr(actions, "_spawn", lambda *a, **k: lanzados.append(a))
    monkeypatch.setattr(actions, "_kill_auto", lambda: matados.append("auto"))
    monkeypatch.setattr(actions, "_kill_all", lambda: matados.append("TODO"))
    monkeypatch.setattr(actions, "_known", lambda slug: slug)
    actions.set_global_pause(True)
    try:
        assert matados == ["auto"] and actions.paused()
        assert "lanzada" in actions.start_run("cliente-acme") and lanzados[-1] == ("run", "cliente-acme")
        assert "lanzada" in actions.start_run("pf:ywh")
        assert "Todo detenido" in actions.stop_everything() and matados[-1] == "TODO"
    finally:
        actions.set_global_pause(False)
    assert not actions.paused()


def test_kill_auto_respeta_los_escaneos_a_mano(monkeypatch):
    from ah import actions, rounds
    import subprocess
    monkeypatch.setattr(rounds, "running", lambda: ["auto", "cliente-acme"])
    monkeypatch.setattr(actions, "_wsl_tools", lambda: [(11, "postal-demo"), (12, "cliente-acme"), (13, "medexample")])
    llamadas = []
    monkeypatch.setattr(subprocess, "run", lambda args, **k: llamadas.append(args) or type("R", (), {"stdout": ""})())
    actions._kill_auto()
    kills = [a for a in llamadas if "kill" in a]
    assert kills and kills[0][-2:] == ["11", "13"]                  # nunca el 12 (Acme, lanzado a mano)
    ps = next(a for a in llamadas if a[0] == "powershell")
    assert "run(\s+auto)?\s*$" in ps[-1]                          # solo la ronda sin ámbito o `run auto`
