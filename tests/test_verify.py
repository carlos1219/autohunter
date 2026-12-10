"""Menos falsos positivos: re-verificación de nuclei, silenciado aprendido, ruido por plantilla y recurrencia.
Sin red ni WSL: `wsl`/`wsl_guarded`/`canary` van con monkeypatch."""
import json, types, datetime as dt
import pytest
from conftest import program
from ah import verify as V, stages, findings as F, core
from ah.core import db, add_finding, pdir

W = "web-application"
ALLOWED = {"source": "claude", "automation": "allowed", "max_rps": 9, "user_agent": "UA-PRUEBA",
           "headers": {"X-Bug": "tester"}, "forbidden_tests": ["sqli"]}


def setup_prog(slug, policy=ALLOWED):
    (pdir(slug) / "program.json").write_text(json.dumps(program([("*.x-test.com", W)], oos=["oos.x-test.com"], slug=slug)),
                                             encoding="utf-8")
    (pdir(slug) / "policy.json").write_text(json.dumps(policy), encoding="utf-8")


def nuevo(slug, rule, target, sev="medium", source="nuclei"):
    con = db()
    assert add_finding(con, slug, source, rule, sev, target, "{}")
    return con.execute("select id from findings where slug=? and source=? and rule=? and target=?",
                       (slug, source, rule, target)).fetchone()[0]


def row(fid):
    return F.migrate().execute("select * from findings where id=?", (fid,)).fetchone()


class FakeWSL:
    """Simula nuclei: escribe en -o una línea por plantilla en `reproduce`."""
    def __init__(self, reproduce=(), rc=0, on_call=None):
        self.calls, self.reproduce, self.rc, self.on_call = [], set(reproduce), rc, on_call

    def __call__(self, args, timeout=0):
        self.calls.append([str(a) for a in args])
        tid = args[args.index("-id") + 1]
        out = args[args.index("-o") + 1]
        if self.rc == 0 and tid in self.reproduce:
            out.write_text(json.dumps({"template-id": tid, "matched-at": args[args.index("-u") + 1]}) + "\n", encoding="utf-8")
        if self.on_call:
            self.on_call(len(self.calls))
        return types.SimpleNamespace(returncode=self.rc, stderr="")


T0 = "2000-01-01T00:00:00"


def test_reverify_reproduce_e_inestable(monkeypatch):
    slug = "fp-rv-1"
    setup_prog(slug)
    a = nuevo(slug, "tpl-real", "https://a.x-test.com/admin", "high")
    b = nuevo(slug, "tpl-fragil", "https://b.x-test.com/x")
    fake = FakeWSL(reproduce={"tpl-real"})
    monkeypatch.setattr(V, "wsl", fake)
    res = V.reverify(slug, T0)
    assert res["verificado"] == 1 and res["inestable"] == 1
    assert row(a)["status"] == "verificado" and row(a)["reverified"] == "si" and "re-verificado" in row(a)["notes"]
    assert row(b)["status"] == "inestable" and row(b)["reverified"] == "no" and "no se reproduce" in row(b)["notes"]
    # SOLO esa plantilla contra SOLO esa URL, con rps limitado, UA/cabeceras y exclusiones del programa
    c = fake.calls[0]
    assert c[c.index("-id") + 1] == "tpl-real" and c[c.index("-u") + 1] == "https://a.x-test.com/admin"
    assert "-l" not in c and "-as" not in c
    assert c[c.index("-rl") + 1] == "5"                       # techo global de config, no los 9 de la política
    assert "User-Agent: UA-PRUEBA" in c and "X-Bug: tester" in c and "sqli" in c[c.index("-etags") + 1]
    # inestable no cuenta como abierto
    assert "inestable" in F.CLOSED
    assert not any(r[0] == b for r in db().execute(
        f"select id from findings where slug=? and coalesce(status,'nuevo') not in ({','.join('?' * len(F.CLOSED))})",
        (slug, *sorted(F.CLOSED))))
    # no se repite: ya re-verificados
    assert V.reverify(slug, T0) == {"verificado": 0, "inestable": 0, "error": 0, "saltado": 0}


def test_reverify_sin_permiso_no_manda_nada(monkeypatch):
    slug = "fp-rv-2"
    setup_prog(slug, {"source": "claude", "automation": "forbidden"})
    fid = nuevo(slug, "tpl-a", "https://a.x-test.com/")
    fake = FakeWSL(reproduce={"tpl-a"})
    monkeypatch.setattr(V, "wsl", fake)
    V.reverify(slug, T0)
    assert fake.calls == [] and row(fid)["status"] == "nuevo" and row(fid)["reverified"] is None


def test_reverify_para_si_pausan_a_mitad(monkeypatch):
    slug = "fp-rv-3"
    setup_prog(slug)
    for i in range(3):
        nuevo(slug, f"tpl-{i}", f"https://h{i}.x-test.com/")
    pausa = lambda n: (pdir(slug) / "policy.json").write_text(json.dumps({**ALLOWED, "paused": True}), encoding="utf-8")
    fake = FakeWSL(on_call=pausa)
    monkeypatch.setattr(V, "wsl", fake)
    V.reverify(slug, T0)
    assert len(fake.calls) == 1


def test_reverify_maximo_error_y_saltados(monkeypatch):
    slug = "fp-rv-4"
    setup_prog(slug)
    oos = nuevo(slug, "tpl-oos", "https://oos.x-test.com/", "critical")
    mala = nuevo(slug, "tpl;rm -rf", "https://ok.x-test.com/", "critical")
    ids = [nuevo(slug, f"tpl-{i}", f"https://h{i}.x-test.com/", "low") for i in range(4)]
    fake = FakeWSL(rc=1)
    monkeypatch.setattr(V, "wsl", fake)
    res = V.reverify(slug, T0, max_n=4)
    assert res == {"verificado": 0, "inestable": 0, "error": 2, "saltado": 2}
    assert len(fake.calls) == 2                               # máximo 4 candidatos, 2 saltados sin tráfico
    assert row(oos)["reverified"] == "saltado" and row(mala)["reverified"] == "saltado"
    assert all(row(i)["status"] == "nuevo" for i in ids)      # error de la herramienta: no se toca el estado
    monkeypatch.setattr(V, "wsl", FakeWSL())
    assert V.reverify(slug, T0, max_n=0)["inestable"] == 0


def test_reverify_solo_los_nuevos(monkeypatch):
    slug = "fp-rv-5"
    setup_prog(slug)
    viejo = nuevo(slug, "tpl-viejo", "https://v.x-test.com/")
    db().execute("update findings set first_seen='2020-01-01T00:00:00' where id=?", (viejo,)).connection.commit()
    fake = FakeWSL()
    monkeypatch.setattr(V, "wsl", fake)
    V.reverify(slug, "2026-01-01T00:00:00")
    assert fake.calls == []


def test_active_reverifica_tras_ingerir(monkeypatch):
    slug = "fp-rv-6"
    setup_prog(slug)
    (pdir(slug) / "urls.txt").write_text("https://a.x-test.com/\n", encoding="utf-8")
    monkeypatch.setattr(core, "canary", lambda *a, **k: False)
    monkeypatch.setattr(stages, "to_wsl", lambda p: str(p))   # el CI es Linux: rutas sin letra de unidad

    def guarded(args, canary_url, policy, kill_pattern, **kw):
        out = args[args.index("-o") + 1]
        out.write_text("\n".join(json.dumps({"template-id": t, "matched-at": "https://a.x-test.com/" + t,
                                             "info": {"severity": "medium", "name": t}}) for t in ("t-ok", "t-ko")) + "\n",
                       encoding="utf-8")
        return "ok"
    monkeypatch.setattr(core, "wsl_guarded", guarded)
    fake = FakeWSL(reproduce={"t-ok"})
    monkeypatch.setattr(V, "wsl", fake)
    assert stages.active(slug) == 2
    st = dict(db().execute("select rule,status from findings where slug=?", (slug,)).fetchall())
    assert st == {"t-ok": "verificado", "t-ko": "inestable"} and len(fake.calls) == 2


# ------------------------------------------------------------------ silenciado aprendido y manual
def test_silenciado_aprendido():
    rule = "tech-detect-ruidoso"
    for slug, n in (("fp-sil-a", 2), ("fp-sil-b", 1)):
        setup_prog(slug)
        F.set_status([nuevo(slug, rule, f"https://{i}.x-test.com/") for i in range(n)], "descartado")
    nuevo_id = nuevo("fp-sil-c", rule, "https://z.x-test.com/", "high")
    r = row(nuevo_id)
    assert r["status"] == "silenciado" and "3 veces en 2 programas" in r["notes"]
    # entra silenciado y sin novedad de prioridad alta
    assert not db().execute("select 1 from events where slug='fp-sil-c' and title like ?", (f"%{rule}%",)).fetchone()
    # otra regla con 3 descartes en UN solo programa no se silencia
    for i in range(3):
        F.set_status([nuevo("fp-sil-a", "otra-regla", f"https://o{i}.x-test.com/")], "descartado")
    assert row(nuevo("fp-sil-d", "otra-regla", "https://q.x-test.com/"))["status"] == "nuevo"


def test_silenciar_y_reactivar_a_mano():
    slug = "fp-man"
    a = nuevo(slug, "regla-manual", "https://a.x-test.com/")
    assert "silenciada" in V.set_rule("nuclei", "regla-manual", True)
    assert row(a)["status"] == "silenciado"
    assert row(nuevo(slug, "regla-manual", "https://b.x-test.com/"))["status"] == "silenciado"
    V.set_rule("nuclei", "regla-manual", False)
    assert row(a)["status"] == "nuevo" and "reactivada" in row(a)["notes"]
    # lo manual manda sobre lo aprendido: muchos descartes, pero el operador la reactivó
    for s in ("fp-man-1", "fp-man-2"):
        F.set_status([nuevo(s, "regla-manual", f"https://{i}.x-test.com/") for i in range(2)], "descartado")
    assert row(nuevo(slug, "regla-manual", "https://c.x-test.com/"))["status"] == "nuevo"
    with pytest.raises(ValueError):
        V.set_rule("", "x", True)


def test_ruido_por_plantilla():
    rule = "regla-metricas"
    ids = [nuevo("fp-noise-a", rule, f"https://{i}.x-test.com/") for i in range(4)]
    F.set_status(ids[:2], "descartado")
    F.set_status(ids[2:3], "verificado")
    m = {(r["source"], r["rule"]): r for r in V.noise()}[("nuclei", rule)]
    assert (m["total"], m["descartados"], m["verificados"], m["pendientes"], m["programs"]) == (4, 2, 1, 1, 1)
    assert m["ruido_pct"] == 67 and m["silenced"] is False


# ------------------------------------------------------------------ nuevo vs recurrente
def test_recurrencia():
    slug = "fp-rec"
    con = db()
    fid = nuevo(slug, "tpl-rec", "https://a.x-test.com/")
    F.migrate(con)
    assert not add_finding(con, slug, "nuclei", "tpl-rec", "medium", "https://a.x-test.com/", "{}")
    assert (row(fid)["seen_count"] or 1) == 1                 # misma ingesta (otra línea del mismo match): no cuenta
    old = (dt.datetime.now() - dt.timedelta(hours=3)).isoformat(timespec="seconds")
    con.execute("update findings set last_seen=? where id=?", (old, fid))
    con.commit()
    add_finding(con, slug, "nuclei", "tpl-rec", "medium", "https://a.x-test.com/", "{}")
    assert row(fid)["seen_count"] == 2 and row(fid)["last_seen"] > old


# ------------------------------------------------------------------ panel
def test_panel_ruido_y_accion():
    import dashboard
    nuevo("fp-panel", "regla-panel", "https://a.x-test.com/")
    assert any(r["rule"] == "regla-panel" for r in dashboard.ROUTES["/api/noise"]({}))
    assert "silenciada" in dashboard.ACTIONS["noise_rule"]({"source": "nuclei", "rule": "regla-panel", "silence": True})
    assert "reactivada" in dashboard.ACTIONS["noise_rule"]({"source": "nuclei", "rule": "regla-panel", "silence": "true"})
