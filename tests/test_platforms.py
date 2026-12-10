"""HackerOne e Intigriti se traducen al modelo de YWH; la 1ª sincronización nunca inscribe nada."""
import pytest

H1_PROG = {"id": "1", "type": "program", "attributes": {
    "handle": "acme", "name": "Acme Corp", "submission_state": "open", "offers_bounties": True,
    "policy": "Do not use automated scanners. Add header X-HackerOne-Research: <username> to all requests."}}
H1_SCOPES = [
    {"attributes": {"asset_identifier": "*.acme.com", "asset_type": "WILDCARD", "eligible_for_submission": True, "eligible_for_bounty": True}},
    {"attributes": {"asset_identifier": "https://api.acme.com", "asset_type": "URL", "eligible_for_submission": True}},
    {"attributes": {"asset_identifier": "status.acme.com", "asset_type": "URL", "eligible_for_submission": False}},
    {"attributes": {"asset_identifier": "com.acme.app", "asset_type": "GOOGLE_PLAY_APP_ID", "eligible_for_submission": True}},
    {"attributes": {"asset_identifier": "10.0.0.0/8", "asset_type": "CIDR", "eligible_for_submission": True}},
    {"attributes": {"asset_identifier": "Acme desktop client", "asset_type": "DOWNLOADABLE_EXECUTABLES", "eligible_for_submission": True}},
]
INT_PROG = {"id": "abc-123", "handle": "shop", "companyHandle": "megacorp", "name": "MegaCorp Shop",
            "maxBounty": {"value": 5000, "currency": "EUR"},
            "domains": {"content": [
                {"endpoint": "*.megacorp.eu", "type": {"id": 7, "value": "Wildcard"}, "tier": {"value": "Tier 1"}},
                {"endpoint": "https://shop.megacorp.eu", "type": {"value": "Url"}, "tier": {"value": "Tier 2"}},
                {"endpoint": "blog.megacorp.eu", "type": {"value": "Url"}, "tier": {"value": "Out Of Scope"}},
                {"endpoint": "eu.megacorp.shop", "type": {"value": "Android"}, "tier": {"value": "Tier 3"}}]},
            "rulesOfEngagement": {"content": {"description": "Be gentle, max 5 requests per second.",
                                              "testingRequirements": {"automatedTooling": {"value": "Allowed with restrictions"},
                                                                      "userAgent": "Intigriti-{username}",
                                                                      "requestHeader": "X-Intigriti: {username}"}}}}


def test_platform_of():
    from ah.platforms import platform_of
    assert platform_of("h1-acme") == "hackerone" and platform_of("int-megacorp-shop") == "intigriti"
    assert platform_of("cliente-x") == "cliente" and platform_of("postal-demo") == "ywh"


def test_h1_normalize_y_scope():
    from ah.platforms import h1_normalize
    from ah.scope import Scope
    p = h1_normalize(H1_PROG, H1_SCOPES)
    assert p["slug"] == "h1-acme" and p["url"] == "https://hackerone.com/acme" and p["out_of_scope"] == ["status.acme.com"]
    sc = Scope(p)
    assert sc.allows("www.acme.com") and sc.allows("api.acme.com")
    assert not sc.allows("status.acme.com")                       # no elegible → fuera
    assert sc.android == ["com.acme.app"]
    assert not sc.allows("10.0.0.5")                               # un CIDR nunca se barre: revisión manual
    assert "10.0.0.0/8" in sc.manual or "10.0.0.0/8" not in sc.inc
    assert not any("desktop" in x for x in sc.inc)                 # lo no web no se toca


def test_h1_cabecera_obligatoria_y_bloqueo_de_escaneres():
    from ah.platforms import h1_normalize
    from ah import policy as pol
    h = pol.heuristic(h1_normalize(H1_PROG, H1_SCOPES), "your_h1_handle")
    assert h["headers"].get("X-HackerOne-Research") == "your_h1_handle"
    assert h["automation"] == "forbidden" and not pol.active_allowed(h)


def test_int_normalize_y_scope():
    from ah.platforms import int_normalize
    from ah.scope import Scope
    p = int_normalize(INT_PROG)
    assert p["slug"] == "int-megacorp-shop" and p["bounty_reward_max"] == 5000
    assert p["user_agent"] == "Intigriti-{username}" and "X-Intigriti" in p["rules"]
    sc = Scope(p)
    assert sc.allows("shop.megacorp.eu") and sc.allows("x.megacorp.eu") and not sc.allows("blog.megacorp.eu")
    assert sc.android == ["eu.megacorp.shop"]


def test_cambio_de_reglas_cambia_el_hash():
    from ah.platforms import int_normalize
    import copy
    a = int_normalize(INT_PROG)
    b2 = copy.deepcopy(INT_PROG)
    b2["rulesOfEngagement"]["content"]["description"] = "No automated tools at all."
    assert int_normalize(b2)["last_update_at"] != a["last_update_at"]


def _fake_platform(monkeypatch, items, fetched):
    from ah import platforms as PL, stages
    monkeypatch.setattr(stages, "ywh_list", lambda: [])
    monkeypatch.setattr(PL, "enabled", lambda n: n == "hackerone")
    monkeypatch.setattr(PL, "listing", lambda n: items)
    monkeypatch.setattr(stages, "notify", lambda *a, **k: None)

    def fake_fetch(name, it):
        fetched.append(it["slug"])
        p = PL.h1_normalize({"attributes": {"handle": it["handle"], "name": it["title"], "policy": it.get("rules", "")}},
                            H1_SCOPES)
        (PL.pdir(p["slug"])).mkdir(parents=True, exist_ok=True)
        (PL.pdir(p["slug"]) / "program.json").write_text(__import__("json").dumps(p), encoding="utf-8")
        return p
    monkeypatch.setattr(PL, "fetch", fake_fetch)


def test_primera_sincronizacion_es_linea_base_y_luego_detecta_nuevos(monkeypatch):
    from ah import stages
    from ah.core import db, kv_set
    con = db()
    kv_set(con, "platform_sync:hackerone", None)
    items = [{"slug": "h1-uno", "handle": "uno", "title": "Uno", "last_update_at": "t1"},
             {"slug": "h1-dos", "handle": "dos", "title": "Dos", "last_update_at": "t1"}]
    fetched = []
    _fake_platform(monkeypatch, items, fetched)
    assert stages.watch() == [] and fetched == []                  # línea base: nada inscrito ni descargado
    assert {r[0] for r in con.execute("select enrolled from programs where slug in ('h1-uno','h1-dos')")} == {0}
    items.append({"slug": "h1-tres", "handle": "tres", "title": "Tres", "last_update_at": "t1"})
    items[0]["last_update_at"] = "t2"                              # cambio en uno NO inscrito: no se descarga
    assert stages.watch() == ["h1-tres"] and fetched == ["h1-tres"]
    assert con.execute("select enrolled from programs where slug='h1-tres'").fetchone()[0] == 1


def test_error_de_plataforma_no_tumba_la_ronda(monkeypatch):
    from ah import stages, platforms as PL
    from ah.core import db, kv_get
    monkeypatch.setattr(stages, "ywh_list", lambda: [])
    monkeypatch.setattr(PL, "enabled", lambda n: n == "intigriti")
    monkeypatch.setattr(PL, "listing", lambda n: (_ for _ in ()).throw(RuntimeError("401 Unauthorized")))
    assert stages.watch() == []
    assert "401" in kv_get(db(), "platform_err:intigriti")


def test_credenciales_validadas(monkeypatch, tmp_path):
    from ah import platforms as PL
    with pytest.raises(ValueError):
        PL.save_credentials("hackerone", "", "tokentokentoken")
    with pytest.raises(ValueError):
        PL.save_credentials("intigriti", "", "tok en con espacios")
    with pytest.raises(ValueError):
        PL.save_credentials("bugcrowd", "x", "tokentokentoken")
    assert "guardada" in PL.save_credentials("intigriti", "tester", "abcdef123456")
    assert PL.configured("intigriti") and PL.enabled("intigriti")
    PL.save_credentials("intigriti", None, None, enabled_=False)    # pausar conserva el token
    assert PL.configured("intigriti") and not PL.enabled("intigriti")
    st = {s["name"]: s for s in PL.status()}
    assert st["intigriti"]["token_hint"] == "…3456" and "abcdef" not in str(st)
    assert st["bugcrowd"]["status"] == "sin API pública"


def test_enroll_de_cliente_se_rechaza():
    from ah import stages
    with pytest.raises(ValueError):
        stages.enroll("cliente-x")


RULES_S0 = ("Programa VDP. No se permiten herramientas automáticas ni escáneres. Identifícate con el "
            "User-Agent Secur0-[user]-[ua] y la cabecera X-Secur0-Username: [user].")


def test_secur0_alta_manual_queda_en_pasivo_y_en_cola_para_claude():
    from ah import platforms as PL, policy as pol
    from ah.core import QUEUE, db
    from ah.scope import Scope
    from ah.stages import load_program
    msg = PL.save_manual({"platform": "secur0", "name": "MailerDemo", "url": "https://app.secur0.com/programs/1",
                          "scope": "*.mailerdemo.test\nandroid:com.mailerdemo.app", "oos": "admin.mailerdemo.test",
                          "rules": RULES_S0, "user_agent": "Secur0-[user]-[ua]", "header": "X-Secur0-Username: [user]"})
    assert "pasivo" in msg and PL.platform_of("s0-mailerdemo") == "secur0"
    P = pol.load("s0-mailerdemo")
    assert P["source"] == "heuristic" and not pol.active_allowed(P) and not pol.probe_allowed(P)
    assert "X-Secur0-Username" in P["headers"]
    job = __import__("json").loads((QUEUE / "rules_s0-mailerdemo.json").read_text(encoding="utf-8"))
    assert job["platform"] == "secur0" and "X-Secur0-Username" in job["request_header_field"]
    sc = Scope(load_program("s0-mailerdemo"))
    assert sc.allows("app.mailerdemo.test") and not sc.allows("admin.mailerdemo.test") and sc.android == ["com.mailerdemo.app"]
    assert db().execute("select enrolled from programs where slug='s0-mailerdemo'").fetchone()[0] == 1


def test_secur0_validaciones():
    from ah import platforms as PL
    base = {"platform": "secur0", "name": "X", "scope": "x.test", "rules": RULES_S0}
    with pytest.raises(ValueError):
        PL.save_manual({**base, "rules": "corto"})                      # sin reglas no se da de alta
    with pytest.raises(ValueError):
        PL.save_manual({**base, "url": "javascript:alert(1)"})
    with pytest.raises(ValueError):
        PL.save_manual({**base, "platform": "ywh"})
    with pytest.raises(ValueError):
        PL.save_manual({**base, "name": "!!!"})
