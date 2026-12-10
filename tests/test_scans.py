"""Escaneos extra (ah/scans): guardián de política por nivel, detector de CDN, descubrimiento de APIs y parsers.
Sin red ni WSL: todo lo que saldría fuera va con monkeypatch."""
import datetime as dt
import json

import pytest
from requests.structures import CaseInsensitiveDict

from conftest import program
from ah import policy as pol, scans
from ah.core import db, pdir
from ah.scans import Scan, allowed, cdn, apis, audit
from ah.scans.base import Ctx

scans._load_builtin()
BY = {s.name: s for s in scans.REGISTRY}
NOOP = lambda ctx: {}                                     # noqa: E731
PASIVO = Scan("dummy-pasivo", "Dummy", "pasivo", "todos", NOOP)

CLAUDE_OK = {"source": "claude", "automation": "allowed", "passive_probe_ok": True, "max_rps": 2}
CLAUDE_FORBIDDEN = {"source": "claude", "automation": "forbidden", "passive_probe_ok": True}
CLAUDE_NO_PROBE = {"source": "claude", "automation": "forbidden", "passive_probe_ok": False}
HEURISTIC = {"source": "heuristic", "automation": "unknown", "passive_probe_ok": True}


def ok(scan, P, slug="ywh-prog"):
    return allowed(scan, P, slug)[0]


# ================================================================ registro
def test_registro_declara_nivel_y_ambito():
    assert (BY["cdn"].level, BY["cdn"].applies) == ("ligero", "todos")
    assert (BY["apis"].level, BY["apis"].applies) == ("ligero", "todos")
    assert (BY["auditoria"].level, BY["auditoria"].applies) == ("activo", "clientes")
    with pytest.raises(ValueError):
        Scan("x", "x", "agresivo", "todos", NOOP)
    with pytest.raises(ValueError):
        scans.register(Scan("cdn", "otra", "ligero", "todos", NOOP))


# ================================================================ guardián
@pytest.mark.parametrize("P,pasivo,ligero,activo", [
    ({}, True, False, False),                                     # sin política: solo pasivo
    (HEURISTIC, True, False, False),                              # la heurística nunca habilita nada
    (CLAUDE_NO_PROBE, True, False, False),
    (CLAUDE_FORBIDDEN, True, True, False),                        # forbidden: ligero sí (1 GET), activo no
    (CLAUDE_OK, True, True, False),                               # activo permitido, pero la auditoría es de clientes
    ({**CLAUDE_OK, "extra_scans": ["auditoria"]}, True, True, True),   # solo si la política lo nombra
    ({**CLAUDE_FORBIDDEN, "extra_scans": ["auditoria"]}, True, True, False),
    ({**CLAUDE_OK, "paused": True}, False, False, False),
    ({**CLAUDE_OK, "vpn_required": True, "extra_scans": ["auditoria"]}, True, True, False),
])
def test_guardian_plataformas(P, pasivo, ligero, activo):
    assert ok(PASIVO, P) is pasivo
    assert ok(BY["cdn"], P) is ligero and ok(BY["apis"], P) is ligero
    assert ok(BY["auditoria"], P) is activo


@pytest.mark.parametrize("mode,auth,ligero,activo", [
    ("pasivo", True, False, False),
    ("ligero", True, True, False),
    ("activo", True, True, True),
    ("activo", False, False, False),          # sin firma o fuera de fechas: nada que toque al cliente
    ("ligero", False, False, False),
])
def test_guardian_clientes(monkeypatch, mode, auth, ligero, activo):
    monkeypatch.setattr(pol, "_client_ok", lambda p: auth)
    P = {"source": "client", "slug": "cliente-acme", "mode": mode, "max_rps": 3}
    assert ok(PASIVO, P, "cliente-acme")
    assert ok(BY["cdn"], P, "cliente-acme") is ligero
    assert ok(BY["auditoria"], P, "cliente-acme") is activo


def test_guardian_cliente_autorizacion_real():
    slug = "cliente-firmado"
    d = pdir(slug)
    today = dt.date.today()
    c = {"slug": slug, "doc": "autorizacion.pdf", "valid_from": (today - dt.timedelta(days=1)).isoformat(),
         "valid_to": (today + dt.timedelta(days=1)).isoformat(), "mode": "activo"}
    (d / "client.json").write_text(json.dumps(c), encoding="utf-8")
    P = {"source": "client", "slug": slug, "mode": "activo", "max_rps": 2}
    assert not ok(BY["auditoria"], P, slug)                       # falta el PDF
    (d / "autorizacion.pdf").write_bytes(b"%PDF-1.4")
    assert ok(BY["auditoria"], P, slug)
    c["valid_to"] = (today - dt.timedelta(days=1)).isoformat()   # vencida → se para sola
    (d / "client.json").write_text(json.dumps(c), encoding="utf-8")
    assert not ok(BY["auditoria"], P, slug) and not ok(BY["cdn"], P, slug)


def test_guardian_tests_prohibidos_por_el_programa():
    assert not ok(BY["cdn"], {**CLAUDE_OK, "forbidden_tests": ["cdn-bypass"]})
    assert not ok(BY["apis"], {**CLAUDE_OK, "forbidden_tests": ["APIS"]})
    assert ok(BY["apis"], {**CLAUDE_OK, "forbidden_tests": ["sqli"]})


def test_run_respeta_guardian_y_frecuencia(monkeypatch):
    slug = "ywh-run"
    pdir(slug)
    (pdir(slug) / "program.json").write_text(json.dumps(program([("*.x.com", "wildcard")], slug=slug)), encoding="utf-8")
    pol.save(slug, CLAUDE_FORBIDDEN)
    calls = []
    fake = [Scan("l", "Ligero", "ligero", "todos", lambda ctx: calls.append("l") or {"n": 1}),
            Scan("a", "Activo", "activo", "todos", lambda ctx: calls.append("a")),
            Scan("roto", "Roto", "pasivo", "todos", lambda ctx: 1 / 0)]
    monkeypatch.setattr(scans, "REGISTRY", fake)
    assert scans.pending(slug)
    assert scans.run(slug) == ["l"]
    st = scans.load_state(slug)
    assert st["l"]["status"] == "ok" and st["l"]["summary"] == {"n": 1}
    assert st["a"]["status"] == "bloqueado" and "activo" in st["a"]["reason"]
    assert st["roto"]["status"] == "error"                     # un escaneo roto no tumba la ronda
    assert scans.run(slug) == [] and calls == ["l"]            # no vencido: no repite
    assert scans.run(slug, force=True) == ["l"]                # ronda explícita de la empresa: fuerza


# ================================================================ CDN
def acme():
    cf = {"cname": [], "ips": ["104.16.1.1"], "tech": ["Cloudflare"], "server": "cloudflare"}
    return {
        "api.acme.com": {"cname": ["api.acme.com.cdn.cloudflare.net"], "ips": ["104.18.2.2"], "tech": [], "server": ""},
        "www.acme.com": cf,
        "acme.com": cf,
        "api.acme.dev": {"cname": [], "ips": ["51.15.1.1"], "tech": ["Nginx"], "server": "nginx"},
        "api.acme.es": {"cname": [], "ips": ["51.15.1.2"], "tech": [], "server": ""},
        "old.acme.es": {"cname": [], "ips": [], "tech": [], "server": ""},          # no resuelve
        "intranet.acme.com": {"cname": [], "ips": ["10.0.0.4"], "tech": [], "server": ""},   # privada
        "img.acme.com": {"cname": ["d111.cloudfront.net"], "ips": ["13.1.1.1"], "tech": [], "server": ""},
        "mail.otra.com": {"cname": [], "ips": ["51.1.1.1"], "tech": [], "server": ""},  # marca sin CDN
    }


def test_clasificacion_por_dns_y_cabeceras():
    assert cdn.cdn_from_cname(["x.cdn.cloudflare.net."]) == "cloudflare"
    assert cdn.cdn_from_cname(["foo.edgekey.net"]) == "akamai"
    assert cdn.cdn_from_cname(["evilcloudfront.net"]) is None     # sufijo, no subcadena
    assert cdn.cdn_from_ips(["104.16.0.10"]) == "cloudflare" and cdn.cdn_from_ips(["8.8.8.8"]) is None
    assert cdn.cdn_from_headers("cf-ray: 123-MAD") == "cloudflare"
    assert cdn.cdn_from_headers("x-amz-cf-id: abc") == "cloudfront"
    assert cdn.brand("api.acme.dev") == cdn.brand("www.acme.co.uk") == "acme"
    assert cdn.prefix("api.acme.es") == "api" and cdn.prefix("acme.es") == ""


def test_detecta_bypass_acme():
    c = {x["host"]: x for x in cdn.detect(acme())}
    assert set(c) == {"api.acme.dev", "api.acme.es"}
    assert c["api.acme.dev"]["peer"] == "api.acme.com" and c["api.acme.dev"]["same_prefix"]
    assert c["api.acme.dev"]["cdn"] == "cloudflare"
    assert c["api.acme.es"]["evidence"]["host_dns"]["ips"] == ["51.15.1.2"]


def test_comparacion_misma_app():
    peer = {"status": 200, "title": "Acme API", "length": 1000, "hash": "a", "cookies": ["sid"], "powered_by": "Express",
            "ctype": "application/json"}
    same = {**peer, "hash": "b", "length": 1040}
    other = {"status": 404, "title": "Welcome to nginx", "length": 600, "hash": "c", "cookies": [], "powered_by": "", "ctype": "text/html"}
    assert cdn.compare(peer, same)[0] == "misma_app"
    assert cdn.compare(peer, other)[0] == "distinta"
    assert cdn.compare(peer, None)[0] == "sin_respuesta"
    assert cdn.compare(None, same)[0] == "sin_gemelo"


class FakeResp:
    def __init__(self, status=200, headers=None, body=b""):
        self.status_code, self.headers, self.content = status, CaseInsensitiveDict(headers or {}), body


def _seed(slug, scopes, hosts, P):
    (pdir(slug) / "program.json").write_text(json.dumps(program(scopes, slug=slug)), encoding="utf-8")
    pol.save(slug, P)
    con = db()
    for h, (server, tech) in hosts.items():
        con.execute("insert or replace into assets(slug,url,host,status,title,server,tech) values(?,?,?,?,?,?,?)",
                    (slug, f"https://{h}", h, 200, "", server, json.dumps(tech)))
    con.commit()


def test_scan_cdn_un_get_por_host_y_hallazgo(monkeypatch):
    slug = "ywh-acme"
    info = acme()
    _seed(slug, [("*.acme.com", "wildcard"), ("*.acme.dev", "wildcard"), ("*.acme.es", "wildcard")],
          {h: (i["server"], i["tech"]) for h, i in info.items() if "acme" in h}, {**CLAUDE_FORBIDDEN, "user_agent": "UA-prog"})
    monkeypatch.setattr(cdn, "resolve", lambda h, resolver=None: {k: info[h][k] for k in ("cname", "ips")})
    gets = []
    api = b'<html><title>Acme API</title>{"ok":true}</html>'

    def fake_fetch(self, url, limit=0, **kw):
        assert self.allows(url) and self.headers()["User-Agent"] == "UA-prog"
        gets.append(url)
        if "acme.es" in url:
            return FakeResp(404, {"server": "nginx"}, b"<title>Welcome to nginx</title>"), b"<title>Welcome to nginx</title>"
        return FakeResp(200, {"x-powered-by": "Express", "set-cookie": "sid=1; Path=/"}, api), api
    monkeypatch.setattr(Ctx, "fetch", fake_fetch)
    s = cdn.scan(Ctx.build(slug, pol.load(slug)))
    assert s["sin_cdn"] == 2 and s["misma_app"] == 1
    assert len(gets) == len(set(gets)) == 3                    # 2 candidatos + 1 gemelo compartido
    f = db().execute("select * from findings where slug=? and source='cdn-bypass'", (slug,)).fetchall()
    assert [r["target"] for r in f] == ["api.acme.dev"]
    assert "104.18.2.2" in f[0]["detail"] and "cloudflare" in f[0]["detail"]


# ================================================================ APIs
OAS3 = {"openapi": "3.0.1", "servers": [{"url": "/api"}], "paths": {"/users": {"get": {}, "post": {}}, "/users/{id}": {"delete": {}, "parameters": []}}}
SW2 = {"swagger": "2.0", "basePath": "/v1/", "paths": {"/pets": {"get": {}}}}


def test_parse_openapi():
    assert apis.parse_openapi(OAS3, "https://a.x.com") == ["DELETE https://a.x.com/api/users/{id}", "GET https://a.x.com/api/users",
                                                          "POST https://a.x.com/api/users"]
    assert apis.parse_openapi(SW2, "https://a.x.com") == ["GET https://a.x.com/v1/pets"]
    assert apis.parse_openapi({"paths": {"/a": {"get": {}}}}) == []     # sin openapi/swagger: no es una spec
    assert apis.parse_openapi([1, 2]) == [] and apis.parse_openapi(None) == []


def test_parse_graphql():
    doc = {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
                                 "types": [{"name": "Query", "fields": [{"name": "me"}, {"name": "users"}]},
                                           {"name": "Mutation", "fields": [{"name": "login"}]}, {"name": "__Type"}]}}}
    assert apis.parse_graphql(doc) == {"query": ["me", "users"], "mutation": ["login"], "types": 2}
    assert apis.parse_graphql({"errors": [{"message": "introspection disabled"}]}) is None


def test_scan_apis(monkeypatch):
    slug = "ywh-apis"
    _seed(slug, [("*.x.com", "wildcard")], {"api.x.com": ("", ["Express"]), "www.x.com": ("", [])}, CLAUDE_FORBIDDEN)
    reqs = []

    def fake_fetch(self, url, limit=0, **kw):
        reqs.append(("GET", url))
        if url == "https://api.x.com/swagger.json":
            b = json.dumps(SW2).encode()
            return FakeResp(200, {}, b), b
        return FakeResp(404), b""

    def fake_request(self, method, url, **kw):
        reqs.append((method, url))
        assert kw["json"] == apis.INTROSPECTION                  # solo la consulta de introspección (lectura)
        if url == "https://www.x.com/graphql":
            return FakeResp(200, {}, json.dumps({"data": {"__schema": {"queryType": {"name": "Q"},
                                                                         "types": [{"name": "Q", "fields": [{"name": "me"}]}]}}}).encode())
        return FakeResp(404)
    monkeypatch.setattr(Ctx, "fetch", fake_fetch)
    monkeypatch.setattr(Ctx, "request", fake_request)
    s = apis.scan(Ctx.build(slug, pol.load(slug)))
    assert s["specs"] == ["https://api.x.com/swagger.json"] and s["graphql"] == ["https://www.x.com/graphql"]
    per_host = {}
    for _, u in reqs:
        per_host[u.split("/")[2]] = per_host.get(u.split("/")[2], 0) + 1
    assert max(per_host.values()) <= len(apis.SPEC_PATHS) + 1
    vals = {r["value"] for r in db().execute("select value from passive where slug=? and kind='api'", (slug,))}
    assert "GET https://api.x.com/v1/pets" in vals and "GRAPHQL query https://www.x.com/graphql me" in vals


# ================================================================ auditoría activa (parsers y comprobaciones)
def test_parsers_auditoria():
    kat = '{"request":{"endpoint":"https://a.x.com/p?id=1"}}\nhttps://a.x.com/b\nbasura\n{"request":{}}'
    assert audit.parse_katana(kat) == ["https://a.x.com/b", "https://a.x.com/p?id=1"]
    assert audit.param_urls(audit.parse_katana(kat)) == ["https://a.x.com/p?id=1"]
    ff = {"results": [{"url": "https://a.x.com/.git/HEAD", "status": 200, "length": 23, "words": 2}, {"status": 200}]}
    assert audit.parse_ffuf(ff) == [{"url": "https://a.x.com/.git/HEAD", "status": 200, "length": 23, "words": 2}]
    nb = '{"host":"a.x.com","ip":"1.2.3.4","port":22}\n{"ip":"1.2.3.5","port":{"Port":8443}}\n{"host":"b","port":"x"}'
    assert audit.parse_naabu(nb) == {("a.x.com", 22), ("1.2.3.5", 8443)}


def test_wordlist_pequena():
    w = audit.words()
    assert 50 < len(w) <= audit.MAX_WORDS and len(set(w)) == len(w)


def test_cabeceras_cors_redirect():
    assert set(audit.missing_headers({"Content-Security-Policy": "frame-ancestors 'none'"})) == {
        "HSTS", "X-Content-Type-Options", "Referrer-Policy"}
    assert "HSTS" not in audit.missing_headers({}, https=False)
    o = audit.EVIL_ORIGIN
    assert audit.cors_verdict({"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"}, o)[0] == "medium"
    assert audit.cors_verdict({"access-control-allow-origin": o}, o)[0] == "low"
    assert audit.cors_verdict({"Access-Control-Allow-Origin": "https://x.com"}, o)[0] is None
    c = audit.redirect_candidates(["https://a.x.com/login?next=/home&x=1", "https://a.x.com/login?next=/b", "https://a.x.com/s?q=1"])
    assert len(c) == 1 and "next=https%3A%2F%2Fexample.org%2Fautohunter" in c[0][1] and "x=1" in c[0][1]
    assert audit.is_open_redirect(302, audit.REDIRECT_TARGET) and not audit.is_open_redirect(302, "/home")
    assert not audit.is_open_redirect(200, audit.REDIRECT_TARGET)


def test_auditoria_sin_herramientas_ni_red(monkeypatch):
    """Sin katana/nuclei/ffuf/naabu en WSL: corre lo de Python, no sale de scope y avisa de lo que falta."""
    slug = "cliente-audit"
    _seed(slug, [("*.acme.com", "wildcard")], {"app.acme.com": ("", [])},
          {"source": "client", "slug": slug, "mode": "activo", "max_rps": 3, "user_agent": "UA-cli"})
    con = db()
    con.execute("insert or ignore into passive(slug,kind,value,source,first_seen) values(?,?,?,?,?)",
                (slug, "param_url", "https://app.acme.com/login?next=/x", "gau", "t"))
    con.execute("insert or ignore into passive(slug,kind,value,source,first_seen) values(?,?,?,?,?)",
                (slug, "param_url", "https://evil.com/login?next=/x", "gau", "t"))
    con.commit()
    monkeypatch.setattr(audit, "_have", lambda name: False)
    monkeypatch.setattr(audit, "headers_tls", lambda ctx, bases: 0)
    urls = []

    def fake_get(self, url, **kw):
        assert self.allows(url)
        urls.append(url)
        if "next=" in url:
            return FakeResp(302, {"Location": audit.REDIRECT_TARGET})
        return FakeResp(200, {"Access-Control-Allow-Origin": kw.get("headers", {}).get("Origin", "")})
    monkeypatch.setattr(Ctx, "get", fake_get)
    s = audit.scan(Ctx.build(slug, pol.load(slug)))
    assert set(s["faltan_herramientas"]) == {"katana", "nuclei", "ffuf", "naabu"} and s["open_redirect"] == 1 and s["cors"] == 2
    assert all("evil.com" not in u for u in urls)
    rules = {r["rule"] for r in db().execute("select rule from findings where slug=?", (slug,))}
    assert {"open-redirect", "cors-origin-reflejado", "cors-origin-null"} <= rules


def test_ctx_no_sale_de_scope():
    slug = "ywh-ctx"
    _seed(slug, [("*.x.com", "wildcard")], {}, CLAUDE_FORBIDDEN)
    with pytest.raises(ValueError):
        Ctx.build(slug, pol.load(slug)).get("https://otra.com/")


def test_fase_en_progreso():
    from ah import progress
    assert "extra" in [k for k, _ in progress.PHASES]


def test_escaneos_extra_salen_por_el_egress_guard(monkeypatch, tmp_path):
    """Con el proxy activo, katana, nuclei -dast, ffuf y las comprobaciones en Python pasan por él."""
    from ah import egress
    from ah.scans import audit
    from ah.scans.base import Ctx
    from ah import core

    class G:
        def url(self, slug, tool):
            return f"http://{slug}:{tool}@172.24.128.1:9999"
    monkeypatch.setattr(egress, "_current", G())
    llamadas = []
    monkeypatch.setattr(core, "wsl_guarded", lambda args, *a, **k: llamadas.append([str(x) for x in args]) or "ok")
    monkeypatch.setattr(core, "to_wsl", lambda p: str(p))          # en el CI (Linux) las rutas no tienen unidad
    monkeypatch.setattr(audit, "_phase", lambda *a, **k: None)
    monkeypatch.setattr("ah.stages.ingest_nuclei", lambda slug, out: 0)

    class Sc:
        def allows(self, h):
            return True
    ctx = Ctx(slug="cliente-px", P={}, scope=Sc(), dir=tmp_path, rps=1)
    audit.crawl(ctx, ["https://a.px.test"])
    audit.dast(ctx, ["https://a.px.test/?q=1"])
    audit.content(ctx, ["https://a.px.test"])
    tools = {c[0].rsplit("/", 1)[-1]: c for c in llamadas}
    assert "http://cliente-px:katana@172.24.128.1:9999" in tools["katana"] and "-proxy" in tools["katana"]
    assert "http://cliente-px:nuclei-dast@172.24.128.1:9999" in tools["nuclei"]
    i = tools["ffuf"].index("-x")
    assert tools["ffuf"][i + 1] == "http://cliente-px:ffuf@172.24.128.1:9999"
    ctx._session = None
    monkeypatch.setattr("requests.Session.request", lambda self, *a, **k: None)
    ctx.request("GET", "https://a.px.test/")
    assert ctx._session.proxies["https"] == "http://cliente-px:python@172.24.128.1:9999"


class _R:
    def __init__(self, status, headers):
        self.status_code, self.headers = status, {k.lower(): v for k, v in headers.items()}
        self.headers = type("H", (dict,), {"get": lambda s, k, d=None: dict.get(s, k.lower(), d)})(self.headers)


def test_login_gate_reconoce_redirecciones_a_login():
    from ah.scans.audit import login_gate
    cf = _R(302, {"Location": "https://wispy-cloud-f57a.cloudflareaccess.com/cdn-cgi/access/login/www.acme.dev?kid=x"})
    assert login_gate(cf, "https://www.acme.dev")
    assert login_gate(_R(302, {"Location": "https://acme.okta.com/app/x/sso/saml"}), "https://app.acme.test")
    assert login_gate(_R(301, {"Location": "/login?next=/"}), "https://app.acme.test")
    assert login_gate(_R(302, {"Location": "https://otra.test/"}), "https://app.acme.test")      # otro dominio
    assert login_gate(_R(301, {"Location": "https://app.acme.test/inicio"}), "https://app.acme.test") is None
    assert login_gate(_R(200, {}), "https://app.acme.test") is None


def test_cors_y_cabeceras_no_reportan_la_puerta_del_login(monkeypatch, tmp_path):
    """Caso Acme: el 302 de Cloudflare Access refleja Origin + credentials y no lleva CSP; no es la app."""
    from ah.scans import audit
    from ah.scans.base import Ctx
    from ah import core
    hallazgos = []
    monkeypatch.setattr(core, "add_finding", lambda con, slug, src, rule, *a: hallazgos.append((src, rule)) or True)
    monkeypatch.setattr(core, "db", lambda: None)

    def fake_get(self, url, headers=None, **k):
        o = (headers or {}).get("Origin", "")
        h = {"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"} if o else {}
        if "gated" in url:
            return _R(302, {"Location": "https://x.cloudflareaccess.com/cdn-cgi/access/login/gated.test", **h})
        return _R(200, h)
    monkeypatch.setattr(Ctx, "get", fake_get)
    monkeypatch.setattr(Ctx, "_wait", lambda self: None)

    class Sc:
        def allows(self, h):
            return True
    ctx = Ctx(slug="cliente-g", P={}, scope=Sc(), dir=tmp_path, rps=1)
    audit.headers_tls(ctx, ["http://gated.test", "http://app.test"])
    audit.cors(ctx, ["http://gated.test", "http://app.test"])
    assert "http://gated.test" in ctx.gated
    assert all("app.test" for _ in hallazgos)
    assert ("audit-cors", "cors-origin-reflejado") in hallazgos            # la app de verdad sí se reporta
    assert len([h for h in hallazgos if h[0] == "audit-cors"]) == 2         # solo app.test (reflejado + null)
    assert len([h for h in hallazgos if h[0] == "audit-headers"]) == 1      # solo app.test
