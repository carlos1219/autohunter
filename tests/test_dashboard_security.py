"""El panel solo acepta acciones con token de sesión desde Host/Origin locales."""
import json, threading, http.client
import pytest
import dashboard
from ah import actions


@pytest.fixture(scope="module")
def server():
    srv = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), dashboard.H)
    port = srv.server_address[1]
    dashboard.LOCAL_HOSTS.clear()
    dashboard.LOCAL_HOSTS.update({f"127.0.0.1:{port}", f"localhost:{port}"})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield port
    srv.shutdown()


def req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    return r.status, r.read()


def test_token_incrustado(server):
    st, html = req(server, "GET", "/")
    assert st == 200 and dashboard.TOKEN.encode() in html and b"__AH_TOKEN__" not in html


@pytest.mark.parametrize("headers", [
    {},                                                         # sin token
    {"X-AH-Token": "falso"},                                    # token incorrecto
    {"X-AH-Token": "__TOKEN__", "Origin": "https://evil.com"},  # CSRF desde otra web
    {"X-AH-Token": "__TOKEN__", "Host": "evil.com"},            # DNS rebinding
])
def test_acciones_bloqueadas(server, headers):
    headers = {k: (dashboard.TOKEN if v == "__TOKEN__" else v) for k, v in headers.items()}
    st, _ = req(server, "POST", "/api/action", {"action": "run"}, headers)
    assert st == 403


def test_get_con_host_ajeno(server):
    st, _ = req(server, "GET", "/api/overview", headers={"Host": "attacker.example"})
    assert st == 403


def test_export_exige_token(server):
    st, _ = req(server, "GET", "/api/export/cualquiera")
    assert st == 403


@pytest.mark.parametrize("slug", ["../../etc", "a b", "", "X" * 200, "prog;rm -rf"])
def test_slugs_malos(server, slug):
    st, body = req(server, "POST", "/api/action", {"action": "pause", "slug": slug},
                   {"X-AH-Token": dashboard.TOKEN})
    assert st == 400 and b"slug" in body


def test_mobsf_solo_local():
    with pytest.raises(ValueError):
        actions.save_mobsf("http://evil.com:8000", "k")


def test_accion_desconocida(server):
    st, _ = req(server, "POST", "/api/action", {"action": "rm"}, {"X-AH-Token": dashboard.TOKEN})
    assert st == 400


def test_documento_de_cliente_exige_token(server):
    st, _ = req(server, "GET", "/api/client-doc/cliente-x")
    assert st == 403


def test_cuerpo_grande_solo_para_alta_de_cliente(server):
    big = {"action": "run", "pad": "x" * 30000}
    st, _ = req(server, "POST", "/api/action", big, {"X-AH-Token": dashboard.TOKEN})
    assert st == 413


def test_alta_de_cliente_por_el_panel(server):
    st, body = req(server, "POST", "/api/action",
                   {"action": "client_save", "name": "Panel SL", "contact": "Pepe · CTO", "scope": "*.panel-sl.es",
                    "valid_from": "2026-01-01", "valid_to": "2026-01-31", "mode": "activo"},
                   {"X-AH-Token": dashboard.TOKEN})
    assert st == 200 and "solo recon pasivo" in json.loads(body)["result"]
    st, body = req(server, "GET", "/api/clients")
    assert st == 200 and any(c["slug"] == "cliente-panel-sl" and not c["active_ok"] for c in json.loads(body))


def test_api_filtrada_por_plataforma(server):
    from ah import platforms as PL
    from ah.core import db, add_finding
    PL.save_manual({"platform": "secur0", "name": "Filtro", "scope": "*.filtro.test",
                    "rules": "No automated scanners allowed on this program, be gentle."})
    add_finding(db(), "s0-filtro", "test", "regla", "low", "https://a.filtro.test", "{}")
    st, body = req(server, "GET", "/api/programs?pf=secur0")
    progs = json.loads(body)
    assert st == 200 and progs and all(p["slug"].startswith("s0-") for p in progs)
    st, body = req(server, "GET", "/api/findings?pf=secur0&status=todos")
    assert st == 200 and all(f["slug"].startswith("s0-") for f in json.loads(body))
    st, body = req(server, "GET", "/api/findings?pf=hackerone&status=todos")
    assert json.loads(body) == []
    st, body = req(server, "GET", "/api/overview?pf=secur0")
    assert st == 200 and json.loads(body)["findings"]["low"] >= 1
    st, body = req(server, "GET", "/api/platforms")
    cards = {c["name"]: c for c in json.loads(body)}
    assert {"ywh", "secur0", "hackerone", "intigriti", "cliente"} <= set(cards) and cards["secur0"]["open_findings"] >= 1
