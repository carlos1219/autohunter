"""Scope: si esto falla, AutoHunter podría mandar tráfico fuera de scope. Ante la duda: FUERA."""
import pytest
from conftest import program
from ah.scope import Scope, host_patterns

W = "web-application"


@pytest.fixture
def nordtel_like():
    return Scope(program(
        [("*.nordtel.se", W), ("nordtel.se", W), ("*.apis.nordtel.se", "api"), ("vimla.se", W),
         ("https://play.google.com/store/apps/details?id=se.nordtel.app&hl=en", "mobile-application-android"),
         ("https://apps.apple.com/se/app/x/id123", "mobile-application-ios")],
        oos=["*.tv.nordtel.se", "*.cust.nordtel.se", "shop.nordtel.se"]))


@pytest.mark.parametrize("host,ok", [
    ("nordtel.se", True), ("www.nordtel.se", True), ("a.b.nordtel.se", True),
    ("x.apis.nordtel.se", True), ("vimla.se", True),
    ("x.tv.nordtel.se", False), ("tv.nordtel.se", False),          # OOS wildcard incluye el propio dominio
    ("a.cust.nordtel.se", False), ("shop.nordtel.se", False),
    ("www.vimla.se", False),                                         # vimla.se es host exacto, no wildcard
    ("evil-nordtel.se", False), ("nordtel.se.evil.com", False), ("nordtel.com", False),
    ("", False), (None, False),
])
def test_allows(nordtel_like, host, ok):
    assert nordtel_like.allows(host) is ok


def test_oos_gana_sobre_scope():
    sc = Scope(program([("*.x.com", W)], oos=["admin.x.com"]))
    assert sc.allows("www.x.com") and not sc.allows("admin.x.com")


def test_moviles_y_repos(nordtel_like):
    assert nordtel_like.android == ["se.nordtel.app"]
    assert len(nordtel_like.ios) == 1
    sc = Scope(program([("https://github.com/Org/repo-a", "application")]))
    assert sc.repos == ["https://github.com/Org/repo-a"] and sc.inc == []


def test_alternativas_entre_parentesis():
    pats = host_patterns("www.shopexample.(de|es|co.uk)")
    assert set(pats) == {"www.shopexample.de", "www.shopexample.es", "www.shopexample.co.uk"}
    assert set(host_patterns("*.vfsglobal.(com|ca)")) == {"*.vfsglobal.com", "*.vfsglobal.ca"}


def test_scope_con_ruta_va_a_revision_manual():
    """`host/app/*` NO puede convertirse en el host entero."""
    sc = Scope(program([("manager.hostexample.com/v3/*", W), ("kdrive.hostexample.com/app/*/preview/*", W)]))
    assert not sc.allows("manager.hostexample.com")
    assert len(sc.manual) == 2


def test_url_completa_y_espacios_raros():
    sc = Scope(program([("https://auth.example.org/", W), ("*. spaced.io", "wildcard")]))
    assert sc.allows("auth.example.org") and sc.allows("a.spaced.io")


def test_entradas_basura_no_rompen():
    sc = Scope(program([("Domains where GovTech is the registrar", "other"), ("[::1", W), ("10.0.0.0/8", "ip-address")]))
    assert sc.inc == [] or all("." in p for p in sc.inc)
    assert not sc.allows("www.google.com")


def test_roots_y_exact(nordtel_like):
    assert "nordtel.se" in nordtel_like.roots() and "vimla.se" in nordtel_like.exact()


def test_oos_texto_y_login_fuera_de_scope():
    """Caso real de Buildexample: la frase clave estaba en out_of_scope como texto libre, no en las reglas."""
    sc = Scope(program([("app.buildexample.de", W)], oos=[
        "www.buildexample.de",
        "However, any vulnerability discovered in a system or service that requires a login to access is outside the scope of this program.",
        "Buildexample will not provide access credentials to any system, not for testing and also not for issue validation."]))
    assert sc.login_out_of_scope
    assert len(sc.oos_notes) == 2 and sc.exc == ["www.buildexample.de"]
    assert not Scope(program([("x.com", W)], oos=["blog.x.com"])).login_out_of_scope


def test_politica_marca_login_fuera_de_scope():
    from ah import policy as pol
    p = pol.heuristic(program([("app.x.de", W)], oos=["Anything that requires a login is out of scope."]), "u")
    assert p.get("login_out_of_scope") is True


@pytest.mark.parametrize("scopes,oos,host,ok", [
    # Pagoid real: hosts explícitos en scope + OOS comodín general → dentro
    ([("m.pagoid.id", W), ("mgs-gw.m.pagoid.id", W)], ["*.pagoid.id", "webdev.pagoid.id"], "m.pagoid.id", True),
    ([("m.pagoid.id", W)], ["*.pagoid.id"], "otro.pagoid.id", False),
    ([("m.pagoid.id", W)], ["*.pagoid.id", "webdev.pagoid.id"], "webdev.pagoid.id", False),
    # Maison Luxe real: comodín de scope más específico que el OOS → dentro
    ([("*.api.maisonluxe.com", "api")], ["*.maisonluxe.com"], "eu.api.maisonluxe.com", True),
    ([("*.api.maisonluxe.com", "api")], ["*.maisonluxe.com"], "www.maisonluxe.com", False),
    # OOS más específico que el scope sigue excluyendo
    ([("*.x.com", W)], ["*.cust.x.com"], "a.cust.x.com", False),
    ([("*.x.com", W)], ["admin.x.com"], "admin.x.com", False),
    # mismo patrón en scope y OOS → fuera (ante la duda, fuera)
    ([("*.x.com", W)], ["*.x.com"], "a.x.com", False),
])
def test_especificidad_scope_vs_oos(scopes, oos, host, ok):
    assert Scope(program(scopes, oos=oos)).allows(host) is ok
