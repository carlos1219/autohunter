"""Clasificación del recon pasivo y heurísticas del dossier."""
import pytest
from ah.passive import classify, _ip_belongs, _private
from ah.export import _interesting, _rules_digest
from ah.scope import Scope
from conftest import program


@pytest.mark.parametrize("url,sensible", [
    ("https://x.com/.env", True), ("https://x.com/backup.zip", True), ("https://x.com/backups/", True),
    ("https://x.com/actuator/health", True), ("https://x.com/config.json", True), ("https://x.com/console", True),
    ("https://x.com/admin/console/", True), ("https://x.com/.git/config", True), ("https://x.com/db.sql", True),
    ("https://x.com/g/1602/console-tables", False),          # falso positivo real (ShopExample)
    ("https://x.com/debug-mode-shop", False), ("https://x.com/backup-camera-for-cars", False),
    ("https://x.com/products/42", False),
])
def test_ficheros_sensibles(url, sensible):
    assert (url in classify([url])[1]) is sensible


def test_clasificacion_basica():
    js, files, params, api = classify([
        "https://a.com/static/app.js?v=3", "https://a.com/api/v1/users/1", "https://a.com/search?q=1&page=2",
        "https://a.com/search?page=9&q=zz", "https://a.com/graphql"])
    assert js == ["https://a.com/static/app.js"]
    assert len(params) == 1                                   # mismos nombres de parámetro = una entrada
    assert {"https://a.com/api/v1/users/1", "https://a.com/graphql"} <= set(api)


def test_ips():
    assert _private("10.1.2.3") and _private("192.168.0.1") and not _private("8.8.8.8")
    sc = Scope(program([("*.x.com", "wildcard")]))
    assert _ip_belongs({"hostnames": ["api.x.com"], "ports": list(range(100))}, sc)
    assert not _ip_belongs({"hostnames": ["zendesk.com", "foo.zendesk.com"], "ports": [80, 443]}, sc)
    assert not _ip_belongs({"hostnames": [], "ports": list(range(200))}, sc)   # hosting compartido


@pytest.mark.parametrize("asset,ok", [
    ({"url": "https://admin.x.com", "status": 200, "title": ""}, True),
    ({"url": "https://dev-api.x.com", "status": 200, "title": ""}, True),
    ({"url": "https://www.x.com", "status": 401, "title": ""}, True),
    ({"url": "https://www.x.com", "status": 403, "title": "Just a moment..."}, False),
    ({"url": "https://apple.x.com", "status": 200, "title": ""}, False),   # "api" no debe casar con "apple"
    ({"url": "https://shop.x.com/devices", "status": 200, "title": "Shop"}, False),
])
def test_urls_interesantes(asset, ok):
    assert _interesting(asset) is ok


def test_digest_reglas_sin_ruido():
    d = _rules_digest("ExpressVPN operates thousands of servers. Do not use automated scanners. "
                      "We love our users and their privacy.")
    assert d == ["Do not use automated scanners."]


@pytest.mark.parametrize("host,target,nc", [
    ("vodftp.hostexample.com", "vodtest.hostexample.ch", True),                       # zona propia
    ("staging-api.vfsevisa.com", "67a9-default-x.eu-west-2.elb.amazonaws.com", True),
    ("community-staging.medexample.com", "ttprj38622.stage.lithium.com", True),
    ("blog.acme.com", "acme-blog.herokuapp.com", False),
    ("docs.acme.co.uk", "acmedocs.github.io", False),
])
def test_takeover_no_reclamable(host, target, nc):
    from ah.passive import not_claimable
    assert not_claimable(host, target) is nc


def test_xlsx_publico_no_es_sensible():
    assert classify(["https://x.com/static/Products-2025.xlsx", "https://x.com/export.csv"])[1] == []
