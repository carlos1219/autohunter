"""Motor n-day: rangos de versiones, filtro de versiones y exclusión de DoS."""
import pytest
from ah.nday import _in_range, VERSION_OK, DOS_RX, _sev
from ah.findings import fp_hint


def m(criteria, **r):
    return {"criteria": criteria, "vulnerable": True, **r}


@pytest.mark.parametrize("ver,match,exp", [
    ("2.4.41", m("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", versionStartIncluding="2.4.0", versionEndIncluding="2.4.48"), True),
    ("2.4.49", m("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", versionStartIncluding="2.4.0", versionEndIncluding="2.4.48"), False),
    ("1.22.1", m("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionEndExcluding="1.22.1"), False),
    ("1.22.0", m("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionEndExcluding="1.22.1"), True),
    ("3.6.0", m("cpe:2.3:a:jquery:jquery:3.6.0:*:*:*:*:*:*:*"), True),
    ("3.6.1", m("cpe:2.3:a:jquery:jquery:3.6.0:*:*:*:*:*:*:*"), False),
    ("9.9", m("cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"), None),                 # todas las versiones: no concluyente
    ("2.10.0", m("cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", versionStartExcluding="2.9.9"), True),   # 10 > 9 numérico
])
def test_rangos(ver, match, exp):
    assert _in_range(ver, match) is exp


@pytest.mark.parametrize("v,ok", [("1.22.1", True), ("2.4.68", True), ("1.21.4.1", True), ("7.2.34", True),
                                  ("5", False), ("11", False), ("3225b43f5b2460f104fa3c791986ea3bf8f57823", False)])
def test_versiones_utilizables(v, ok):
    assert bool(VERSION_OK.match(v)) is ok


def test_dos_excluido():
    assert DOS_RX.search("allows remote attackers to cause a denial of service")
    assert DOS_RX.search("HTTP/2 Rapid Reset attack")
    assert not DOS_RX.search("SSRF via mod_proxy allows request forwarding")


def test_severidad_y_backport():
    assert _sev(9.8) == "critical" and _sev(7.0) == "high" and _sev(5) == "medium" and _sev(None) == "low"
    f = {"source": "nday-version", "target": "x", "detail": '{"server":"Apache/2.4.41 (Ubuntu)"}'}
    assert "backports" in fp_hint(f)
