"""Política: la heurística solo puede PROHIBIR; solo Claude habilita el activo."""
import pytest
from conftest import program
from ah import policy as pol

U = "your_handle"
YWH_STD = "Do not use automated scanners or tools that generate large amount of network traffic."


@pytest.mark.parametrize("rules,expected", [
    ("Automated scanning tools are not allowed on this program.", "forbidden"),
    ("Please do not use automated scanners.", "forbidden"),
    ("No automated scanning, thanks.", "forbidden"),
    ("Scanners are forbidden.", "forbidden"),
    ("Be nice. Report quickly.", "unknown"),
])
def test_heuristica(rules, expected):
    p = pol.heuristic(program([], rules=rules), U)
    assert p["automation"] == expected
    assert p["source"] == "heuristic"
    if expected == "forbidden":
        assert p["passive_probe_ok"] is False


@pytest.mark.parametrize("ua_field,ua,header", [
    ("-BugBounty-trading-demo-31337", "-BugBounty-trading-demo-31337", None),
    ("hostexample-YWH-Bugbounty/<YWH-username>", f"hostexample-YWH-Bugbounty/{U}", None),
    ("Bug-Bounty-Hunter-#YesWeHackUserName#", f"Bug-Bounty-Hunter-{U}", None),
    ("{{your_username}}", U, None),
    ("BBC-YWH-Bugbounty-<your yeswehack pseudo>", f"BBC-YWH-Bugbounty-{U}", None),
    ("user agent or header: YesWeHack: username", "", ("YesWeHack", U)),
])
def test_user_agent(ua_field, ua, header):
    p = pol.heuristic(program([], user_agent=ua_field), U)
    assert p["user_agent"] == ua
    if header:
        assert p["headers"] == {header[0]: header[1]}


def test_rate_limit_acotado():
    assert pol.heuristic(program([], rules="Max 5 requests per second."), U)["max_rps"] == 5
    assert pol.heuristic(program([], rules="up to 100 requests per second"), U)["max_rps"] == 10


@pytest.mark.parametrize("p,ok", [
    ({"source": "heuristic", "automation": "allowed"}, False),     # la heurística nunca habilita
    ({"source": "claude", "automation": "forbidden"}, False),
    ({"source": "claude", "automation": "unknown"}, False),
    ({"source": "claude", "automation": "limited-hold"}, False),
    ({"source": "claude", "automation": "limited"}, True),
    ({"source": "claude", "automation": "allowed"}, True),
    ({"source": "claude", "automation": "allowed", "vpn_required": True}, False),
    ({"source": "claude", "automation": "allowed", "paused": True}, False),
    ({}, False),
])
def test_gate_activo(p, ok):
    assert pol.active_allowed(p) is ok


def test_vpn_detectada():
    assert pol.heuristic(program([], vpn_active=True), U)["vpn_required"] is True


def test_plantilla_ywh_estandar_prohibe():
    assert pol.heuristic(program([], rules=YWH_STD), U)["automation"] in ("forbidden", "unknown")


def test_canario_detecta_freno(monkeypatch):
    from ah import core

    class R:
        def __init__(self, code, headers=None):
            self.status_code, self.headers = code, headers or {}
    for code, hdr, exp in [(429, {}, True), (403, {"Cf-Mitigated": "challenge"}, True), (403, {}, False), (200, {}, False)]:
        monkeypatch.setattr(core.requests, "get", lambda *a, **k: R(code, hdr))
        assert core.canary("https://x", {"user_agent": "UA"}) is exp
