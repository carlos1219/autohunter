"""Política de pruebas por programa, derivada de SUS reglas.

Dos niveles:
  1) heurística local (gratis): solo puede PROHIBIR o recoger cabeceras/UA obvias.
  2) lectura de las reglas por Claude (cola en data/llm_queue): es la única que puede
     habilitar escaneo activo. Fail-safe: sin política de Claude -> solo pasivo.
"""
import json, re
from .core import pdir, QUEUE, now

DEFAULT = {
    "source": "none",
    "automation": "unknown",      # allowed | limited | forbidden | unknown
    "passive_probe_ok": True,     # httpx (1 GET por host) permitido
    "max_rps": 2,
    "headers": {},
    "user_agent": "",
    "forbidden_tests": [],
    "vpn_required": False,
    "notes": "",
}

FORBID = [
    r"(automated|automatic)\s+(vulnerability\s+)?(scan\w*|tools?)[^.\n]{0,80}(not\s+(be\s+)?(allowed|permitted|authori[sz]ed)|prohibit|forbid|strictly)",
    r"(do\s+not|don't|must\s+not|never)\s+(use\s+)?(any\s+)?(automated|automatic)\s+(vulnerability\s+)?(scan|tool)",
    r"no\s+automated\s+(scan|tool)",
    r"(scanners?|scanning tools?)\s+(are|is)\s+(not\s+allowed|forbidden|prohibited)",
]
RPS = re.compile(r"(\d+)\s*(requests?|reqs?|req)\s*(per|/|a)\s*(second|sec|s)\b", re.I)
H1_HDR = re.compile(r"X-HackerOne-Research\s*:", re.I)
S0_HDR = re.compile(r"X-Secur0-Username\s*:", re.I)
YWH_HDR = re.compile(r"(X-)?YesWeHack\s*:\s*<?\s*(your[\w\s-]*|username|pseudo|\{?[\w-]+\}?)", re.I)


def heuristic(program, ywh_user):
    p = dict(DEFAULT, headers={}, source="heuristic")
    rules = program.get("rules") or ""
    low = rules.lower()
    if any(re.search(rx, low) for rx in FORBID):
        p["automation"] = "forbidden"
        p["passive_probe_ok"] = False     # hasta que Claude lea las reglas con calma
    m = RPS.search(rules)
    if m:
        p["max_rps"] = max(1, min(int(m.group(1)), 10))
    if H1_HDR.search(rules):
        p["headers"]["X-HackerOne-Research"] = ywh_user
    if S0_HDR.search(rules + " " + (program.get("request_header") or "")):
        p["headers"]["X-Secur0-Username"] = ywh_user
    if YWH_HDR.search(rules):
        name = "X-YesWeHack" if "x-yeswehack" in low else "YesWeHack"
        p["headers"][name] = ywh_user
    ua = (program.get("user_agent") or "").strip()
    if ua:
        m = re.search(r"(X-)?YesWeHack\s*:\s*(\S+)", ua, re.I)
        if m:                                    # "user agent or header: YesWeHack: username"
            p["headers"][("X-" if m.group(1) else "") + "YesWeHack"] = ywh_user
        elif " " not in ua or re.search(r"bug.?bounty|ywh|yeswehack|31337|mozilla", ua, re.I):
            ph = r"(<[^>]*>|\{\{[^}]*\}\}|#[^#]*#|\[[^\]]*\]|\byour[\w -]*?(username|handle|pseudo)\b)"
            p["user_agent"] = re.sub(ph, lambda m: ywh_user if re.search(r"user|name|pseudo|handle", m.group(0), re.I) else m.group(0), ua, flags=re.I)
        else:
            p["notes"] = f"campo user_agent ambiguo: {ua[:200]}"
    from .scope import Scope
    if Scope(program).login_out_of_scope:
        p["login_out_of_scope"] = True
        p["notes"] = "SOLO zonas sin login: lo autenticado está fuera de scope / no dan credenciales."
    if program.get("vpn_active"):
        p["vpn_required"] = True
    return p


def load(slug):
    f = pdir(slug) / "policy.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else dict(DEFAULT)


def save(slug, p):
    (pdir(slug) / "policy.json").write_text(json.dumps(p, indent=1, ensure_ascii=False), encoding="utf-8")


def _client_ok(p):
    """Clientes propios: documento firmado + dentro de fechas, comprobado en cada uso (vence solo)."""
    from . import clients
    slug = p.get("slug") or ""
    return clients.is_client(slug) and clients.authorized(clients.load(slug), slug)


def active_allowed(p):
    if p.get("paused") or p.get("vpn_required"):
        return False
    if p.get("source") == "client":
        return p.get("mode") == "activo" and _client_ok(p)
    return p.get("source") == "claude" and p.get("automation") in ("allowed", "limited")


def probe_allowed(p):
    """Sondeo HTTP ligero (httpx, 1 GET por host)."""
    if p.get("paused"):
        return False
    if p.get("source") == "client":
        return p.get("mode") in ("ligero", "activo") and _client_ok(p)
    return p.get("source") == "claude" and p.get("passive_probe_ok", True)


def _handle(program):
    from .platforms import researcher
    return researcher(program.get("platform") or "ywh")


def enqueue_rules(program):
    """Deja las reglas en cola para que la tarea de Claude genere la política."""
    slug = program["slug"]
    job = {
        "kind": "rules", "slug": slug, "title": program.get("title"), "queued": now(),
        "platform": program.get("platform") or "ywh", "researcher_handle": _handle(program),
        "request_header_field": program.get("request_header"),
        "user_agent_field": program.get("user_agent"), "vpn_active": program.get("vpn_active"),
        "scopes": [s["scope"] for s in program.get("scopes") or []],
        "out_of_scope": program.get("out_of_scope"),
        "non_qualifying": program.get("non_qualifying_vulnerability"),
        "rules": (program.get("rules") or "")[:15000],
        "account_access": (program.get("account_access") or "")[:2000],
        "write_policy_to": str(pdir(slug) / "policy.json"),
    }
    (QUEUE / f"rules_{slug}.json").write_text(json.dumps(job, indent=1, ensure_ascii=False), encoding="utf-8")
