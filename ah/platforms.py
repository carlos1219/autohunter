"""Plataformas de bug bounty además de YesWeHack (capa anti-corrupción).

Cada adaptador traduce los programas de su plataforma al modelo de YWH que ya usa todo el pipeline
(`scopes` con `scope_type`, `out_of_scope`, `rules`, `bounty_reward_max`, `user_agent`, `last_update_at`).
Así `Scope`, la política, el recon y el panel funcionan sin saber de dónde viene el programa.

Credenciales en `config.yaml` (`platforms.<nombre>`), nunca en el repo ni en el panel en claro.
La primera sincronización de una plataforma es LÍNEA BASE: registra sus programas sin inscribir ninguno
(como `hunter.py baseline` en YWH). Solo se cazan los que el operador inscriba o los que aparezcan después.
"""
import hashlib, json, re, time
import requests
from .core import cfg, pdir, log

PREFIX = {"hackerone": "h1-", "intigriti": "int-"}                 # con API: se sincronizan solas
MANUAL = {"secur0": "s0-"}                                         # sin API pública: programas a mano
NAMES = {"ywh": "YesWeHack", "secur0": "Secur0", "hackerone": "HackerOne", "intigriti": "Intigriti",
         "bugcrowd": "Bugcrowd", "cliente": "Mis empresas"}
ALL = ("ywh", "secur0", "hackerone", "intigriti", "bugcrowd", "cliente")
UA = "AutoHunter (researcher tooling)"
NOWEB = "other-noweb"                         # tipo que Scope no interpreta como host: nunca se toca


def platform_of(slug):
    slug = slug or ""
    for name, pre in {**PREFIX, **MANUAL}.items():
        if slug.startswith(pre):
            return name
    return "cliente" if slug.startswith("cliente-") else "ywh"


def conf(name):
    return ((cfg().get("platforms") or {}).get(name)) or {}


def configured(name):
    c = conf(name)
    if name == "hackerone":
        return bool(c.get("username") and c.get("token"))
    if name == "intigriti":
        return bool(c.get("token"))
    return False


def enabled(name):
    return configured(name) and conf(name).get("enabled", True) is not False


def handle_slug(name, handle):
    h = re.sub(r"[^a-z0-9\-]+", "-", str(handle).lower()).strip("-")[:100]
    if not h:
        raise ValueError("nombre de programa vacío")
    return {**PREFIX, **MANUAL}[name] + h


def _hash(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


# ================================================================ HackerOne (Hacker API v1)
H1 = "https://api.hackerone.com/v1/hackers"
H1_TYPES = {"URL": "web-application", "WILDCARD": "wildcard", "IP_ADDRESS": "ip-address", "CIDR": "ip-address",
            "GOOGLE_PLAY_APP_ID": "mobile-application-android", "OTHER_APK": NOWEB,
            "APPLE_STORE_APP_ID": "mobile-application-ios", "SOURCE_CODE": NOWEB}


def _h1_get(path, params=None):
    c = conf("hackerone")
    r = requests.get(H1 + path, params=params, auth=(c["username"], c["token"]),
                     headers={"Accept": "application/json", "User-Agent": UA}, timeout=30)
    if r.status_code == 429:                        # 50 req/min en structured_scopes
        time.sleep(65)
        return _h1_get(path, params)
    r.raise_for_status()
    return r.json()


def h1_normalize(prog, scopes):
    """`prog`: objeto de /programs/{handle}; `scopes`: lista de structured_scopes (attributes)."""
    a = prog.get("attributes") or prog
    handle = a["handle"]
    inc, oos = [], []
    for s in scopes:
        s = s.get("attributes", s)
        ident = (s.get("asset_identifier") or "").strip()
        if not ident:
            continue
        t = H1_TYPES.get(s.get("asset_type"), NOWEB)
        if t == "mobile-application-ios":
            ident = f"https://apps.apple.com/app/{ident}" if "apps.apple.com" not in ident else ident
        if s.get("eligible_for_submission") is False:
            oos.append(ident)
        else:
            inc.append({"scope": ident, "scope_type": t, "bounty": s.get("eligible_for_bounty")})
    p = {"slug": handle_slug("hackerone", handle), "platform": "hackerone", "handle": handle,
         "title": a.get("name") or handle, "url": f"https://hackerone.com/{handle}",
         "rules": a.get("policy") or "", "scopes": inc, "out_of_scope": oos,
         "bounty": bool(a.get("offers_bounties")), "bounty_reward_max": None,
         "user_agent": "", "state": a.get("submission_state")}
    p["last_update_at"] = _hash(p["rules"], inc, oos)
    return p


def h1_list():
    out, page = [], 1
    while True:
        j = _h1_get("/programs", {"page[number]": page, "page[size]": 100})
        for d in j.get("data") or []:
            a = d.get("attributes") or {}
            if a.get("submission_state") not in (None, "open"):
                continue
            out.append({"slug": handle_slug("hackerone", a["handle"]), "handle": a["handle"],
                        "title": a.get("name") or a["handle"], "bounty": bool(a.get("offers_bounties")),
                        "bounty_reward_max": None, "last_update_at": a.get("updated_at") or a.get("started_accepting_at")})
        if not (j.get("links") or {}).get("next"):
            return out
        page += 1
        time.sleep(0.5)


def h1_get(handle):
    prog = (_h1_get(f"/programs/{handle}") or {})
    scopes, page = [], 1
    while True:
        j = _h1_get(f"/programs/{handle}/structured_scopes", {"page[number]": page, "page[size]": 100})
        scopes += j.get("data") or []
        if not (j.get("links") or {}).get("next"):
            break
        page += 1
        time.sleep(1.3)
    return h1_normalize(prog.get("data", prog), scopes)


# ================================================================ Intigriti (Researcher API v1)
INT = "https://api.intigriti.com/external/researcher/v1"
INT_TYPES = {"url": "web-application", "wildcard": "wildcard", "iprange": "ip-address", "ip": "ip-address",
             "android": "mobile-application-android", "ios": "mobile-application-ios"}


def _int_get(path, params=None):
    r = requests.get(INT + path, params=params, timeout=30,
                     headers={"Authorization": f"Bearer {conf('intigriti')['token']}", "Accept": "application/json",
                              "User-Agent": UA})
    r.raise_for_status()
    return r.json()


def _val(x):
    return (x or {}).get("value") if isinstance(x, dict) else x


def int_normalize(prog):
    handle = prog.get("handle") or prog.get("id")
    company = prog.get("companyHandle") or ""
    inc, oos = [], []
    domains = prog.get("domains") or {}
    for d in (domains.get("content") if isinstance(domains, dict) else domains) or []:
        ident = (d.get("endpoint") or "").strip()
        if not ident:
            continue
        typ = re.sub(r"[\s_-]", "", str(_val(d.get("type")) or "")).lower()
        t = INT_TYPES.get(typ, NOWEB)
        if t == "web-application" and "*" in ident:
            t = "wildcard"
        tier = str(_val(d.get("tier")) or "").lower()
        if "out of scope" in tier or tier == "oos":
            oos.append(ident)
        else:
            inc.append({"scope": ident, "scope_type": t, "tier": tier})
    roe = prog.get("rulesOfEngagement") or {}
    roe = roe.get("content", roe) if isinstance(roe, dict) else {}
    req = roe.get("testingRequirements") or {}
    rules = roe.get("description") or ""
    hdr = req.get("requestHeader") or ""
    auto = req.get("automatedTooling")
    extra = []
    if auto is not None:
        extra.append(f"Automated tooling: {_val(auto)}")
    if hdr:
        extra.append(f"Required request header: {hdr}")
    if extra:
        rules = rules + "\n\n" + "\n".join(extra)
    p = {"slug": handle_slug("intigriti", f"{company}-{handle}" if company else handle), "platform": "intigriti",
         "handle": handle, "program_id": prog.get("id"), "title": prog.get("name") or handle,
         "url": f"https://app.intigriti.com/programs/{company}/{handle}/detail" if company else "https://app.intigriti.com",
         "rules": rules, "scopes": inc, "out_of_scope": oos, "user_agent": req.get("userAgent") or "",
         "request_header": hdr, "bounty": bool((prog.get("maxBounty") or {}).get("value")),
         "bounty_reward_max": (prog.get("maxBounty") or {}).get("value")}
    p["last_update_at"] = _hash(p["rules"], inc, oos, p["user_agent"])
    return p


def int_list():
    out, offset = [], 0
    while True:
        j = _int_get("/programs", {"limit": 100, "offset": offset})
        recs = j.get("records") or []
        for r in recs:
            if str(_val(r.get("status")) or "").lower() not in ("", "open"):
                continue
            company, handle = r.get("companyHandle") or "", r.get("handle") or r.get("id")
            out.append({"slug": handle_slug("intigriti", f"{company}-{handle}" if company else handle),
                        "handle": handle, "id": r.get("id"), "title": r.get("name") or handle,
                        "bounty": bool((r.get("maxBounty") or {}).get("value")),
                        "bounty_reward_max": (r.get("maxBounty") or {}).get("value"),
                        "last_update_at": r.get("lastUpdatedAt") or r.get("lastModifiedAt")})
        offset += len(recs)
        if not recs or offset >= (j.get("maxCount") or 0):
            return out
        time.sleep(0.5)


def int_get(item):
    return int_normalize(_int_get(f"/programs/{item['id']}"))


# ================================================================ común
def listing(name):
    return {"hackerone": h1_list, "intigriti": int_list}[name]()


def fetch(name, item):
    """Descarga el detalle, lo normaliza y lo guarda como program.json (con .prev para el diff)."""
    p = h1_get(item["handle"]) if name == "hackerone" else int_get(item)
    d = pdir(p["slug"])
    d.mkdir(parents=True, exist_ok=True)
    cur = d / "program.json"
    if cur.exists():
        (d / "program.prev.json").write_bytes(cur.read_bytes())
    cur.write_text(json.dumps(p, indent=1, ensure_ascii=False), encoding="utf-8")
    return p


def researcher(name):
    """Identificador del investigador para cabeceras/UA que pidan las reglas de cada plataforma."""
    if name == "hackerone":
        return conf("hackerone").get("username") or cfg().get("ywh_username")
    if name in ("intigriti", "secur0"):
        return conf(name).get("username") or cfg().get("ywh_username")
    return cfg().get("ywh_username")


def status():
    from .core import db, kv_get
    con = db()
    out = []
    con.create_function("pf", 1, platform_of, deterministic=True)
    for name in ("ywh", "secur0", "hackerone", "intigriti", "bugcrowd"):
        if name in ("ywh", "secur0"):
            n = con.execute("select count(*), sum(enrolled) from programs where pf(slug)=?", (name,)).fetchone()
            st = "activa" if name == "ywh" else "manual"
        elif name == "bugcrowd":
            n, st = (0, 0), "sin API pública"
        else:
            pre = PREFIX[name]
            n = con.execute("select count(*), sum(enrolled) from programs where slug like ?", (pre + "%",)).fetchone()
            st = ("activa" if enabled(name) else "pausada") if configured(name) else "falta token"
        c = conf(name)
        out.append({"name": name, "label": NAMES[name], "status": st, "programs": n[0] or 0, "enrolled": n[1] or 0,
                    "last_sync": kv_get(con, f"platform_sync:{name}"), "error": kv_get(con, f"platform_err:{name}"),
                    "user": c.get("username", ""),
                    "token_hint": ("…" + str(c["token"])[-4:]) if c.get("token") else ""})
    return out


def client_card():
    from .core import db
    con = db()
    con.create_function("pf", 1, platform_of, deterministic=True)
    n = con.execute("select count(*), sum(enrolled) from programs where pf(slug)='cliente'").fetchone()
    return {"name": "cliente", "label": NAMES["cliente"], "status": "propias", "programs": n[0] or 0,
            "enrolled": n[1] or 0, "last_sync": None, "error": None, "user": "", "token_hint": ""}


def save_manual(data):
    """Alta/edición a mano de un programa de una plataforma sin API (Secur0). Las reglas pegadas van a la
    cola de Claude como en YWH: hasta que Claude las lea, el programa queda en pasivo."""
    from .clients import parse_targets
    from .core import db, now
    from . import stages
    name = data.get("platform")
    if name not in MANUAL:
        raise ValueError("plataforma sin alta manual")
    title = (data.get("name") or "").strip()[:120]
    slug = handle_slug(name, title)
    url = (data.get("url") or "").strip()[:300]
    if url and not re.match(r"^https://[\w.\-]+(/[^\s]*)?$", url):
        raise ValueError("el enlace tiene que empezar por https://")
    scopes = parse_targets(data.get("scope"))
    if not scopes:
        raise ValueError("el scope está vacío")
    oos = [s["scope"] for s in parse_targets(data.get("oos"))]
    rules = (data.get("rules") or "").strip()[:20000]
    if len(rules) < 20:
        raise ValueError("pega las reglas del programa: Claude las lee antes de cualquier prueba activa")
    d = pdir(slug)
    d.mkdir(parents=True, exist_ok=True)
    cur = d / "program.json"
    existed = cur.exists()
    if existed:
        (d / "program.prev.json").write_bytes(cur.read_bytes())
    p = {"slug": slug, "platform": name, "title": title, "url": url, "rules": rules, "scopes": scopes,
         "out_of_scope": oos, "user_agent": (data.get("user_agent") or "").strip()[:200],
         "request_header": (data.get("header") or "").strip()[:200], "bounty_reward_max": None, "manual": True}
    p["last_update_at"] = _hash(rules, scopes, oos, p["user_agent"], p["request_header"])
    cur.write_text(json.dumps(p, indent=1, ensure_ascii=False), encoding="utf-8")
    con = db()
    con.execute("insert or ignore into programs(slug,title,first_seen,enrolled) values(?,?,?,1)", (slug, title, now()))
    con.execute("update programs set title=?, enrolled=1, last_update_at=?, scope_hash=? where slug=?",
                (title, p["last_update_at"], stages._scope_hash(p), slug))
    con.commit()
    stages._on_program_change(p, new=not existed, quiet=True)
    log(f"plataformas: {NAMES[name]} {'editado' if existed else 'alta de'} {slug} (reglas en cola para Claude)")
    return f"{title} guardado en {NAMES[name]}. Hasta que Claude lea sus reglas, solo recon pasivo."


def save_credentials(name, username=None, token=None, enabled_=True):
    from .core import save_cfg
    if name not in PREFIX:
        raise ValueError("plataforma desconocida")
    token = (token or "").strip()
    username = (username or "").strip()
    if token and not re.fullmatch(r"[\w\-.=+/:]{8,400}", token):
        raise ValueError("el token tiene caracteres raros")
    if username and not re.fullmatch(r"[\w\-.]{1,80}", username):
        raise ValueError("usuario no válido")
    cur = dict(conf(name))
    if token:
        cur["token"] = token
    if username or name == "hackerone":
        cur["username"] = username or cur.get("username", "")
    cur["enabled"] = bool(enabled_)
    if name == "hackerone" and not (cur.get("username") and cur.get("token")):
        raise ValueError("HackerOne necesita usuario y API token")
    if name == "intigriti" and not cur.get("token"):
        raise ValueError("Intigriti necesita el token de la Researcher API")
    plats = dict(cfg().get("platforms") or {})
    plats[name] = cur
    save_cfg({"platforms": plats})
    log(f"plataformas: {NAMES[name]} {'activada' if enabled_ else 'pausada'} (credenciales actualizadas)")
    return f"{NAMES[name]} guardada. La próxima ronda registra sus programas como línea base (sin cazar ninguno)."


def test_connection(name):
    if not configured(name):
        raise ValueError("faltan credenciales")
    if name == "hackerone":
        j = _h1_get("/programs", {"page[size]": 1})
        return f"HackerOne responde: {len(j.get('data') or [])} programa(s) en la primera página."
    j = _int_get("/programs", {"limit": 1})
    return f"Intigriti responde: {j.get('maxCount', '?')} programas visibles."
