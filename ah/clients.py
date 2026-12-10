"""Clientes propios: empresas que el operador audita fuera de las plataformas de bug bounty.

Se guardan con la misma forma que un programa de YWH (program.json con `scopes`/`out_of_scope`), así el
pipeline entero (recon, pasivo, móvil, n-day, hallazgos, dossier) funciona sin cambios.

La autorización manda: sin documento firmado (PDF) y dentro de las fechas, la empresa solo recibe recon
PASIVO (cero tráfico a sus servidores). El sondeo ligero o el escaneo activo solo se habilitan si además
El operador lo ha marcado expresamente. Al vencer la fecha, se para solo: la comprobación es en cada uso.
"""
import base64, datetime as dt, json, re
from .core import db, log, now, pdir

PREFIX = "cliente-"
MODES = ("pasivo", "ligero", "activo")          # ligero = 1 GET por host (httpx); activo = nuclei con rps
DOC = "autorizacion.pdf"
MAX_DOC = 10 * 1024 * 1024
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PKG = re.compile(r"^[a-z][\w]*(\.[\w]+)+$")
HOST = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9\-]{0,62}\.)+[a-z]{2,24}$")
IPV4 = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def slugify(name):
    s = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")[:60]
    if not s:
        raise ValueError("pon un nombre de empresa")
    return PREFIX + s


def is_client(slug):
    return bool(slug) and slug.startswith(PREFIX)


def _date(s, field):
    s = (s or "").strip()
    if not DATE.match(s):
        raise ValueError(f"{field}: usa el formato AAAA-MM-DD")
    try:
        return dt.date.fromisoformat(s).isoformat()
    except ValueError:
        raise ValueError(f"{field}: fecha no válida")


def parse_targets(text):
    """'*.x.es, app.x.es\\n1.2.3.4 com.x.app' → entradas de scope con el tipo que entiende Scope."""
    out, bad = [], []
    for raw in re.split(r"[\s,;]+", (text or "").strip().lower()):
        play = re.search(r"play\.google\.com/store/apps/details\?(?:\S*&)?id=([\w.]+)", raw)
        pkg = play.group(1) if play else (raw[8:] if raw.startswith("android:") else None)
        if pkg is not None:                      # un paquete se parece a un dominio: se pide explícito
            if PKG.match(pkg):
                out.append({"scope": pkg, "scope_type": "mobile-application-android"})
            else:
                bad.append(raw)
            continue
        t = re.sub(r"^[a-z]+://", "", raw).split("/")[0]
        if not t:
            continue
        if IPV4.match(t) and all(int(x) <= 255 for x in t.split(".")):
            out.append({"scope": t, "scope_type": "ip-address"})
        elif HOST.match(t):
            out.append({"scope": t, "scope_type": "wildcard" if t.startswith("*.") else "web-application"})
        else:
            bad.append(raw)
    if bad:
        raise ValueError("no entiendo estas entradas: " + ", ".join(bad[:5]))
    return out


def write(slug, c):
    (pdir(slug) / "client.json").write_text(json.dumps(c, indent=1, ensure_ascii=False), encoding="utf-8")


CRITICAL = ("scope", "out_of_scope", "valid_from", "valid_to", "mode", "max_rps", "contact")


def load(slug):
    f = pdir(slug) / "client.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


def authorized(c, slug, today=None):
    """¿Hay documento firmado y estamos dentro de las fechas?"""
    if not c or not c.get("doc"):
        return False
    if not (pdir(slug) / DOC).exists():
        return False
    today = (today or dt.date.today()).isoformat()
    return c.get("valid_from", "9999") <= today <= c.get("valid_to", "0000")


def status(c, slug, today=None):
    today = (today or dt.date.today()).isoformat()
    if not c.get("doc") or not (pdir(slug) / DOC).exists():
        return "sin documento"
    if today < c.get("valid_from", ""):
        return "aún no vigente"
    if today > c.get("valid_to", ""):
        return "vencida"
    return "en curso"


def policy_for(c, slug):
    """Política equivalente a la de un programa. `active_allowed`/`probe_allowed` vuelven a mirar las
    fechas en cada uso (policy.py), así que esto es solo el punto de partida."""
    return {"source": "client", "slug": slug, "mode": c["mode"],
            "automation": {"activo": "limited", "ligero": "forbidden", "pasivo": "forbidden"}[c["mode"]],
            "passive_probe_ok": c["mode"] in ("ligero", "activo"), "max_rps": c["max_rps"],
            "headers": {}, "user_agent": c.get("user_agent") or "", "forbidden_tests": [],
            "vpn_required": False, "paused": False,
            "notes": f"Cliente propio. Autoriza: {c['contact']}. Vigencia {c['valid_from']} → {c['valid_to']}."}


def save(data):
    """Alta o edición desde el panel. `data`: name, contact, scope, oos, valid_from, valid_to, mode,
    max_rps, user_agent, notes, doc_b64 (PDF opcional en edición)."""
    from . import policy as pol
    slug = slugify(data.get("name"))
    contact = (data.get("contact") or "").strip()[:200]
    if not contact:
        raise ValueError("indica quién autoriza (nombre y cargo)")
    scopes = parse_targets(data.get("scope"))
    if not scopes:
        raise ValueError("el scope está vacío")
    oos = [s["scope"] for s in parse_targets(data.get("oos"))]
    vf, vt = _date(data.get("valid_from"), "válida desde"), _date(data.get("valid_to"), "válida hasta")
    if vt < vf:
        raise ValueError("la fecha final es anterior a la inicial")
    mode = data.get("mode") if data.get("mode") in MODES else "pasivo"
    try:
        rps = max(1, min(int(data.get("max_rps") or 1), 5))
    except (TypeError, ValueError):
        raise ValueError("límite de peticiones no válido")
    d = pdir(slug)
    d.mkdir(parents=True, exist_ok=True)
    prev = load(slug) or {}
    doc = prev.get("doc")
    if data.get("doc_b64"):
        raw = base64.b64decode(data["doc_b64"].split(",")[-1], validate=True)
        if not raw.startswith(b"%PDF-"):
            raise ValueError("la autorización tiene que ser un PDF")
        if len(raw) > MAX_DOC:
            raise ValueError("el PDF pasa de 10 MB")
        (d / DOC).write_bytes(raw)
        doc = {"name": re.sub(r"[^\w.\- ]", "", data.get("doc_name") or DOC)[:120], "uploaded": now(), "bytes": len(raw)}
    shown = [("android:" if s["scope_type"] == "mobile-application-android" else "") + s["scope"] for s in scopes]
    c = {"slug": slug, "name": data["name"].strip()[:120], "contact": contact, "scope": shown,
         "out_of_scope": oos, "valid_from": vf, "valid_to": vt, "mode": mode, "max_rps": rps,
         "user_agent": (data.get("user_agent") or "").strip()[:200], "notes": (data.get("notes") or "").strip()[:2000],
         "doc": doc, "created": prev.get("created") or now(), "updated": now(), "signing": prev.get("signing")}
    if prev and not data.get("doc_b64") and any(prev.get(k) != c[k] for k in CRITICAL):
        # lo firmado ya no coincide con lo que se va a probar: hace falta una autorización nueva
        if c["doc"]:
            log(f"clientes: {slug} cambió el alcance o las condiciones; la autorización anterior deja de valer")
        c["doc"], c["signing"] = None, None
        (d / DOC).unlink(missing_ok=True)
    (d / "client.json").write_text(json.dumps(c, indent=1, ensure_ascii=False), encoding="utf-8")
    program = {"slug": slug, "title": c["name"], "platform": "cliente", "scopes": scopes, "out_of_scope": oos,
               "rules": f"Cliente propio con autorización de {contact} ({vf} → {vt}). Pruebas permitidas: {mode}, "
                        f"máx. {rps} rps. {c['notes']}", "bounty_reward_max": 0, "user_agent": c["user_agent"]}
    (d / "program.json").write_text(json.dumps(program, indent=1, ensure_ascii=False), encoding="utf-8")
    p = pol.load(slug)
    pol.save(slug, {**policy_for(c, slug), "paused": bool(p.get("paused"))})
    con = db()
    con.execute("insert or ignore into programs(slug,title,first_seen,enrolled) values(?,?,?,1)", (slug, c["name"], now()))
    con.execute("update programs set title=?, enrolled=1 where slug=?", (c["name"], slug))
    con.commit()
    log(f"clientes: {'editado' if prev else 'alta de'} {slug} ({mode}, {status(c, slug)})")
    return slug


def all_clients():
    from . import policy as pol
    out = []
    for f in sorted((pdir("x").parent).glob(PREFIX + "*/client.json")):
        c = json.loads(f.read_text(encoding="utf-8"))
        s = c["slug"]
        P = pol.load(s)
        out.append({**c, "status": status(c, s), "paused": bool(P.get("paused")),
                    "active_ok": pol.active_allowed(P), "probe_ok": pol.probe_allowed(P)})
    return out
