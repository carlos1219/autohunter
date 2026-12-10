"""Auditoría activa (nivel ACTIVO): SOLO clientes con modo `activo` y autorización firmada vigente.

Al rps del cliente y con su UA/cabeceras:
  1. katana -d 2 (crawling) → URLs y URLs con parámetros al inventario pasivo
  2. nuclei -dast sobre las URLs con parámetros (sin dos/intrusive/bruteforce/default-login)
  3. ffuf con una lista PEQUEÑA de contenido común (wordlists/contenido_comun.txt, ≤ 2000 entradas)
  4. TLS y cabeceras de seguridad (Python, 1–2 peticiones por host)
  5. CORS (Origin ajeno y `null`) y open redirect (parámetros tipo `next`/`url`, 1 GET por URL)
  6. naabu top 100 puertos (connect scan, sin root; `-ec` no barre puertos en IPs de CDN)

Para programas de plataformas NO corre nunca salvo que su política lo nombre en `extra_scans` (ver __init__).
Cada paso se puede vetar con `forbidden_tests` (crawl, dast, fuzz, cors, open-redirect, port-scan, tls).
"""
import json, re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import Scan, register
from .base import host_of

WORDLIST = Path(__file__).parent / "wordlists" / "contenido_comun.txt"
MAX_WORDS = 2000
MAX_HOSTS = 15
MAX_REDIRECT_URLS = 40
EVIL_ORIGIN = "https://autohunter-cors-check.example"
REDIRECT_TARGET = "https://example.org/autohunter"
REDIRECT_PARAMS = re.compile(r"^(url|uri|next|redirect|redirect_?ur[il]|redir|return|return_?to|returnurl|return_?url|dest|"
                             r"destination|continue|goto|target|r|u|callback|forward|out|view|to|link|ref)$", re.I)
SEC_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}
DAST_EXCLUDE = "dos,intrusive,bruteforce,brute-force,default-login"


# ================================================================ parsers (puros, con test)
def parse_katana(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                j = json.loads(line)
            except ValueError:
                continue
            u = (j.get("request") or {}).get("endpoint") or j.get("endpoint") or j.get("url")
        else:
            u = line
        if u and u.startswith(("http://", "https://")):
            out.append(u)
    return sorted(set(out))


def parse_ffuf(doc):
    """JSON de ffuf (-of json) → [{'url','status','length'}]."""
    out = []
    for r in (doc or {}).get("results") or []:
        u = r.get("url") or ""
        if u:
            out.append({"url": u, "status": r.get("status"), "length": r.get("length"), "words": r.get("words")})
    return out


def parse_naabu(text):
    """naabu -json → {(host, port)}. Admite `port` entero o {'Port': n} (versiones antiguas)."""
    out = set()
    for line in (text or "").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        port = j.get("port")
        if isinstance(port, dict):
            port = port.get("Port") or port.get("port")
        host = (j.get("host") or j.get("ip") or "").lower()
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if host:
            out.add((host, port))
    return out


def param_urls(urls):
    return sorted({u for u in urls if urlsplit(u).query})


def missing_headers(headers, https=True):
    """Cabeceras de seguridad que faltan (insensible a mayúsculas). Anti-framing vale XFO o CSP frame-ancestors."""
    low = {k.lower(): v for k, v in (headers or {}).items()}
    miss = [name for k, name in SEC_HEADERS.items() if k not in low and (https or k != "strict-transport-security")]
    if "x-frame-options" not in low and "frame-ancestors" not in low.get("content-security-policy", "").lower():
        miss.append("X-Frame-Options/frame-ancestors")
    return miss


def cors_verdict(headers, origin):
    """('medium'|'low'|None, motivo) según cómo responde a un Origin ajeno."""
    low = {k.lower(): v for k, v in (headers or {}).items()}
    acao = (low.get("access-control-allow-origin") or "").strip()
    creds = (low.get("access-control-allow-credentials") or "").strip().lower() == "true"
    if not acao:
        return None, ""
    if acao == origin and creds:
        return "medium", f"refleja Origin {origin} con Allow-Credentials: true"
    if acao == origin:
        return "low", f"refleja Origin {origin} (sin credenciales)"
    if acao == "*" and creds:
        return "low", "ACAO * con Allow-Credentials (los navegadores lo bloquean, pero indica mala configuración)"
    return None, ""


LOGIN_RX = re.compile(r"cloudflareaccess\.com|/cdn-cgi/access/login|\.okta(preview)?\.com|\.auth0\.com|"
                      r"login\.microsoftonline\.com|accounts\.google\.com|/oauth2?/|/sso/|/saml|/realms/[^/]+/protocol|"
                      r"/(login|signin|sign-in|auth/login)(|/|\?)", re.I)


def login_gate(resp, base):
    """Si la respuesta es una redirección a un login (Cloudflare Access, SSO, /login…) o a otro dominio, devuelve
    a dónde va: lo que se ve no es la aplicación sino la puerta, y sus cabeceras/CORS no dicen nada de la app.
    None si es la propia aplicación."""
    if resp is None or not (300 <= getattr(resp, "status_code", 0) < 400):
        return None
    loc = (resp.headers.get("location") or "").strip()
    if not loc:
        return None
    if LOGIN_RX.search(loc):
        return loc
    dest = urlsplit(loc).hostname
    return loc if dest and dest != host_of(base) else None


def redirect_candidates(urls, limit=MAX_REDIRECT_URLS):
    """URLs con un parámetro tipo redirect → (url_original, url_de_prueba con REDIRECT_TARGET)."""
    out, seen = [], set()
    for u in urls:
        s = urlsplit(u)
        qs = parse_qsl(s.query, keep_blank_values=True)
        for i, (k, _) in enumerate(qs):
            if REDIRECT_PARAMS.match(k):
                key = (s.netloc, s.path, k)
                if key in seen:
                    continue
                seen.add(key)
                q2 = qs[:i] + [(k, REDIRECT_TARGET)] + qs[i + 1:]
                out.append((u, urlunsplit((s.scheme, s.netloc, s.path, urlencode(q2), ""))))
                break
        if len(out) >= limit:
            break
    return out


def is_open_redirect(status, location):
    loc = (location or "").strip()
    return status in (301, 302, 303, 307, 308) and (loc.startswith(REDIRECT_TARGET) or loc.startswith("//example.org"))


def words():
    w = [x.strip() for x in WORDLIST.read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")]
    return w[:MAX_WORDS]


# ================================================================ pasos
def _forbids(ctx, *names):
    f = {str(t).lower() for t in ctx.P.get("forbidden_tests") or []}
    return bool(f & set(names))


def _have(name):
    from ..core import tool, wsl
    return wsl(["bash", "-c", f"test -x {tool(name)}"], timeout=60).returncode == 0


def _bases(ctx, assets):
    out = []
    for h in sorted(assets):
        urls = sorted(assets[h]["urls"], key=lambda u: not u.startswith("https://"))
        if urls:
            out.append("/".join(urls[0].split("/", 3)[:3]))
    return out


def _phase(ctx, txt):
    from .. import progress
    progress.phase(ctx.slug, "extra", f"Auditoría activa · {txt} · {ctx.rps:g} req/s")


def crawl(ctx, bases):
    from .. import egress
    from ..core import tool, wsl_guarded, header_args, to_wsl
    out = ctx.dir / "katana.jsonl"
    out.unlink(missing_ok=True)
    lst = ctx.dir / "audit_bases.txt"
    lst.write_text("\n".join(bases), encoding="utf-8")
    _phase(ctx, f"katana -d 2 sobre {len(bases)} webs")
    wsl_guarded([tool("katana"), "-list", lst, "-d", "2", "-rl", str(int(max(1, ctx.rps))), "-c", "3", "-fs", "fqdn",
                 "-silent", "-jsonl", "-o", out, "-timeout", "8"] + header_args(ctx.P) + egress.args(ctx.slug, "katana"),
                bases[0], ctx.P, kill_pattern=to_wsl(out), timeout=3600)
    urls = parse_katana(out.read_text(encoding="utf-8", errors="replace")) if out.exists() else []
    return [u for u in urls if ctx.allows(u)]


def dast(ctx, purls):
    from .. import egress
    from ..core import tool, wsl_guarded, header_args, to_wsl
    from ..stages import ingest_nuclei
    f = ctx.dir / "audit_params.txt"
    f.write_text("\n".join(purls[:500]), encoding="utf-8")
    out = ctx.dir / "nuclei_dast.jsonl"
    extra = [t for t in ctx.P.get("forbidden_tests", []) if str(t).isidentifier()]
    _phase(ctx, f"nuclei -dast sobre {min(len(purls), 500)} URLs con parámetros")
    wsl_guarded([tool("nuclei"), "-l", f, "-dast", "-etags", ",".join([DAST_EXCLUDE] + extra), "-rl", str(int(max(1, ctx.rps))),
                 "-c", "3", "-bs", "3", "-silent", "-jsonl", "-o", out, "-ni", "-duc", "-timeout", "8"] + header_args(ctx.P)
                + egress.args(ctx.slug, "nuclei-dast"),
                purls[0], ctx.P, kill_pattern=to_wsl(out), timeout=2 * 3600)
    return ingest_nuclei(ctx.slug, out)


def content(ctx, bases):
    from .. import egress
    from ..core import add_finding, db, tool, wsl_guarded, header_args, to_wsl
    bases = bases[:MAX_HOSTS]
    wl = ctx.dir / "audit_wordlist.txt"
    wl.write_text("\n".join(words()), encoding="utf-8")
    hl = ctx.dir / "audit_ffuf_hosts.txt"
    hl.write_text("\n".join(bases), encoding="utf-8")
    out = ctx.dir / "ffuf.json"
    out.unlink(missing_ok=True)
    _phase(ctx, f"ffuf ({len(words())} rutas) sobre {len(bases)} webs")
    wsl_guarded([tool("ffuf"), "-u", "HOST/FUZZ", "-w", f"{to_wsl(hl)}:HOST", "-w", f"{to_wsl(wl)}:FUZZ", "-rate", str(int(max(1, ctx.rps))),
                 "-t", "3", "-mc", "200,204,301,302,307,401,403", "-ac", "-ach", "-s", "-of", "json", "-o", out, "-timeout", "8",
                 "-maxtime", "3600"] + header_args(ctx.P) + egress.args(ctx.slug, "ffuf", flag="-x"),
                bases[0], ctx.P, kill_pattern=to_wsl(out), timeout=3700)
    try:
        res = [r for r in parse_ffuf(json.loads(out.read_text(encoding="utf-8"))) if ctx.allows(r["url"])] if out.exists() else []
    except ValueError:
        res = []
    con = db()
    for r in res:
        if r["status"] in (200, 204):
            add_finding(con, ctx.slug, "ffuf", "contenido-expuesto", "info", r["url"],
                        json.dumps({"estado": r["status"], "tamaño": r["length"]}))
    return res


def headers_tls(ctx, bases):
    from ..core import add_finding, db
    import socket, ssl
    con, n = db(), 0
    for b in bases[:MAX_HOSTS]:
        h = host_of(b)
        r = ctx.get(b + "/")
        gate = login_gate(r, b)
        if gate:
            ctx.gated[b] = gate                          # tras un login: sus cabeceras son las de la puerta
        elif r is not None:
            miss = missing_headers(r.headers, b.startswith("https://"))
            if miss:
                n += 1
                add_finding(con, ctx.slug, "audit-headers", "cabeceras-seguridad", "info", b,
                            json.dumps({"faltan": miss}, ensure_ascii=False))
        if not b.startswith("https://"):
            continue
        port = urlsplit(b).port or 443
        ctx._wait()
        try:                                             # certificado y versión negociada (1 handshake)
            c = ssl.create_default_context()
            with socket.create_connection((h, port), timeout=8) as s, c.wrap_socket(s, server_hostname=h) as t:
                ver = t.version()
            if ver in ("TLSv1", "TLSv1.1"):
                add_finding(con, ctx.slug, "audit-tls", "tls-antiguo", "low", f"{h}:{port}", json.dumps({"negociado": ver}))
        except ssl.SSLCertVerificationError as e:
            add_finding(con, ctx.slug, "audit-tls", "certificado-no-valido", "low", f"{h}:{port}", json.dumps({"error": str(e)[:300]}))
        except Exception:
            pass
    return n


def cors(ctx, bases):
    from ..core import add_finding, db
    con, hits = db(), 0
    for b in bases[:MAX_HOSTS]:
        if b in ctx.gated:
            continue
        for origin in (EVIL_ORIGIN, "null"):
            r = ctx.get(b + "/", headers={"Origin": origin})
            if r is None:
                break
            gate = login_gate(r, b)
            if gate:                                     # el reflejo es de la redirección al login, no de la app
                ctx.gated[b] = gate
                break
            sev, why = cors_verdict(r.headers, origin)
            if sev:
                hits += 1
                add_finding(con, ctx.slug, "audit-cors", "cors-origin-reflejado" if origin != "null" else "cors-origin-null",
                            sev, b, json.dumps({"origin": origin, "motivo": why}, ensure_ascii=False))
    return hits


def open_redirect(ctx, purls):
    from ..core import add_finding, db
    con, hits = db(), 0
    for orig, test in redirect_candidates(purls):
        r = ctx.get(test)
        if r is not None and is_open_redirect(r.status_code, r.headers.get("location")):
            hits += 1
            add_finding(con, ctx.slug, "audit-redirect", "open-redirect", "medium", orig,
                        json.dumps({"prueba": test, "location": r.headers.get("location")}, ensure_ascii=False))
    return hits


def ports(ctx, hosts):
    from ..core import add_finding, db, emit, tool, wsl
    from ..passive import _store
    hosts = [h for h in hosts if ctx.allows(h)][:30]
    lst = ctx.dir / "audit_naabu_hosts.txt"
    lst.write_text("\n".join(hosts), encoding="utf-8")
    out = ctx.dir / "naabu.jsonl"
    out.unlink(missing_ok=True)
    # naabu abre conexiones TCP directas (no es HTTP): no puede ir por el egress guard. Solo hosts en scope.
    _phase(ctx, f"naabu top 100 puertos en {len(hosts)} hosts")
    wsl([tool("naabu"), "-list", lst, "-top-ports", "100", "-rate", str(int(max(1, ctx.rps))), "-c", "5", "-s", "c", "-ec",
         "-silent", "-json", "-o", out], timeout=max(1800, int(len(hosts) * 100 / max(1, ctx.rps) * 1.5)))
    found = {(h, p) for h, p in parse_naabu(out.read_text(encoding="utf-8", errors="replace") if out.exists() else "")
             if ctx.allows(h)}
    con = db()
    new = _store(con, ctx.slug, "service", sorted(f"{h}:{p}" for h, p in found), "naabu")
    for s in new:
        if int(s.rsplit(":", 1)[1]) not in (80, 443, 8080, 8443):
            add_finding(con, ctx.slug, "naabu", "puerto-abierto", "info", s, "puerto abierto fuera de 80/443/8080/8443")
            emit(con, ctx.slug, "service_new", f"Puerto abierto: {s}", "naabu top 100")
    return sorted(f"{h}:{p}" for h, p in found)


def scan(ctx):
    from ..core import db, log
    from ..passive import _store
    assets = ctx.assets()
    bases = [b for b in _bases(ctx, assets) if ctx.allows(b)]
    if not bases:
        return {"nota": "sin webs vivas en el inventario (falta el sondeo)"}
    summary, skipped, missing = {}, [], []
    con = db()
    urls = []
    if _forbids(ctx, "crawl", "katana"):
        skipped.append("crawl")
    elif _have("katana"):
        urls = crawl(ctx, bases)
        _store(con, ctx.slug, "crawl_url", urls, "katana")
        summary["crawl_urls"] = len(urls)
    else:
        missing.append("katana")
    known = [r["value"] for r in con.execute("select value from passive where slug=? and kind='param_url'", (ctx.slug,))]
    purls = [u for u in param_urls(urls + known) if ctx.allows(u)]
    _store(con, ctx.slug, "param_url", param_urls(urls), "katana")
    summary["urls_con_parametros"] = len(purls)
    if not purls or _forbids(ctx, "dast", "nuclei"):
        skipped.append("dast")
    elif _have("nuclei"):
        summary["dast_hallazgos"] = dast(ctx, purls)
    else:
        missing.append("nuclei")
    if _forbids(ctx, "fuzz", "ffuf", "bruteforce", "content-discovery"):
        skipped.append("ffuf")
    elif _have("ffuf"):
        summary["ffuf_rutas"] = len(content(ctx, bases))
    else:
        missing.append("ffuf")
    if not _forbids(ctx, "tls", "headers"):
        _phase(ctx, "TLS y cabeceras de seguridad")
        summary["hosts_sin_cabeceras"] = headers_tls(ctx, bases)
    if not _forbids(ctx, "cors"):
        _phase(ctx, "CORS")
        summary["cors"] = cors(ctx, bases)
    if not _forbids(ctx, "open-redirect", "redirect"):
        _phase(ctx, "open redirect")
        summary["open_redirect"] = open_redirect(ctx, purls)
    if _forbids(ctx, "port-scan", "portscan", "naabu"):
        skipped.append("naabu")
    elif _have("naabu"):
        summary["puertos"] = ports(ctx, ctx.hosts())[:40]
    else:
        missing.append("naabu")
    summary.update(omitidos=skipped, faltan_herramientas=missing, peticiones_python=ctx.requests_made,
                   tras_login=sorted(ctx.gated))
    log(f"auditoría {ctx.slug}: {json.dumps(summary, ensure_ascii=False)[:400]}")
    return summary


register(Scan("auditoria", "Auditoría activa", "activo", "clientes", scan, every_days=7,
              tags=("audit", "active-audit")))
