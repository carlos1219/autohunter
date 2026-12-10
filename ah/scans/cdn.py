"""Bypass de CDN (nivel LIGERO): hosts de la misma marca que NO van detrás de la CDN que usan los demás.

Caso real (Acme): `api.acme.com` detrás de Cloudflare, pero `api.acme.dev` y `api.acme.es` iban
directos al origen con la misma API → el WAF/rate-limit de la CDN no protege nada.

Tráfico: resolución DNS (CNAME + A) de los hosts en scope y, por cada candidato, UN GET al candidato y UN GET
a su "gemelo" protegido para comparar. Nada más.
"""
import hashlib, ipaddress, re
from collections import Counter

from . import Scan, register
from .base import host_of

# CNAME → CDN
CNAME_CDN = [
    ("cloudflare", ("cdn.cloudflare.net", "cloudflare.net", "cloudflare.com")),
    ("akamai", ("akamaiedge.net", "edgekey.net", "edgesuite.net", "akamai.net", "akamaitechnologies.com", "akamaized.net")),
    ("fastly", ("fastly.net", "fastlylb.net", "fastly.com")),
    ("cloudfront", ("cloudfront.net",)),
    ("imperva", ("incapdns.net", "impervadns.net")),
    ("azure front door", ("azurefd.net", "azureedge.net", "trafficmanager.net")),
    ("sucuri", ("sucuri.net", "sucuridns.com")),
    ("stackpath", ("stackpathdns.com", "stackpathcdn.com")),
    ("bunny", ("b-cdn.net",)),
    ("google cloud cdn", ("googlehosted.com",)),
]
# rangos IPv4 publicados por Cloudflare (los A records de un proxy "naranja" no llevan CNAME)
CF_V4 = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]
# cabeceras / tecnologías (httpx -td y `server`) → CDN
HDR_CDN = [
    ("cloudflare", ("cloudflare", "cf-ray", "cf-cache-status")),
    ("akamai", ("akamai", "akamaighost", "x-akamai")),
    ("fastly", ("fastly", "x-served-by: cache-")),
    ("cloudfront", ("cloudfront", "x-amz-cf-id", "x-amz-cf-pop")),
    ("imperva", ("imperva", "incapsula", "x-iinfo", "visid_incap")),
    ("azure front door", ("azure front door", "x-azure-ref")),
    ("sucuri", ("sucuri", "x-sucuri-id")),
]
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "com.br", "com.mx", "com.ar", "com.es",
                "gob.es", "org.es", "co.jp", "co.nz", "co.za", "com.tr", "com.sg", "com.hk", "co.in", "co.id", "or.id",
                "com.cn", "com.tw", "co.kr", "com.pl", "co.il", "com.co", "com.pe", "com.ve", "com.ec", "com.uy"}
MAX_CANDIDATES = 30


def base_domain(host):
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def brand(host):
    """'api.acme.dev' → 'acme' (la marca agrupa .com/.es/.dev…)."""
    return base_domain(host).split(".")[0]


def prefix(host):
    b = base_domain(host)
    return host[: -len(b)].rstrip(".") if host != b else ""


def cdn_from_cname(cnames):
    for c in cnames or []:
        c = c.lower().rstrip(".")
        for name, sufs in CNAME_CDN:
            if any(c == s or c.endswith("." + s) for s in sufs):
                return name
    return None


def cdn_from_ips(ips):
    for ip in ips or []:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(a in n for n in CF_V4):
            return "cloudflare"
    return None


def cdn_from_headers(blob):
    """`blob`: texto con server/tecnologías o cabeceras 'k: v' (lo que haya)."""
    low = (blob or "").lower()
    for name, keys in HDR_CDN:
        if any(k in low for k in keys):
            return name
    return None


def headers_blob(headers):
    return "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())


def classify(info):
    """info: {"cname": [...], "ips": [...], "tech": [...], "server": ""} → (cdn|None, señales)."""
    sig = {}
    c = cdn_from_cname(info.get("cname"))
    if c:
        sig["dns_cname"] = c
    i = cdn_from_ips(info.get("ips"))
    if i:
        sig["dns_ip"] = i
    h = cdn_from_headers(" ".join(info.get("tech") or []) + " " + (info.get("server") or ""))
    if h:
        sig["http"] = h
    return (c or i or h), sig


def _public(ips):
    out = []
    for ip in ips or []:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_global:
            out.append(ip)
    return out


def detect(infos):
    """infos: {host: info}. Devuelve los candidatos a bypass: hosts SIN CDN de una marca cuyos otros hosts sí
    van detrás de una. Cada candidato trae su gemelo protegido para comparar y la evidencia DNS/HTTP."""
    cls = {h: classify(i) for h, i in infos.items()}
    groups = {}
    for h in infos:
        groups.setdefault(brand(h), []).append(h)
    out = []
    for b, hs in sorted(groups.items()):
        prot = [h for h in hs if cls[h][0]]
        if not prot:
            continue
        dominant = Counter(cls[h][0] for h in prot).most_common(1)[0][0]
        prot_dom = [h for h in prot if cls[h][0] == dominant]
        for h in sorted(hs):
            if cls[h][0] or not _public(infos[h].get("ips")):
                continue                     # ya va detrás de una CDN, o no resuelve a una IP pública
            pre = prefix(h)
            twins = ([p for p in prot_dom if prefix(p) == pre] or [p for p in prot_dom if prefix(p) in ("", "www")]
                     or prot_dom)
            peer = sorted(twins, key=lambda p: (base_domain(p) != base_domain(h), len(p), p))[0]
            out.append({"host": h, "brand": b, "cdn": dominant, "peer": peer, "same_prefix": prefix(peer) == pre,
                        "evidence": {"host_dns": {"cname": infos[h].get("cname") or [], "ips": infos[h].get("ips") or []},
                                     "host_http": " ".join((infos[h].get("tech") or [])[:6]) + " " + (infos[h].get("server") or ""),
                                     "peer_dns": {"cname": infos[peer].get("cname") or [], "ips": infos[peer].get("ips") or []},
                                     "peer_signals": cls[peer][1]}})
    out.sort(key=lambda c: (not c["same_prefix"], c["host"]))
    return out[:MAX_CANDIDATES]


TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
COOKIE = re.compile(r"(?:^|,\s*)([A-Za-z0-9_\-.]+)=")


def snapshot(resp, body):
    if resp is None:
        return None
    t = TITLE.search(body or b"")
    norm = re.sub(rb"\s+", b" ", re.sub(rb"[0-9a-f]{16,}|\d+", b"", body or b""))[:65536]
    return {"status": resp.status_code, "title": (t.group(1).decode("utf-8", "replace").strip()[:120] if t else ""),
            "length": len(body or b""), "hash": hashlib.sha1(norm).hexdigest()[:12],
            "cookies": sorted(set(COOKIE.findall(resp.headers.get("set-cookie", "")))),
            "powered_by": resp.headers.get("x-powered-by", ""), "location": resp.headers.get("location", ""),
            "ctype": resp.headers.get("content-type", "").split(";")[0], "headers": headers_blob(resp.headers)}


def compare(peer, cand):
    """¿Responde el candidato como su gemelo protegido? → (veredicto, motivos)."""
    if not cand:
        return "sin_respuesta", ["el candidato no respondió"]
    if not peer:
        return "sin_gemelo", ["el gemelo protegido no respondió"]
    why, score = [], 0
    if cand["hash"] == peer["hash"]:
        why.append("mismo cuerpo")
        score += 3
    if cand["title"] and cand["title"] == peer["title"]:
        why.append(f"mismo título «{cand['title'][:60]}»")
        score += 2
    if cand["status"] == peer["status"]:
        why.append(f"mismo estado {cand['status']}")
        score += 1
    if peer["length"] and abs(cand["length"] - peer["length"]) <= 0.15 * peer["length"]:
        why.append("tamaño parecido")
        score += 1
    shared = set(cand["cookies"]) & set(peer["cookies"])
    if shared:
        why.append("mismas cookies " + ", ".join(sorted(shared)[:4]))
        score += 2
    if cand["powered_by"] and cand["powered_by"] == peer["powered_by"]:
        why.append(f"mismo X-Powered-By {cand['powered_by'][:40]}")
        score += 1
    if cand["ctype"] and cand["ctype"] == peer["ctype"] and "json" in cand["ctype"]:
        why.append("misma API JSON")
        score += 1
    return ("misma_app" if score >= 3 else "distinta"), why


def resolve(host, resolver=None):
    """CNAME (cadena) + A de un host con dnspython. Solo DNS, cero tráfico al objetivo."""
    import dns.resolver
    r = resolver or dns.resolver.Resolver()
    r.lifetime = 5
    cnames, ips = [], []
    try:
        ans = r.resolve(host, "A")
        ips = sorted({a.to_text() for a in ans})
        for rr in ans.response.answer:
            if rr.rdtype == 5:              # CNAME
                cnames += [x.target.to_text().rstrip(".") for x in rr]
    except Exception:
        pass
    return {"cname": cnames, "ips": ips}


def _url_for(host, asset):
    for u in (asset or {}).get("urls", []):
        if host_of(u) == host and u.startswith("https://"):
            return u.split("#")[0]
    for u in (asset or {}).get("urls", []):
        if host_of(u) == host:
            return u
    return f"https://{host}/"


def scan(ctx):
    from ..core import add_finding, db, log
    import json
    assets = ctx.assets()
    hosts = ctx.hosts()[:600]
    infos = {}
    for h in hosts:
        a = assets.get(h, {})
        infos[h] = {**resolve(h), "tech": a.get("tech", []), "server": a.get("server", "")}
    cands = detect(infos)
    con, res, snaps = db(), [], {}

    def snap(h):                      # 1 GET por host como mucho (el gemelo puede servir a varios candidatos)
        if h not in snaps:
            r, body = ctx.fetch(_url_for(h, assets.get(h)))
            snaps[h] = snapshot(r, body)
        return snaps[h]

    for c in cands:
        cs = snap(c["host"])
        if cs and cdn_from_headers(cs["headers"]):
            continue                    # la respuesta sí lleva marcas de CDN: no es bypass
        ps = snap(c["peer"])
        verdict, why = compare(ps, cs)
        c.update(verdict=verdict, why=why)
        res.append({"host": c["host"], "peer": c["peer"], "cdn": c["cdn"], "verdict": verdict})
        if verdict == "misma_app":
            detail = json.dumps({"resumen": f"{c['host']} responde sin {c['cdn']} como {c['peer']} (que sí va detrás)",
                                 "motivos": why, "dns": c["evidence"], "candidato": {k: v for k, v in cs.items() if k != "headers"},
                                 "gemelo": {k: v for k, v in (ps or {}).items() if k != "headers"},
                                 "cabeceras_candidato": cs["headers"][:800]}, ensure_ascii=False)
            add_finding(con, ctx.slug, "cdn-bypass", "origen-sin-cdn", "medium", c["host"], detail)
    n_same = sum(1 for r in res if r["verdict"] == "misma_app")
    log(f"cdn-bypass {ctx.slug}: {len(hosts)} hosts, {len(cands)} sin CDN, {n_same} con la misma app ({ctx.requests_made} GET)")
    return {"hosts": len(hosts), "sin_cdn": len(cands), "misma_app": n_same, "peticiones": ctx.requests_made,
            "candidatos": res[:20]}


register(Scan("cdn", "Bypass de CDN", "ligero", "todos", scan, every_days=7, tags=("cdn-bypass",)))
