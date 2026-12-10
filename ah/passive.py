"""Recon pasivo máximo: CERO peticiones a la infraestructura del objetivo.

Fuentes: archivos de terceros (Wayback, CommonCrawl, OTX, URLScan vía gau), DNS público
(resolutores 1.1.1.1/8.8.8.8 vía dnsx), Shodan InternetDB (índice ya escaneado por Shodan) y
copias de JS en web.archive.org analizadas con jsluice. Por eso corre en TODOS los programas
inscritos, también en los `forbidden`. Todo resultado se filtra por Scope.allows().
"""
import hashlib, json, re, time
from urllib.parse import urlparse, parse_qsl
import requests
from .core import db, log, now, pdir, wsl, tool, add_finding, DATA
from .scope import Scope

UA = "Mozilla/5.0 (AutoHunter passive recon; archive lookups)"
BLACKLIST = "png,jpg,jpeg,gif,svg,ico,webp,bmp,tif,tiff,css,woff,woff2,ttf,eot,otf,mp4,mp3,avi,mov,webm,pdf"
SENSITIVE_EXT = {"env", "sql", "bak", "backup", "old", "orig", "save", "swp", "zip", "tar", "gz", "tgz", "7z", "rar",
                 "log", "conf", "config", "cfg", "ini", "yml", "yaml", "db", "sqlite", "sqlite3", "pem", "key",
                 "p12", "pfx", "jks", "keystore", "dump", "git", "svn", "htpasswd", "DS_Store"}   # sin xls/xlsx/csv: catálogos públicos
_SEG = r"(?:/|\.[a-z0-9]{1,5}$|$)"       # fin de segmento: evita "console-tables"
SENSITIVE_PATH = re.compile(r"/\.git/|/\.svn/|/\.env|/wp-config|/phpinfo|/server-status|/actuator" + _SEG + r"|/\.aws/|"
                            r"/backups?" + _SEG + r"|/dump" + _SEG + r"|/debug" + _SEG + r"|/console" + _SEG +
                            r"|/\.htpasswd|/config\.(json|js|php)$|/web\.config$", re.I)
API_PATH = re.compile(r"/(api|graphql|gql|rest|v[1-9])(/|$|\?)|swagger|openapi|api-docs|/wsdl|\.asmx", re.I)
VENDOR_JS = re.compile(r"jquery|bootstrap|gtm|googletag|analytics|recaptcha|polyfill|modernizr|lodash|moment|"
                       r"react(-dom)?\.production|vue\.min|angular\.min|hotjar|segment|intercom|zendesk|hubspot|"
                       r"cookie|onetrust|optimizely|newrelic|sentry|datadog|stripe|paypal|facebook|twitter", re.I)
# Servicios con historial de subdomain takeover (lista conservadora de can-i-take-over-xyz)
TAKEOVER = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3", "s3-website": "AWS S3 website", "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service", "cloudapp.net": "Azure Cloud Service", "cloudapp.azure.com": "Azure VM",
    "trafficmanager.net": "Azure Traffic Manager", "blob.core.windows.net": "Azure Blob", "azure-api.net": "Azure API Mgmt",
    "azurefd.net": "Azure Front Door", "azureedge.net": "Azure CDN", "surge.sh": "Surge", "bitbucket.io": "Bitbucket",
    "ghost.io": "Ghost", "myshopify.com": "Shopify", "pantheonsite.io": "Pantheon", "readthedocs.io": "ReadTheDocs",
    "wordpress.com": "WordPress.com", "helpscoutdocs.com": "HelpScout", "statuspage.io": "Statuspage",
    "unbouncepages.com": "Unbounce", "fly.dev": "Fly.io", "netlify.app": "Netlify", "webflow.io": "Webflow",
    "agilecrm.com": "AgileCRM", "freshdesk.com": "Freshdesk", "teamwork.com": "Teamwork", "tilda.ws": "Tilda",
    "smartjobboard.com": "SmartJobBoard", "launchrock.com": "LaunchRock", "uservoice.com": "UserVoice",
}
INTERNETDB_TTL = 7 * 86400
MAX_URLS = 250000                 # techo por programa (tiendas con millones de URLs de producto)


def _store(con, slug, kind, values, source):
    """Inserta valores nuevos en `passive`; devuelve los realmente nuevos."""
    new = []
    for v in values:
        cur = con.execute("insert or ignore into passive(slug,kind,value,source,first_seen) values(?,?,?,?,?)",
                          (slug, kind, v[:1000], source, now()))
        if cur.rowcount:
            new.append(v)
    con.commit()
    return new


def _host(u):
    try:
        return (urlparse(u if "://" in u else "http://" + u).hostname or "").lower()
    except ValueError:
        return ""


# ------------------------------------------------------------------ 1. URLs históricas (gau)
def historical_urls(slug, sc, d):
    out = d / "gau.txt"
    out.unlink(missing_ok=True)
    base = ["--threads", "3", "--timeout", "30", "--blacklist", BLACKLIST,
            "--providers", "wayback,commoncrawl,otx,urlscan"]
    if sc.roots():
        (d / "gau_roots.txt").write_text("\n".join(sc.roots()), encoding="utf-8")
        wsl(["bash", "-c", f"cat '{_wslp(d / 'gau_roots.txt')}' | ~/go/bin/gau --subs {' '.join(base)} | head -n {MAX_URLS} >> '{_wslp(out)}'"], timeout=2400)
    if sc.exact():
        (d / "gau_hosts.txt").write_text("\n".join(sc.exact()), encoding="utf-8")
        wsl(["bash", "-c", f"cat '{_wslp(d / 'gau_hosts.txt')}' | ~/go/bin/gau {' '.join(base)} | head -n {MAX_URLS} >> '{_wslp(out)}'"], timeout=1800)
    urls, seen = [], set()
    if out.exists():
        with out.open(encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i > 2 * MAX_URLS:                # techo de seguridad para dominios enormes
                    break
                u = line.strip()
                if u and u not in seen and sc.allows(_host(u)):
                    seen.add(u)
                    urls.append(u)
    (d / "gau_scope.txt").write_text("\n".join(urls), encoding="utf-8")
    return urls


def classify(urls):
    js, files, params, api = set(), set(), {}, set()
    for u in urls:
        try:
            p = urlparse(u)
        except ValueError:
            continue
        path = p.path or "/"
        last = path.rsplit("/", 1)[-1]
        ext = last.rsplit(".", 1)[-1].lower() if "." in last else ""
        clean = f"{p.scheme}://{p.netloc}{path}"
        if ext == "js":
            js.add(clean)
            continue
        if ext in {e.lower() for e in SENSITIVE_EXT} or SENSITIVE_PATH.search(path):
            files.add(clean)
        if API_PATH.search(path):
            api.add(clean)
        if p.query:
            names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
            if names:
                params.setdefault(f"{p.netloc}{path}?{'&'.join(names)}", u)
    return sorted(js), sorted(files), sorted(params.values())[:5000], sorted(api)[:5000]


# ------------------------------------------------------------------ 2. DNS: CNAME colgantes + IPs
NOT_CLAIMABLE = re.compile(r"\.elb\.amazonaws\.com$|\.cloudfront\.net$|\.awsglobalaccelerator\.com$|"
                           r"\.lithium\.com$|\.akamaiedge\.net$|\.edgekey\.net$|\.fastly\.net$", re.I)


def _base(h):
    parts = h.lower().rstrip(".").split(".")
    return ".".join(parts[-3:]) if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net") else ".".join(parts[-2:])


def not_claimable(host, target):
    """CNAME colgante que un tercero NO puede reclamar: misma organización (vodftp.hostexample.com →
    vodtest.hostexample.ch) o nombres generados por la nube (ELB, CloudFront…)."""
    t = target.lower().rstrip(".")
    if NOT_CLAIMABLE.search(t):
        return True
    return _base(host).split(".")[0] == _base(t).split(".")[0]

def _dangling_cnames(hosts, workers=30):
    """Hosts que no resuelven pero tienen CNAME → [(host, [cnames])]. Resolutores públicos."""
    import dns.resolver
    from concurrent.futures import ThreadPoolExecutor
    res = dns.resolver.Resolver(configure=False)
    res.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    res.lifetime = 6

    def check(h):
        try:
            ans = res.resolve(h, "CNAME", raise_on_no_answer=False)
            cn = [str(r.target).rstrip(".").lower() for r in ans] if ans.rrset else []
        except dns.resolver.NXDOMAIN as e:
            # NXDOMAIN con CNAME en la cadena: el CNAME existe, el destino no
            cn = []
            for resp in (e.responses() or {}).values():
                for rr in resp.answer:
                    if rr.rdtype == dns.rdatatype.CNAME:
                        cn += [str(x.target).rstrip(".").lower() for x in rr]
        except Exception:
            return None
        if not cn:
            return None
        try:
            res.resolve(cn[-1], "A")
            return None                                   # el destino sí resuelve
        except dns.resolver.NXDOMAIN:
            return (h, cn)
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return [x for x in ex.map(check, hosts[:5000]) if x]



def dns_takeover(slug, sc, d, con):
    subs = d / "subs.txt"
    if not subs.exists() or not subs.read_text().strip():
        return [], []
    r = wsl([tool("dnsx"), "-l", subs, "-silent", "-a", "-cname", "-resp", "-json", "-duc", "-rl", "50"], timeout=1800)
    takeovers, ips, resolved = [], set(), set()
    for line in r.stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        host = j.get("host", "")
        if not sc.allows(host):
            continue
        resolved.add(host)
        for ip in j.get("a") or []:
            ips.add(ip)
    # dnsx descarta los NXDOMAIN: justo ahí están los CNAME colgantes. Solo consultas DNS.
    pending = [h for h in subs.read_text(encoding="utf-8").split() if h not in resolved and sc.allows(h)]
    for host, cnames in _dangling_cnames(pending):
        svc = next((name for c in cnames for k, name in TAKEOVER.items() if k in c), None)
        if not svc and not_claimable(host, cnames[-1]):
            continue                          # zona propia o nombre generado por la nube: no se puede reclamar
        detail = {"cname": cnames, "servicio": svc or "desconocido",
                  "nota": "El host tiene CNAME pero el destino no existe (NXDOMAIN). Verificar a mano si el recurso "
                          "se puede reclamar; muchos programas exigen PoC completo (p.ej. TXT con MD5 del usuario)."}
        takeovers.append((host, detail))
        add_finding(con, slug, "takeover-dns", f"cname-colgante:{svc or 'desconocido'}",
                    "high" if svc else "medium", host, json.dumps(detail, ensure_ascii=False))
    _store(con, slug, "ip", sorted(ips), "dnsx")
    return takeovers, sorted(ips)


# ------------------------------------------------------------------ 3. Shodan InternetDB (sin API key)
def _idb_cache():
    p = DATA / "internetdb_cache.json"
    try:
        return p, json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return p, {}


def _private(ip):
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True


def _ip_belongs(c, sc):
    """¿Los datos de Shodan de esta IP son del objetivo y no de un hosting compartido?"""
    hn = [h.lower() for h in (c.get("hostnames") or [])]
    if any(sc.allows(h) for h in hn):
        return True
    return not hn and len(c.get("ports") or []) <= 30


def internetdb(slug, ips, con, sc=None, limit=250):
    path, cache = _idb_cache()
    services, vulns = [], []
    private = [ip for ip in ips if _private(ip)]
    if private:
        _store(con, slug, "private_ip", private, "dnsx")
        add_finding(con, slug, "dns-private-ip", "ip-privada-en-dns-publico", "info", ", ".join(private[:20]),
                    json.dumps({"ips": private[:100], "nota": "Hosts en scope que resuelven a IPs internas: revela "
                                "direccionamiento interno. Informativo salvo que se encadene (p.ej. SSRF)."}, ensure_ascii=False))
    for ip in [i for i in ips if not _private(i)][:limit]:
        c = cache.get(ip)
        if not c or time.time() - c.get("_t", 0) > INTERNETDB_TTL:
            try:
                r = requests.get(f"https://internetdb.shodan.io/{ip}", headers={"User-Agent": UA}, timeout=15)
                c = r.json() if r.status_code == 200 else {}
            except Exception:
                c = {}
            c["_t"] = time.time()
            cache[ip] = c
            time.sleep(1.1)
        if not c.get("ports") or "cdn" in (c.get("tags") or []):
            continue                                    # IPs de CDN: los puertos no son del objetivo
        if sc and not _ip_belongs(c, sc):
            continue                                    # hosting compartido (Fly.io, Zendesk…): no es del objetivo
        services += [f"{ip}:{p}" for p in c["ports"]]
        _store(con, slug, "cpe", [f"{ip} {x}" for x in c.get("cpes", [])], "internetdb")
        if c.get("vulns"):
            vulns += [(ip, v) for v in c["vulns"]]
            add_finding(con, slug, "shodan-cve", f"{len(c['vulns'])} CVE inferidos", "low", ip,
                        json.dumps({"cves": sorted(c["vulns"])[:40], "ports": c.get("ports"), "cpes": c.get("cpes"),
                                    "hostnames": c.get("hostnames"),
                                    "nota": "CVEs que Shodan infiere por banner (sin verificar). Confirmar versión real."},
                                   ensure_ascii=False))
    path.write_text(json.dumps(cache), encoding="utf-8")
    _store(con, slug, "service", services, "internetdb")
    return services, vulns


# ------------------------------------------------------------------ 4. JS archivados + jsluice
def archived_js(slug, sc, d, js_urls, con, limit=40):
    own = [u for u in js_urls if not VENDOR_JS.search(u)]
    pick = sorted(own, key=lambda u: (len(urlparse(u).path), u))[:limit]
    jsdir = d / "passive_js"
    jsdir.mkdir(exist_ok=True)
    got = 0
    for u in pick:
        f = jsdir / (hashlib.sha1(u.encode()).hexdigest()[:16] + ".js")
        if f.exists():
            got += 1
            continue
        try:
            r = requests.get(f"https://web.archive.org/web/2id_/{u}", headers={"User-Agent": UA}, timeout=30, stream=True)
            if r.status_code == 200 and "html" not in r.headers.get("content-type", ""):
                body = r.raw.read(2_000_000, decode_content=True)
                f.write_bytes(b"// source: " + u.encode() + b"\n" + body)
                got += 1
        except Exception:
            pass
        time.sleep(1.0)                                  # cortesía con archive.org
    (jsdir / "_index.json").write_text(json.dumps(pick, indent=0), encoding="utf-8")
    if not got:
        return [], []
    J = _wslp(jsdir)
    ru = wsl(["bash", "-c", f"cd '{J}' && ls *.js >/dev/null 2>&1 && ~/go/bin/jsluice urls *.js"], timeout=900)
    rs = wsl(["bash", "-c", f"cd '{J}' && ls *.js >/dev/null 2>&1 && ~/go/bin/jsluice secrets *.js"], timeout=900)
    src = {}
    for f in jsdir.glob("*.js"):
        try:
            src[f.name] = f.open(encoding="utf-8", errors="replace").readline()[11:].strip()
        except Exception:
            pass
    endpoints = set()
    for line in ru.stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        url = j.get("url", "")
        if url.startswith("/") or (url.startswith("http") and sc.allows(_host(url))):
            endpoints.add(url[:300])
    secrets = []
    for line in rs.stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get("severity") in ("info",):
            continue
        origin = src.get((j.get("filename") or "").split("/")[-1], j.get("filename"))
        secrets.append(j)
        add_finding(con, slug, "jsluice-secret", j.get("kind", "secret"), "medium", origin or "js archivado",
                    json.dumps({"data": j.get("data"), "severity": j.get("severity"),
                                "nota": "Encontrado en una copia ARCHIVADA del JS (puede estar rotado). Verificar a mano."},
                               ensure_ascii=False)[:1800])
    had = con.execute("select count(*) from passive where slug=? and kind='js_endpoint'", (slug,)).fetchone()[0] > 0
    eps = _store(con, slug, "js_endpoint", sorted(endpoints), "jsluice")
    if had and eps:
        from .core import emit
        emit(con, slug, "js_endpoint_new", f"{len(eps)} endpoints nuevos en JS archivado ({now()[:10]})", "\n".join(eps[:200]))
    return sorted(endpoints), secrets


def _wslp(p):
    from .core import to_wsl
    return to_wsl(p)


# ------------------------------------------------------------------ orquestación
def run(slug):
    from .stages import load_program
    sc = Scope(load_program(slug))
    d = pdir(slug)
    con = db()
    t0 = time.time()
    urls = historical_urls(slug, sc, d)
    js, files, params, api = classify(urls)
    for name, items in (("js", js), ("files", files), ("params", params), ("api", api)):
        (d / f"passive_{name}.txt").write_text("\n".join(items), encoding="utf-8")
    from .core import emit
    base = {k: con.execute("select count(*) from passive where slug=? and kind=?", (slug, k)).fetchone()[0] > 0
            for k in ("api", "file", "js_endpoint")}
    _store(con, slug, "js", js, "gau")
    new_files = _store(con, slug, "file", files, "gau")
    _store(con, slug, "param_url", params, "gau")
    new_api = _store(con, slug, "api", api, "gau")
    if base["api"] and new_api:
        emit(con, slug, "api_new", f"{len(new_api)} endpoints API nuevos en archivos ({now()[:10]})", "\n".join(new_api[:200]))
    if base["file"] and new_files:
        emit(con, slug, "file_new", f"{len(new_files)} ficheros sensibles archivados nuevos ({now()[:10]})", "\n".join(new_files[:200]))
    for f in new_files[:200]:
        add_finding(con, slug, "wayback-file", "fichero-sensible-archivado", "low", f,
                    json.dumps({"nota": "URL archivada con extensión/ruta sensible. Puede no existir ya: "
                                        "comprobar a mano con UNA petición y el UA del programa."}, ensure_ascii=False))
    takeovers, ips = dns_takeover(slug, sc, d, con)
    services, vulns = internetdb(slug, ips, con, sc)
    endpoints, secrets = archived_js(slug, sc, d, js, con)
    summary = {"when": now(), "secs": int(time.time() - t0), "urls_historicas": len(urls), "js": len(js),
               "ficheros_sensibles": len(files), "urls_con_parametros": len(params), "api": len(api),
               "takeover_candidatos": len(takeovers), "ips": len(ips), "servicios_shodan": len(services),
               "cves_shodan": len(vulns), "js_endpoints": len(endpoints), "js_secretos": len(secrets)}
    (d / "passive.ok").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    log(f"passive {slug}: " + ", ".join(f"{k}={v}" for k, v in summary.items() if k != "when"))
    return summary
