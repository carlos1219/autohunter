"""Motor n-day: versiones detectadas → CVE (NVD), librerías JS vulnerables (retire.js) y `replicate <CVE>`.

Nada de esto envía tráfico al objetivo: NVD y retire.js trabajan sobre el inventario ya recogido
(httpx, JS archivados). Verificar un candidato en vivo es decisión del operador y de la política.
"""
import json, re, time
import requests
from .core import DATA, cfg, db, log, now, pdir, add_finding, emit, wsl, to_wsl, NO_WINDOW

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = 7 * 86400
# Nombre de tecnología (Wappalyzer/httpx) → candidatos vendor:product de CPE
TECH_CPE = {
    "nginx": ["f5:nginx", "nginx:nginx"], "apache http server": ["apache:http_server"],
    "apache tomcat": ["apache:tomcat"], "openresty": ["openresty:openresty"], "php": ["php:php"],
    "wordpress": ["wordpress:wordpress"], "drupal": ["drupal:drupal"], "joomla": ["joomla:joomla\\!"],
    "jquery": ["jquery:jquery"], "jquery ui": ["jqueryui:jquery_ui"], "bootstrap": ["getbootstrap:bootstrap"],
    "angularjs": ["angularjs:angular.js"], "lodash": ["lodash:lodash"], "moment.js": ["momentjs:moment"],
    "microsoft iis": ["microsoft:internet_information_services"], "iis": ["microsoft:internet_information_services"],
    "openssl": ["openssl:openssl"], "grafana": ["grafana:grafana"], "jenkins": ["jenkins:jenkins"],
    "gitlab": ["gitlab:gitlab"], "confluence": ["atlassian:confluence_server", "atlassian:confluence_data_center"],
    "jira": ["atlassian:jira_server", "atlassian:jira_data_center"], "elasticsearch": ["elastic:elasticsearch"],
    "kibana": ["elastic:kibana"], "varnish": ["varnish-cache:varnish"], "haproxy": ["haproxy:haproxy"],
    "envoy": ["envoyproxy:envoy"], "phpmyadmin": ["phpmyadmin:phpmyadmin"], "magento": ["magento:magento"],
    "prestashop": ["prestashop:prestashop"], "vue.js": ["vuejs:vue.js"], "react": ["facebook:react"],
    "next.js": ["vercel:next.js"], "node.js": ["nodejs:node.js"], "express": ["expressjs:express"],
    "keycloak": ["redhat:keycloak"], "okta": [], "debian": [], "ubuntu": [],
}
VERSION_OK = re.compile(r"^\d+(\.\d+){1,3}[a-z0-9\-]{0,10}$", re.I)   # al menos X.Y: descarta hashes, "5", "11"
DOS_RX = re.compile(r"denial of service|\bdos\b|resource exhaustion|uncontrolled resource|infinite loop|crash|"
                    r"excessive (memory|cpu)|rapid reset", re.I)


def _sev(score):
    if score is None:
        return "low"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _metric(cve):
    m = cve.get("metrics", {})
    for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        if m.get(k):
            return m[k][0]["cvssData"].get("baseScore")
    return None


def _desc(cve):
    return next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")


class NVDClient:
    def __init__(self):
        self.path = DATA / "nvd_cache.json"
        try:
            self.cache = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            self.cache = {}
        self.key = ((cfg().get("nvd") or {}).get("api_key") or "").strip()
        self.delay = 0.8 if self.key else 6.5          # límites públicos de NVD
        self._last = 0

    def _get(self, params):
        k = json.dumps(params, sort_keys=True)
        c = self.cache.get(k)
        if c and time.time() - c["_t"] < CACHE_TTL:
            return c["data"]
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        h = {"apiKey": self.key} if self.key else {}
        for attempt in range(3):
            try:
                r = requests.get(NVD, params=params, headers=h, timeout=40)
                self._last = time.time()
                if r.status_code == 200:
                    data = r.json()
                    self.cache[k] = {"_t": time.time(), "data": data}
                    self.path.write_text(json.dumps(self.cache), encoding="utf-8")
                    return data
                if r.status_code in (403, 429, 503):
                    time.sleep(30 * (attempt + 1))
                    continue
                return {}
            except Exception:
                time.sleep(10)
        return {}

    def by_version(self, vendor_product, version):
        data = self._get({"virtualMatchString": f"cpe:2.3:a:{vendor_product}:{version}", "resultsPerPage": 200})
        return [v["cve"] for v in data.get("vulnerabilities", [])]

    def cve(self, cve_id):
        data = self._get({"cveId": cve_id.upper()})
        v = data.get("vulnerabilities", [])
        return v[0]["cve"] if v else None


def _kev_ids():
    try:
        p = DATA / "kev.json"
        if not p.exists() or time.time() - p.stat().st_mtime > 86400:
            p.write_bytes(requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                                       timeout=60).content)
        return {v["cveID"] for v in json.loads(p.read_text(encoding="utf-8"))["vulnerabilities"]}
    except Exception:
        return set()


# ------------------------------------------------------------------ 1. versiones del inventario → CVE
def inventory_versions(slug=None):
    """{(tech_lower, version): {slug: [urls]}} con versiones utilizables."""
    con = db()
    q, a = "select slug,url,tech from assets", ()
    if slug:
        q, a = q + " where slug=?", (slug,)
    out = {}
    for r in con.execute(q, a):
        for t in json.loads(r["tech"] or "[]"):
            name, _, ver = t.partition(":")
            if ver and VERSION_OK.match(ver) and name.lower() in TECH_CPE and TECH_CPE[name.lower()]:
                out.setdefault((name.lower(), ver), {}).setdefault(r["slug"], []).append(r["url"])
    return out


def versions_to_cves(slug=None, nvd=None):
    nvd = nvd or NVDClient()
    kev = _kev_ids()
    con = db()
    inv = inventory_versions(slug)
    total = 0
    for (tech, ver), by_slug in sorted(inv.items()):
        cves = []
        for vp in TECH_CPE[tech]:
            cves = nvd.by_version(vp, ver)
            if cves:
                break
        if not cves:
            continue
        rows = []
        for c in cves:
            d = _desc(c)
            rows.append({"id": c["id"], "cvss": _metric(c), "published": c.get("published", "")[:10],
                         "dos": bool(DOS_RX.search(d)), "kev": c["id"] in kev, "desc": d[:90]})
        useful = [r for r in rows if not r["dos"]]
        if not useful:
            continue                                   # solo DoS: prohibido en todos los programas
        top = max(useful, key=lambda r: (r["kev"], r["cvss"] or 0))
        sev = "high" if top["kev"] and _sev(top["cvss"]) in ("low", "medium") else _sev(top["cvss"])
        useful.sort(key=lambda r: (not r["kev"], -(r["cvss"] or 0)))
        for s, urls in by_slug.items():
            ctx = [r for r in con.execute(f"select server,tech from assets where slug=? and url in ({','.join('?' * len(urls[:5]))})",
                                          (s, *urls[:5]))]
            os_hint = sorted({t for r in ctx for t in json.loads(r["tech"] or "[]")
                              if re.match(r"(ubuntu|debian|centos|red hat|rhel|amazon linux|alma|rocky)", t, re.I)} |
                             {r["server"] for r in ctx if r["server"] and re.search(r"ubuntu|debian|centos|el\d", r["server"], re.I)})
            detail = {"producto": tech, "version": ver, "urls": urls[:5], "n_urls": len(urls), "so_servidor": os_hint,
                      "cves": useful[:8], "cves_total": len(useful), "dos_descartados": len(rows) - len(useful),
                      "nota": "Versión por fingerprint (puede tener backports): confirmar versión real y que el CVE aplica. DoS excluidos."}
            if add_finding(con, s, "nday-version", f"{tech} {ver}", sev, urls[0], json.dumps(detail, ensure_ascii=False)):
                total += 1
    log(f"nday: {total} candidatos nuevos versión→CVE ({len(inv)} combinaciones producto/versión)")
    return total


# ------------------------------------------------------------------ 2. retire.js sobre JS archivados
def retire_archived(slug):
    jsdir = pdir(slug) / "passive_js"
    if not jsdir.exists() or not any(jsdir.glob("*.js")):
        return 0
    out = jsdir / "_retire.json"
    import subprocess
    subprocess.run(["retire", "--path", str(jsdir), "--outputformat", "json", "--outputpath", str(out), "--exitwith", "0"],
                   capture_output=True, text=True, timeout=600, shell=True, stdin=subprocess.DEVNULL,
                   creationflags=NO_WINDOW)
    if not out.exists():
        return 0
    try:
        data = json.loads(out.read_text(encoding="utf-8") or "{}")
    except ValueError:
        return 0
    con, n = db(), 0
    for item in data.get("data", []):
        fpath = item.get("file", "")
        try:
            src = open(fpath, encoding="utf-8", errors="replace").readline()[11:].strip() or fpath
        except Exception:
            src = fpath
        for res in item.get("results", []):
            comp, ver = res.get("component"), res.get("version")
            for v in res.get("vulnerabilities", []):
                ids = v.get("identifiers", {})
                key = (ids.get("CVE") or [ids.get("summary", "")[:60]])[0]
                detail = {"componente": comp, "version": ver, "js": src, "identificadores": ids, "info": v.get("info", [])[:3],
                          "nota": "Librería vulnerable en una copia ARCHIVADA del JS: confirmar que sigue servida "
                                  "y que la función vulnerable es alcanzable (muchos programas no premian 'librería desactualizada')."}
                if add_finding(con, slug, "retire", f"{comp}@{ver} {key}", v.get("severity", "low"), src,
                               json.dumps(detail, ensure_ascii=False)):
                    n += 1
    return n


# ------------------------------------------------------------------ 3. replicate <CVE>
def _vtuple(v):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v)[:4])


def _in_range(ver, m):
    """¿`ver` cae en el rango del cpeMatch de NVD?"""
    crit_ver = m["criteria"].split(":")[5]
    v = _vtuple(ver)
    if crit_ver not in ("*", "-"):
        return _vtuple(crit_ver) == v
    lo_i, lo_e = m.get("versionStartIncluding"), m.get("versionStartExcluding")
    hi_i, hi_e = m.get("versionEndIncluding"), m.get("versionEndExcluding")
    if not any((lo_i, lo_e, hi_i, hi_e)):
        return None                                   # todas las versiones: no concluyente
    return ((not lo_i or v >= _vtuple(lo_i)) and (not lo_e or v > _vtuple(lo_e)) and
            (not hi_i or v <= _vtuple(hi_i)) and (not hi_e or v < _vtuple(hi_e)))


def _nuclei_template(cve_id):
    r = wsl(["bash", "-c", f"ls ~/nuclei-templates/**/{cve_id.upper()}.yaml ~/nuclei-templates/*/*/*/{cve_id.upper()}.yaml "
                           f"~/nuclei-templates/*/*/*/*/{cve_id.upper()}.yaml 2>/dev/null | head -1"], timeout=60)
    return r.stdout.strip() or None


def replicate(cve_id, nvd=None):
    """Dado un CVE: producto(s) afectados → hosts del inventario en rango → candidatos por programa."""
    nvd = nvd or NVDClient()
    c = nvd.cve(cve_id)
    if not c:
        return {"cve": cve_id, "error": "CVE no encontrado en NVD"}
    matches = [m for cfg_ in c.get("configurations", []) for node in cfg_.get("nodes", [])
               for m in node.get("cpeMatch", []) if m.get("vulnerable")]
    vps = {":".join(m["criteria"].split(":")[3:5]) for m in matches}
    techs = [t for t, cands in TECH_CPE.items() if set(cands) & vps]
    desc = _desc(c)
    kev = cve_id.upper() in _kev_ids()
    tpl = _nuclei_template(cve_id)
    con, hits = db(), {}
    for r in con.execute("select slug,url,tech from assets"):
        for t in json.loads(r["tech"] or "[]"):
            name, _, ver = t.partition(":")
            if name.lower() not in techs:
                continue
            ok = None
            if ver and VERSION_OK.match(ver):
                rel = [m for m in matches if ":".join(m["criteria"].split(":")[3:5]) in TECH_CPE[name.lower()]]
                res = [_in_range(ver, m) for m in rel]
                ok = True if any(x is True for x in res) else (None if any(x is None for x in res) else False)
            if ok is not False:
                hits.setdefault(r["slug"], []).append({"url": r["url"], "tech": t, "en_rango": ok})
    from . import policy as pol
    out = {"cve": cve_id.upper(), "cvss": _metric(c), "kev": kev, "dos": bool(DOS_RX.search(desc)),
           "productos": sorted(vps), "tecnologias_inventario": techs, "template_nuclei": tpl,
           "descripcion": desc[:400], "programas": {}}
    for s, hs in hits.items():
        P = pol.load(s)
        confirmed = [h for h in hs if h["en_rango"]]
        out["programas"][s] = {"hosts": hs[:50], "en_rango": len(confirmed), "sin_version": len(hs) - len(confirmed),
                               "activo_permitido": pol.active_allowed(P), "embargo_dias": P.get("nday_embargo_days") or 0}
        title = f"{cve_id.upper()}: {len(confirmed)} URL en rango, {len(hs) - len(confirmed)} sin versión"
        emit(con, s, "nday_match", title, json.dumps(out["programas"][s], ensure_ascii=False)[:3500],
             92 if confirmed and kev else 82 if confirmed else 35)
        if confirmed:
            add_finding(con, s, "nday-replicate", cve_id.upper(), "high" if kev or (_metric(c) or 0) >= 7 else "medium",
                        confirmed[0]["url"], json.dumps({"cve": out["cve"], "cvss": out["cvss"], "kev": kev,
                                                         "hosts": confirmed[:20], "template": tpl,
                                                         "descripcion": desc[:400]}, ensure_ascii=False))
    (DATA / "replicate").mkdir(exist_ok=True)
    (DATA / "replicate" / f"{cve_id.upper()}_{now()[:10]}.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    return out


def run_daily():
    n = versions_to_cves()
    for r in db().execute("select slug from programs where enrolled=1"):
        try:
            n += retire_archived(r["slug"])
        except Exception as e:
            log(f"retire {r['slug']}: {e}")
    return n


__all__ = ["versions_to_cves", "retire_archived", "replicate", "run_daily", "to_wsl"]
