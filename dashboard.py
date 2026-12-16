"""Panel de control de YWH AutoHunter — solo en 127.0.0.1.

    python dashboard.py [puerto]   ->  http://127.0.0.1:8765

Las acciones (POST /api/action) exigen el token de sesión que va incrustado en la página
y un Host/Origin local: otra web abierta en tu navegador no puede dispararlas.
"""
import json, os, re, secrets, sqlite3, subprocess, time, sys
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from ah.core import DATA, cfg, NO_WINDOW                       # respeta AH_HOME
from ah import actions, telegram, clients, policy as polmod, platforms, signing
from ah import verify as fpverify                             # menos FP: ruido por plantilla

HTML = ROOT / "dashboard" / "index.html"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 8765
# Solo loopback salvo en el contenedor de demo (AH_BIND=0.0.0.0): allí el puerto se publica únicamente en 127.0.0.1 del host.
BIND = os.environ.get("AH_BIND", "127.0.0.1")
TOKEN = secrets.token_urlsafe(24)
LOCAL_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
SEV = ["critical", "high", "medium", "low", "info"]
_cache = {}


def cached(key, ttl, fn):
    t, v = _cache.get(key, (0, None))
    if time.time() - t > ttl:
        try:
            v = fn()
        except Exception as e:
            v = {"error": str(e)}
        _cache[key] = (time.time(), v)
    return v


def con():
    c = sqlite3.connect(f"file:{DATA / 'hunter.db'}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    c.create_function("pf", 1, platforms.platform_of, deterministic=True)   # filtro por plataforma en SQL
    return c


def _pf(q):
    """?pf=<plataforma> → (' and pf(slug)=?', [pf]). Sin pf (o no válida) → todo."""
    pf = (q or {}).get("pf", [""])[0]
    return (" and pf(slug)=?", [pf]) if pf in platforms.ALL else ("", [])


def rows(sql, *a):
    with con() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


def jload(p, default=None):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return default


# ------------------------------------------------------------ fuentes "lentas"
def running_tools():
    r = subprocess.run(["wsl", "-d", "Ubuntu", "--", "ps", "-eo", "etimes=,args="], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=15, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    out = []
    for l in r.stdout.splitlines():
        m = re.match(r"\s*(\d+)\s+(\S+)(.*)", l)
        if not m:
            continue
        name = Path(m.group(2)).name
        if name in ("subfinder", "dnsx", "httpx", "nuclei", "katana", "apkeep", "osv-scanner", "gitleaks"):
            slug = re.search(r"/programs/([^/]+)/", m.group(3))
            out.append({"tool": name, "secs": int(m.group(1)), "program": slug.group(1) if slug else None})
    py = subprocess.run(["powershell", "-NoProfile", "-Command",
                         "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Select-Object -Expand CommandLine"],
                        capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    hunter = [l.strip() for l in py.stdout.splitlines() if "hunter.py" in l]
    return {"tools": out, "hunter": hunter}


def sched():
    ps = ("$t=Get-ScheduledTask -TaskName 'YWH AutoHunter' -ErrorAction SilentlyContinue;"
          "if($t){$i=$t|Get-ScheduledTaskInfo;"
          "@{state=\"$($t.State)\";last=$i.LastRunTime.ToString('s');next=$i.NextRunTime.ToString('s');result=$i.LastTaskResult}|ConvertTo-Json}")
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=15,
                       stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    return json.loads(r.stdout) if r.stdout.strip() else {"state": "no registrada"}


# ------------------------------------------------------------ API
def overview(q=None):
    w, a = _pf(q)
    sev = {s: 0 for s in SEV}
    for r in rows(f"select severity, count(*) n from findings where 1=1{w} group by severity", *a):
        sev[r["severity"]] = r["n"]
    src = rows(f"select source, count(*) n from findings where 1=1{w} group by source order by n desc", *a)
    log = (DATA / "hunter.log").read_text(encoding="utf-8", errors="replace").splitlines() if (DATA / "hunter.log").exists() else []
    last_watch = next((l[1:20] for l in reversed(log) if "watch:" in l), None)
    q = sorted(p.name for p in (DATA / "llm_queue").glob("*")) if (DATA / "llm_queue").exists() else []
    progs = rows(f"select slug,enrolled,last_recon,last_active from programs where 1=1{w}", *a)
    pols = [jload(DATA / "programs" / p["slug"] / "policy.json", {}) for p in progs if p["enrolled"]]
    return {
        "programs_seen": len(progs),
        "enrolled": sum(p["enrolled"] for p in progs),
        "active_ok": sum(1 for p in pols if polmod.active_allowed(p)),
        "forbidden": sum(1 for p in pols if p.get("automation") == "forbidden"),
        "assets": rows(f"select count(*) n from assets where 1=1{w}", *a)[0]["n"],
        "hosts": rows(f"select count(distinct host) n from assets where 1=1{w}", *a)[0]["n"],
        "findings": sev, "by_source": src,
        "untriaged": rows(f"select count(*) n from findings where queued=0{w}", *a)[0]["n"],
        "queue": q, "last_watch": last_watch,
        "kev_seen": len(json.loads((rows("select v from kv where k='kev_seen'") or [{"v": "[]"}])[0]["v"])),
        "last_nday": json.loads((rows("select v from kv where k='last_nday'") or [{"v": "null"}])[0]["v"]),
        "sched": cached("sched", 30, sched),
        "running": cached("run", 8, running_tools),
        "timeline": rows(f"select substr(first_seen,1,10) d, count(*) n from findings where 1=1{w} group by d order by d desc limit 30", *a),
    }


def programs(q=None):
    pf = (q or {}).get("pf", [""])[0]
    out = []
    counts = {r["slug"]: r for r in rows("select slug, count(*) urls, count(distinct host) hosts from assets group by slug")}
    fc = {}
    for r in rows("select slug, severity, count(*) n from findings group by slug, severity"):
        fc.setdefault(r["slug"], {})[r["severity"]] = r["n"]
    for p in rows("select * from programs order by enrolled desc, first_seen desc, title"):
        if pf in platforms.ALL and platforms.platform_of(p["slug"]) != pf:
            continue
        d = DATA / "programs" / p["slug"]
        prog = jload(d / "program.json", {}) if p["enrolled"] else {}
        pol = jload(d / "policy.json", {})
        pol["_active_ok"] = polmod.active_allowed(pol)
        out.append({**p, "policy": pol, "client": clients.is_client(p["slug"]), "platform": platforms.platform_of(p["slug"]),
                    "bounty_max": prog.get("bounty_reward_max"), "bounty": prog.get("bounty"),
                    "scopes": len(prog.get("scopes") or []), "urls": counts.get(p["slug"], {}).get("urls", 0),
                    "hosts": counts.get(p["slug"], {}).get("hosts", 0), "findings": fc.get(p["slug"], {})})
    return out


def program(slug):
    d = DATA / "programs" / slug
    prog = jload(d / "program.json", {})
    try:
        sys.path.insert(0, str(ROOT))
        from ah.scope import Scope
        sc = Scope(prog)
        scope = {"roots": sc.roots(), "exact": sc.exact(), "oos": sc.exc, "android": sc.android,
                 "ios": sc.ios, "repos": sc.repos, "manual": sc.manual}
    except Exception as e:
        scope = {"error": str(e)}
    passive = {"summary": jload(d / "passive.ok", None), "items": {}}
    for k in ("api", "file", "param_url", "js_endpoint", "service", "private_ip", "js"):
        passive["items"][k] = [r["value"] for r in rows(
            "select value from passive where slug=? and kind=? order by first_seen desc, value limit 40", slug, k)]
        passive["items"][k + "_n"] = rows("select count(*) n from passive where slug=? and kind=?", slug, k)[0]["n"]
    apkdir = d / "apk"
    mobile = {"dir": str(apkdir), "apks": sorted(p.name for p in apkdir.glob("*") if p.suffix.lower() in (".apk", ".xapk", ".apks"))
              if apkdir.exists() else [],
              "analisis": [jload(f, {}) for f in sorted(apkdir.glob("*_analisis.json"))] if apkdir.exists() else []}
    from ah.hunt import plan as hunt_plan
    P = jload(d / "policy.json", {})
    P["_active_ok"] = polmod.active_allowed(P)
    from ah import progress
    from ah.findings import CLOSED, migrate
    migrate()                             # columnas de recurrencia/re-verificación (ah/verify.py)
    assets = rows("select url,host,status,title,server,tech,first_seen,last_seen from assets where slug=? order by host,url", slug)
    CDN = ("cloudflare", "akamai", "fastly", "cloudfront", "imperva", "incapsula", "sucuri", "azure front door")
    hosts = {}
    for a in assets:
        h = hosts.setdefault(a["host"], {"host": a["host"], "urls": 0, "status": set(), "tech": set(), "title": ""})
        h["urls"] += 1
        h["status"].add(a["status"])
        h["title"] = h["title"] or (a["title"] or "")
        for t in json.loads(a["tech"] or "[]"):
            h["tech"].add(t.split(":")[0])
        if a["server"]:
            h["tech"].add(a["server"])
    surface = []
    any_cdn = False
    for h in hosts.values():
        blob = " ".join(h["tech"]).lower()
        h["cdn"] = next((c for c in CDN if c in blob), None)
        any_cdn = any_cdn or bool(h["cdn"])
        surface.append({**h, "status": sorted(s for s in h["status"] if s), "tech": sorted(h["tech"])[:6]})
    for h in surface:                     # "sin CDN" solo importa si el resto del programa sí va detrás de una
        h["no_cdn"] = any_cdn and not h["cdn"]
    surface.sort(key=lambda h: (not h["no_cdn"], h["host"]))
    open_f = rows(f"select id,severity,rule,target,score,source,fp_hint,seen_count from findings where slug=? and coalesce(status,'nuevo') "
                  f"not in ({','.join('?' * len(CLOSED))}) order by score desc, id desc limit 8", slug, *sorted(CLOSED))
    prog = jload(d / "program.json", {})
    last = rows("select last_recon,last_active from programs where slug=?", slug)
    live = {"progress": progress.read(slug), "surface": surface[:60], "open_findings": open_f,
            "kpi": {"hosts": len(hosts), "urls": len(assets),
                    "findings_open": rows(f"select count(*) n from findings where slug=? and coalesce(status,'nuevo') not in "
                                          f"({','.join('?' * len(CLOSED))})", slug, *sorted(CLOSED))[0]["n"],
                    "last_scan": max([x for x in ((last or [{}])[0].get("last_recon"), (last or [{}])[0].get("last_active")) if x] or [None])},
            "pending": [x.strip() for x in re.split(r"(?<=\.)\s+", (prog.get("rules") or "") + " " + ((clients.load(slug) or {}).get("notes") or ""))
                        if re.match(r"(?i)pendiente", x.strip())]}
    live["pending"] = list(dict.fromkeys(live["pending"]))[:5]
    return {"slug": slug, "title": prog.get("title"), "policy": P, "passive": passive, **live,
            "client": clients.load(slug) if clients.is_client(slug) else None,
            "hunt": hunt_plan(slug), "mobile": mobile, "extra_scans": jload(d / "scans.json", {}),
            "scans": _safe(lambda: scans_of({"slug": [slug], "limit": ["6"]}), []),
            "egress": _safe(lambda: egress_of({"slug": [slug]}), None),
            "bounty_max": prog.get("bounty_reward_max"), "scope": scope,
            "assets": rows("select url,status,title,server,tech,first_seen from assets where slug=? order by url", slug),
            "findings": rows("select * from findings where slug=? order by id desc", slug)}


def _safe(fn, default):
    try:
        return fn()
    except Exception:
        return default


def findings(q):
    from ah.findings import migrate, recompute, CLOSED
    c = migrate()
    if not c.execute("select 1 from findings where score is not null and score>0 limit 1").fetchone():
        recompute(c)
    sev, st = q.get("sev", [None])[0], q.get("status", ["abiertos"])[0]
    w, a = _pf(q)
    sql = "select * from findings where 1=1" + w
    if sev:
        sql += " and severity=?"
        a.append(sev)
    if st == "abiertos":
        sql += f" and coalesce(status,'nuevo') not in ({','.join('?' * len(CLOSED))})"
        a += sorted(CLOSED)
    elif st and st != "todos":
        sql += " and status=?"
        a.append(st)
    return rows(sql + " order by score desc, id desc limit 500", *a)


def _replicate(cve):
    cve = (cve or "").strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise ValueError("formato: CVE-AAAA-NNNN")
    from ah.nday import replicate
    o = replicate(cve)
    if o.get("error"):
        raise ValueError(o["error"])
    progs = o["programas"]
    hits = sum(p["en_rango"] for p in progs.values())
    return (f"{cve} (CVSS {o['cvss']}{', KEV' if o['kev'] else ''}{', DoS' if o['dos'] else ''}): "
            f"{hits} URLs en rango en {sum(1 for p in progs.values() if p['en_rango'])} programas"
            f"{' · template nuclei disponible' if o['template_nuclei'] else ''}. Detalle en Novedades.")


def finding_status(b):
    from ah.findings import set_status
    return set_status(b.get("ids") or [], b.get("status"), b.get("note"))


def inventory(q):
    term = (q.get("q", [""])[0] or "").lower()
    w, a = _pf(q)
    assets = rows(f"select slug,url,status,title,server,tech from assets where 1=1{w}", *a)
    tech = {}
    for a in assets:
        for t in json.loads(a["tech"] or "[]"):
            name, _, ver = t.partition(":")
            e = tech.setdefault(name, {"name": name, "count": 0, "versions": set(), "programs": set()})
            e["count"] += 1
            e["programs"].add(a["slug"])
            if ver and len(ver) < 20:
                e["versions"].add(ver)
    top = sorted(tech.values(), key=lambda e: -e["count"])
    top = [{**e, "versions": sorted(e["versions"]), "programs": sorted(e["programs"])} for e in top]
    hits = [a for a in assets if term and term in ((a["tech"] or "") + " " + (a["server"] or "") + " " + a["url"]).lower()]
    return {"tech": top[:80], "hits": hits[:300]}


def logtail(q):
    n = int(q.get("n", ["300"])[0])
    p = DATA / "hunter.log"
    return p.read_text(encoding="utf-8", errors="replace").splitlines()[-n:] if p.exists() else []


def claude():
    qd, td = DATA / "llm_queue", DATA / "triage"
    queue = [{"name": p.name, "size": p.stat().st_size, "mtime": p.stat().st_mtime} for p in sorted(qd.glob("*"))] if qd.exists() else []
    tri = [{"name": p.name, "text": p.read_text(encoding="utf-8", errors="replace")[:8000]}
           for p in sorted(td.glob("*.md"), reverse=True)[:20]] if td.exists() else []
    return {"queue": queue, "triage": tri}


def events(q):
    kind = q.get("kind", [""])[0]
    unseen = q.get("unseen", ["0"])[0] == "1"
    w, a = _pf(q)
    sql = "select * from events where 1=1" + w
    if kind:
        sql += " and kind=?"
        a.append(kind)
    if unseen:
        sql += " and seen=0"
    items = rows(sql + " order by seen asc, substr(ts,1,10) desc, prio desc, id desc limit 400", *a)
    w2, a2 = _pf(q)
    counts = {r["kind"]: r["n"] for r in rows(f"select kind, count(*) n from events where seen=0{w2} group by kind", *a2)}
    return {"items": items, "unseen": sum(counts.values()), "by_kind": counts}


def _client_slug(slug):
    if not slug or not re.fullmatch(r"cliente-[a-z0-9\-]{1,80}", slug) or not clients.load(slug):
        raise ValueError("cliente no válido")
    return slug


def platforms_home():
    """Tarjetas del inicio: estado de cada plataforma + sus cifras (programas, sin triar, novedades)."""
    from ah.findings import CLOSED
    out = []
    for p in platforms.status() + [platforms.client_card()]:
        a = [p["name"]]
        p["open_findings"] = rows(f"select count(*) n from findings where pf(slug)=? and coalesce(status,'nuevo') not in "
                                  f"({','.join('?' * len(CLOSED))})", *a, *sorted(CLOSED))[0]["n"]
        p["unseen"] = rows("select count(*) n from events where pf(slug)=? and seen=0", *a)[0]["n"]
        p["hosts"] = rows("select count(distinct host) n from assets where pf(slug)=?", *a)[0]["n"]
        out.append(p)
    return out


def mark_seen(b):
    ids = [int(i) for i in (b.get("ids") or []) if str(i).isdigit()][:1000]
    c = sqlite3.connect(DATA / "hunter.db", timeout=30)
    if b.get("all"):
        n = c.execute("update events set seen=1 where seen=0").rowcount
    else:
        n = c.executemany("update events set seen=1 where id=?", [(i,) for i in ids]).rowcount
    c.commit()
    return f"{n} novedades marcadas como vistas"


def settings():
    m = cfg().get("mobsf") or {}
    from ah.mobile import play_configured
    from ah import rounds
    return {"telegram": telegram.status(), "run_running": actions.running(), "running": rounds.running(),
            "paused": actions.paused(),
            "google_play": cached("play", 120, play_configured),
            "mobsf": {"url": m.get("url", ""), "configured": bool(m.get("api_key"))},
            "docuseal": signing.status()}


ROUTES = {"/api/overview": overview, "/api/programs": programs,
          "/api/findings": findings, "/api/inventory": inventory, "/api/log": logtail,
          "/api/claude": lambda q: claude(), "/api/settings": lambda q: settings(), "/api/events": events,
          "/api/clients": lambda q: clients.all_clients(), "/api/platforms": lambda q: platforms_home(),
          "/api/noise": lambda q: fpverify.noise(),
          "/api/scans": lambda q: scans_of(q), "/api/egress": lambda q: egress_of(q)}


def _slug_q(q):
    slug = (q.get("slug") or [""])[0]
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{1,120}", slug):
        raise ValueError("slug no válido")
    return slug


def egress_of(q):
    from ah import egress
    return egress.summary(_slug_q(q))


def scans_of(q):
    from ah import history
    return history.scans(_slug_q(q), min(int((q.get("limit") or ["10"])[0] or 10), 50))

ACTIONS = {
    "run":           lambda b: actions.start_run(b.get("ambito")),
    "stop_run":      lambda b: actions.stop_run(b.get("ambito")),
    "enroll":        lambda b: actions.enroll(b.get("slug")),
    "pause":         lambda b: actions.set_paused(b.get("slug"), True),
    "resume":        lambda b: actions.set_paused(b.get("slug"), False),
    "telegram_save": lambda b: telegram.setup((b.get("token") or "").strip(), (b.get("chat_id") or "").strip() or None),
    "telegram_test": lambda b: (telegram.notify("🔔 Prueba desde el panel de AutoHunter"), "Mensaje de prueba enviado")[1],
    "events_seen":   mark_seen,
    "pause_all":     lambda b: actions.set_global_pause(True),
    "resume_all":    lambda b: actions.set_global_pause(False),
    "stop_all":      lambda b: actions.stop_everything(),
    "finding_status": finding_status,
    "noise_rule":    lambda b: fpverify.set_rule(b.get("source"), b.get("rule"), b.get("silence") is True),
    "hunt":          lambda b: actions.hunt(b.get("slug")),
    "replicate":     lambda b: _replicate(b.get("cve", "")),
    "mobsf_save":    lambda b: actions.save_mobsf((b.get("url") or "").strip(), (b.get("api_key") or "").strip()),
    "client_save":   lambda b: actions.save_client(b),
    "platform_save": lambda b: platforms.save_credentials(b.get("platform"), b.get("username"), b.get("token"),
                                                          b.get("enabled", True) is not False),
    "platform_test": lambda b: platforms.test_connection(b.get("platform")),
    "manual_program_save": lambda b: platforms.save_manual(b),
    "sign_send":     lambda b: signing.send(_client_slug(b.get("slug")), b.get("email")),
    "sign_check":    lambda b: signing.check(_client_slug(b.get("slug"))),
    "docuseal_save": lambda b: signing.save_settings(b.get("url"), b.get("api_key"), b.get("auditor_email")),
    "docuseal_test": lambda b: signing.test_connection(),
}
MAX_BODY = {"client_save": 15_000_000}           # el PDF de autorización va en base64


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _local(self):
        # bloquea DNS rebinding: solo se sirve a Host 127.0.0.1/localhost
        return self.headers.get("Host", "") in LOCAL_HOSTS

    def do_POST(self):
        u = urlparse(self.path)
        origin = self.headers.get("Origin", "")
        if (not self._local() or u.path != "/api/action"
                or self.headers.get("X-AH-Token") != TOKEN
                or (origin and urlparse(origin).netloc not in LOCAL_HOSTS)):
            return self._send(403, b'{"error":"forbidden"}', "application/json")
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > max(MAX_BODY.values()):
                return self._send(413, b'{"error":"demasiado grande"}', "application/json")
            body = json.loads(self.rfile.read(n) or b"{}")
            if n > MAX_BODY.get(body.get("action"), 20000):
                return self._send(413, b'{"error":"demasiado grande"}', "application/json")
            fn = ACTIONS.get(body.get("action"))
            if not fn:
                return self._send(400, b'{"error":"accion desconocida"}', "application/json")
            res = fn(body)
            self._send(200, json.dumps({"ok": True, "result": res}, ensure_ascii=False, default=str).encode(), "application/json")
        except Exception as e:
            self._send(400, json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False).encode(), "application/json")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if not self._local():
            return self._send(403, b"forbidden", "text/plain")
        try:
            if u.path in ("/", "/index.html"):
                html = HTML.read_text(encoding="utf-8").replace("__AH_TOKEN__", TOKEN)
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            if u.path in ("/favicon.ico", "/icon.png"):
                f = HTML.parent / ("autohunter.ico" if u.path.endswith("ico") else "autohunter.png")
                return self._send(200, f.read_bytes(), "image/x-icon" if u.path.endswith("ico") else "image/png")
            if u.path.startswith("/api/report/"):
                if q.get("t", [""])[0] != TOKEN:
                    return self._send(403, b"forbidden", "text/plain")
                from ah.findings import draft
                fid = u.path.rsplit("/", 1)[1]
                if not fid.isdigit():
                    return self._send(400, b"id no valido", "text/plain")
                md, name = draft(fid)
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.end_headers()
                self.wfile.write(md.encode("utf-8"))
                return
            if u.path.startswith("/api/client-letter/"):
                if q.get("t", [""])[0] != TOKEN:
                    return self._send(403, b"forbidden", "text/plain")
                from ah import authdoc
                import tempfile
                slug = re.sub(r"[^\w.\-]", "", u.path.rsplit("/", 1)[1])
                c = clients.load(slug) if clients.is_client(slug) else None
                if not c:
                    return self._send(404, b"cliente desconocido", "text/plain")
                tags = q.get("tags", ["0"])[0] == "1"
                with tempfile.TemporaryDirectory() as td:
                    body = Path(authdoc.build(c, Path(td) / "carta.pdf", tags=False, ref=signing.ref(c))).read_bytes()   # la edición gratuita no lee las marcas {{...}}
                if not tags:
                    return self._send(200, body, "application/pdf")
                self.send_response(200)                       # descarga con el nombre que buscará "Enviar a firmar"
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f'attachment; filename="{signing.letter_filename(c)}"')
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if u.path.startswith("/api/client-doc/"):
                if q.get("t", [""])[0] != TOKEN:
                    return self._send(403, b"forbidden", "text/plain")
                slug = re.sub(r"[^\w.\-]", "", u.path.rsplit("/", 1)[1])
                f = DATA / "programs" / slug / clients.DOC
                if not clients.is_client(slug) or not f.exists():
                    return self._send(404, b"sin documento", "text/plain")
                return self._send(200, f.read_bytes(), "application/pdf")
            if u.path.startswith("/api/client-report/"):
                if q.get("t", [""])[0] != TOKEN:
                    return self._send(403, b"forbidden", "text/plain")
                from ah import report
                from urllib.parse import quote
                slug = re.sub(r"[^\w.\-]", "", u.path.rsplit("/", 1)[1])
                c = clients.load(slug) if clients.is_client(slug) else None
                if not c:
                    return self._send(404, b"cliente desconocido", "text/plain")
                body = report.build(slug).read_bytes()
                name = report.filename(c)
                ascii_name = re.sub(r"[^\w.\- ]", "_", name.encode("ascii", "ignore").decode()) or "informe.pdf"
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if u.path.startswith("/api/export/"):
                if q.get("t", [""])[0] != TOKEN:
                    return self._send(403, b"forbidden", "text/plain")
                from ah.export import build
                slug = re.sub(r"[^\w.\-]", "", u.path.rsplit("/", 1)[1])
                if not (DATA / "programs" / slug / "program.json").exists():
                    return self._send(404, b"programa sin datos", "text/plain")
                z = build(slug, diff=q.get("diff", ["0"])[0] == "1")
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{z.name}"')
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(z.read_bytes())
                return
            if u.path.startswith("/api/progress/"):
                from ah import progress
                data = progress.read(re.sub(r"[^\w.\-]", "", u.path.rsplit("/", 1)[1]))
                return self._send(200, json.dumps(data, ensure_ascii=False, default=str).encode(), "application/json")
            if u.path.startswith("/api/program/"):
                data = program(re.sub(r"[^\w.\-]", "", u.path.rsplit("/", 1)[1]))
            elif u.path in ROUTES:
                data = ROUTES[u.path](q)
            else:
                return self._send(404, b"not found", "text/plain")
            self._send(200, json.dumps(data, ensure_ascii=False, default=str).encode(), "application/json")
        except Exception as e:
            self._send(500, json.dumps({"error": str(e)}).encode(), "application/json")


if __name__ == "__main__":
    print(f"Panel en http://127.0.0.1:{PORT}  (datos: {DATA})")
    import os
    if not os.environ.get("AH_NO_BOT"):          # un solo proceso puede hacer polling del bot
        telegram.start_bot()
    ThreadingHTTPServer((BIND, PORT), H).serve_forever()
