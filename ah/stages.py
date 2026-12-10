"""Etapas del pipeline. Todo lo que toca un objetivo pasa por Scope.allows() y la política."""
import hashlib, json, re, datetime as dt
import requests
from .core import (cfg, db, log, notify, pdir, wsl, tool, header_args, add_finding, to_wsl,
                   kv_get, kv_set, QUEUE, now)
from .scope import Scope
from . import policy as pol, egress

API = "https://api.yeswehack.com"
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ================================================================ YWH
def ywh_list():
    out, page = [], 1
    while True:
        r = requests.get(f"{API}/programs", params={"page": page, "resultsPerPage": 50}, timeout=30).json()
        out += r["items"]
        if page >= r["pagination"]["nb_pages"]:
            return out
        page += 1


def ywh_get(slug):
    p = requests.get(f"{API}/programs/{slug}", timeout=30).json()
    cur = pdir(slug) / "program.json"
    if cur.exists():                                   # se guarda la versión anterior para el diff de scope
        (pdir(slug) / "program.prev.json").write_bytes(cur.read_bytes())
    (pdir(slug) / "program.json").write_text(json.dumps(p, indent=1, ensure_ascii=False), encoding="utf-8")
    return p


def load_program(slug):
    return json.loads((pdir(slug) / "program.json").read_text(encoding="utf-8"))


def _scope_hash(p):
    blob = json.dumps([p.get("scopes"), p.get("out_of_scope"), p.get("rules"), p.get("user_agent")], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def watch(baseline=False, only=None):
    """Detecta programas nuevos / con scope o reglas cambiadas. Devuelve slugs a procesar.
    `only`: lista de plataformas a vigilar (None = todas)."""
    c, con = cfg(), db()
    f = c.get("filters") or {}
    todo = []
    for it in (ywh_list() if only is None or "ywh" in only else []):
        if it.get("disabled") or it.get("archived") or it.get("demo"):
            continue
        if f.get("only_bounty") and not it.get("bounty"):
            continue
        if (it.get("bounty_reward_max") or 0) < (f.get("min_reward_max") or 0):
            continue
        slug = it["slug"]
        row = con.execute("select * from programs where slug=?", (slug,)).fetchone()
        if row and row["last_update_at"] == it.get("last_update_at"):
            continue
        p = ywh_get(slug)
        h = _scope_hash(p)
        if not row:
            con.execute("insert into programs(slug,title,last_update_at,scope_hash,first_seen,enrolled) values(?,?,?,?,?,?)",
                        (slug, it["title"], it.get("last_update_at"), h, now(), 0 if baseline else 1))
            con.commit()                          # _on_program_change abre otra conexión: sin esto, "database is locked"
            if not baseline:
                todo.append(slug)
                _on_program_change(p, new=True)
        else:
            con.execute("update programs set last_update_at=?, scope_hash=? where slug=?", (it.get("last_update_at"), h, slug))
            con.commit()
            if h != row["scope_hash"] and row["enrolled"]:
                todo.append(slug)
                _on_program_change(p, new=False)
        con.commit()
    from . import platforms as PL
    for name in ("hackerone", "intigriti"):
        if PL.enabled(name) and (only is None or name in only):
            try:
                todo += _watch_platform(con, name, f)
            except Exception as e:
                from .core import kv_set as _kv
                _kv(con, f"platform_err:{name}", f"{now()[:16]} {str(e)[:200]}")
                log(f"watch {name}: ERROR {e}")
    log(f"watch: {len(todo)} programas a procesar {todo}")
    return todo


def _watch_platform(con, name, f):
    """Como el bucle de YWH para otra plataforma. La 1ª sincronización es línea base: registra sin inscribir."""
    from . import platforms as PL
    first = not kv_get(con, f"platform_sync:{name}")
    todo = []
    for it in PL.listing(name):
        if f.get("only_bounty") and not it.get("bounty"):
            continue
        if (it.get("bounty_reward_max") or 0) < (f.get("min_reward_max") or 0) and it.get("bounty_reward_max") is not None:
            continue
        slug = it["slug"]
        row = con.execute("select * from programs where slug=?", (slug,)).fetchone()
        if row and it.get("last_update_at") and row["last_update_at"] == it.get("last_update_at"):
            continue
        if row and not row["enrolled"] and not first:
            # no inscrito: solo se refresca el listado (sin pedir el detalle, que cuesta peticiones)
            con.execute("update programs set last_update_at=?, title=? where slug=?", (it.get("last_update_at"), it["title"], slug))
            continue
        if not row:
            con.execute("insert into programs(slug,title,last_update_at,scope_hash,first_seen,enrolled) values(?,?,?,?,?,?)",
                        (slug, it["title"], it.get("last_update_at"), None, now(), 0 if first else 1))
            if first:
                continue
            p = PL.fetch(name, it)
            con.execute("update programs set scope_hash=? where slug=?", (_scope_hash(p), slug))
            con.commit()
            todo.append(slug)
            _on_program_change(p, new=True)
        else:
            p = PL.fetch(name, it)
            h = _scope_hash(p)
            con.execute("update programs set last_update_at=?, scope_hash=? where slug=?", (it.get("last_update_at"), h, slug))
            con.commit()
            if h != row["scope_hash"] and row["enrolled"]:
                todo.append(slug)
                _on_program_change(p, new=not row["scope_hash"])
        con.commit()
    kv_set(con, f"platform_sync:{name}", now())
    kv_set(con, f"platform_err:{name}", None)
    log(f"watch {name}: {'línea base registrada' if first else f'{len(todo)} programas a procesar'}")
    return todo


def enroll(slug):
    """Mete un programa existente en el pipeline (para inventario n-day)."""
    con = db()
    from . import platforms as PL
    plat = PL.platform_of(slug)
    if plat == "cliente":
        raise ValueError("los clientes propios se gestionan desde la pestaña Clientes")
    if plat == "ywh":
        p = ywh_get(slug)
    else:
        prev = json.loads((pdir(slug) / "program.json").read_text(encoding="utf-8")) if (pdir(slug) / "program.json").exists() else {}
        handle = prev.get("handle") or slug[len(PL.PREFIX[plat]):]
        item = {"handle": handle, "id": prev.get("program_id")}
        if plat == "intigriti" and not item["id"]:
            item = next((i for i in PL.listing(plat) if i["slug"] == slug), None)
            if not item:
                raise ValueError("programa de Intigriti no encontrado")
        p = PL.fetch(plat, item)
    con.execute("insert or ignore into programs(slug,title,last_update_at,scope_hash,first_seen) values(?,?,?,?,?)",
                (slug, p["title"], p.get("last_update_at"), _scope_hash(p), now()))
    con.execute("update programs set enrolled=1 where slug=?", (slug,))
    con.commit()
    _on_program_change(p, new=True, quiet=True)


def _on_program_change(p, new, quiet=False):
    slug = p["slug"]
    old = pol.load(slug)
    from . import platforms as PL
    h = pol.heuristic(p, PL.researcher(PL.platform_of(slug)))
    if old.get("source") != "claude" or not new:
        pol.save(slug, h)
    pol.enqueue_rules(p)
    sc = Scope(p)
    _scope_events(p, new)
    if not quiet:
        notify(f"{'🆕 NUEVO' if new else '♻️ CAMBIO'} programa {PL.NAMES.get(PL.platform_of(slug), 'YWH')}: {p['title']}\n"
               f"{p.get('url') or 'https://yeswehack.com/programs/' + slug}\n"
               f"bounty max: {p.get('bounty_reward_max')} | {sc.summary()}\n"
               f"heurística reglas: automation={h['automation']} rps={h['max_rps']} hdr={h['headers']} UA={h['user_agent'] or '-'}\n"
               f"Recon pasivo en marcha; activo solo cuando Claude lea las reglas y lo permitan.")


def _scope_events(p, new):
    from .core import emit
    con, slug = db(), p["slug"]
    if new:
        emit(con, slug, "program_new", f"Programa nuevo: {p.get('title')} (hasta {p.get('bounty_reward_max')})",
             Scope(p).summary())
        return
    prev_f = pdir(slug) / "program.prev.json"
    if not prev_f.exists():
        return
    prev = json.loads(prev_f.read_text(encoding="utf-8"))
    old_s = {s["scope"] for s in prev.get("scopes") or []}
    new_s = {s["scope"] for s in p.get("scopes") or []}
    for s in sorted(new_s - old_s):
        emit(con, slug, "scope_added", f"Scope añadido: {s}", "Activo recién incorporado: suele estar poco probado.")
    for s in sorted(old_s - new_s):
        emit(con, slug, "scope_removed", f"Scope retirado: {s}", "Deja de estar en scope: no seguir probándolo.")
    old_o, new_o = set(map(str, prev.get("out_of_scope") or [])), set(map(str, p.get("out_of_scope") or []))
    for s in sorted(new_o - old_o):
        emit(con, slug, "scope_removed", f"Nuevo fuera de scope: {s}", "")
    if (prev.get("rules") or "") != (p.get("rules") or ""):
        emit(con, slug, "rules_changed", f"Reglas modificadas ({now()[:10]})",
             "Claude volverá a leerlas; hasta entonces el programa queda en pasivo.")


def _tech_versions(tech):
    out = {}
    for t in tech or []:
        n, _, v = t.partition(":")
        out[n] = v
    return out


# ================================================================ RECON
def recon(slug, delta=False):
    """Recon completo, o `delta=True`: subdominios/DNS (pasivo) y sondeo SOLO de los hosts nuevos."""
    from .core import emit
    from .passive import _store
    p, P = load_program(slug), None
    P = pol.load(slug)
    sc = Scope(p)
    d = pdir(slug)
    (d / "roots.txt").write_text("\n".join(sc.roots()), encoding="utf-8")
    subs = set(sc.exact())
    if sc.roots():
        r = wsl([tool("subfinder"), "-dL", d / "roots.txt", "-silent", "-all", "-duc"], timeout=1800)
        subs |= {l.strip().lower() for l in r.stdout.splitlines() if l.strip()}
        subs |= set(sc.roots())
    subs = sorted(h for h in subs if sc.allows(h))
    if delta and (d / "subs.txt").exists():          # el delta no pierde lo que subfinder no devuelva hoy
        subs = sorted(set(subs) | set((d / "subs.txt").read_text(encoding="utf-8").split()))
    (d / "subs.txt").write_text("\n".join(subs), encoding="utf-8")
    con0 = db()
    baseline = con0.execute("select count(*) from passive where slug=? and kind='subdomain'", (slug,)).fetchone()[0] > 0
    new_subs = _store(con0, slug, "subdomain", subs, "subfinder")
    if baseline and new_subs:
        for h in new_subs[:50]:
            emit(con0, slug, "subdomain_new", f"Subdominio nuevo: {h}", "Aparecido en certificados/fuentes pasivas desde la última ronda.")
        if len(new_subs) > 50:
            emit(con0, slug, "subdomain_new", f"{len(new_subs)} subdominios nuevos ({now()[:10]})", "\n".join(new_subs))
    log(f"recon {slug}: {len(subs)} hosts en scope ({len(new_subs) if baseline else 0} nuevos)")
    if not subs:
        return
    r = wsl([tool("dnsx"), "-l", d / "subs.txt", "-silent", "-rl", "50", "-duc"], timeout=1800)
    alive = sorted({l.strip().lower() for l in r.stdout.splitlines() if l.strip()} & set(subs))
    (d / "resolved.txt").write_text("\n".join(alive), encoding="utf-8")
    probe_list = d / "resolved.txt"
    if delta:
        probed = {r[0] for r in con0.execute("select value from passive where slug=? and kind='probed_host'", (slug,))}
        if not probed:                      # primera vez: sembrar la línea base sin sondear nada
            _store(con0, slug, "probed_host", alive, "baseline")
            log(f"recon-delta {slug}: línea base sembrada ({len(alive)} hosts)")
            return
        fresh = [h for h in alive if h not in probed]
        if not fresh:
            log(f"recon-delta {slug}: sin hosts nuevos que sondear")
            return
        probe_list = d / "resolved_delta.txt"
        probe_list.write_text("\n".join(fresh), encoding="utf-8")
    if not pol.probe_allowed(P):
        log(f"recon {slug}: probing HTTP en espera ({P.get('source')}: reglas sin leer, lo prohíben o cliente sin "
            f"autorización vigente), me quedo en DNS")
        if not delta and P.get("source") in ("claude", "client"):   # recon terminado (solo DNS): no repetirlo
            db().execute("update programs set last_recon=? where slug=?", (now(), slug)).connection.commit()
        return
    rps = min(P.get("max_rps", 2), cfg()["defaults"]["max_rps"])
    out_json = d / ("httpx_delta.jsonl" if delta else "httpx.jsonl")
    out_json.unlink(missing_ok=True) if delta else None
    n_probe = len(probe_list.read_text(encoding="utf-8").split())
    from . import progress
    progress.phase(slug, "sondeo", f"httpx sobre {n_probe} hosts · {rps} req/s")
    _store(con0, slug, "probed_host", probe_list.read_text(encoding="utf-8").split(), "httpx")
    r = wsl([tool("httpx"), "-l", probe_list, "-silent", "-json", "-td", "-title", "-sc", "-server",
             "-p", cfg()["defaults"]["httpx_ports"], "-rl", str(rps), "-t", "10", "-fr", "-maxr", "3", "-timeout", "8", "-duc",
             "-o", out_json] + header_args(P) + egress.args(slug, "httpx"),
            timeout=max(5400, int(n_probe * len(cfg()["defaults"]["httpx_ports"].split(",")) / rps * 1.5)))
    con, new = db(), []
    had_assets = con.execute("select count(*) from assets where slug=?", (slug,)).fetchone()[0] > 0
    for line in out_json.read_text(encoding="utf-8", errors="replace").splitlines() if out_json.exists() else []:
        try:
            j = json.loads(line)
        except ValueError:
            continue
        host = (j.get("host") or j.get("input") or "").lower()
        if not sc.allows(j.get("input", host)):
            continue
        url = j.get("url")
        tech = j.get("tech") or []
        row = con.execute("select tech,status,title from assets where slug=? and url=?", (slug, url)).fetchone()
        if row and row["tech"] is not None:
            old_v, new_v = _tech_versions(json.loads(row["tech"] or "[]")), _tech_versions(tech)
            for n in sorted(set(old_v) & set(new_v)):
                if old_v[n] and new_v[n] and old_v[n] != new_v[n]:
                    emit(con, slug, "version_change", f"{url}: {n} {old_v[n]} → {new_v[n]}",
                         "Cambio de versión: posible actualización o regresión (revisar CVEs de la nueva).")
            added, gone = sorted(set(new_v) - set(old_v)), sorted(set(old_v) - set(new_v))
            if added:
                emit(con, slug, "tech_change", f"{url}: nueva tecnología {', '.join(added)[:120]}",
                     f"antes: {', '.join(sorted(old_v))[:500]}\nretirada: {', '.join(gone)[:300]}")
        con.execute("""insert into assets(slug,url,host,status,title,server,tech,first_seen,last_seen)
                       values(?,?,?,?,?,?,?,?,?) on conflict(slug,url) do update set
                       status=excluded.status,title=excluded.title,server=excluded.server,tech=excluded.tech,last_seen=excluded.last_seen""",
                    (slug, url, j.get("input"), j.get("status_code"), j.get("title"), j.get("webserver"),
                     json.dumps(tech), now(), now()))
        if not row:
            new.append(f"{url} [{j.get('status_code')}] {', '.join(tech)[:80]}")
            if had_assets:
                emit(con, slug, "url_new", f"URL viva nueva: {url} [{j.get('status_code')}]",
                     f"título: {j.get('title') or '-'}\nservidor: {j.get('webserver') or '-'}\ntech: {', '.join(tech)[:300]}")
    if delta:
        con.commit()
        (d / "urls.txt").write_text("\n".join(r["url"] for r in con.execute("select url from assets where slug=?", (slug,))), encoding="utf-8")
        log(f"recon-delta {slug}: {len(new)} URLs nuevas")
        return
    con.execute("update programs set last_recon=? where slug=?", (now(), slug))
    con.commit()
    (d / "urls.txt").write_text("\n".join(r["url"] for r in con.execute("select url from assets where slug=?", (slug,))), encoding="utf-8")
    (d / "probed.ok").write_text(now(), encoding="utf-8")
    log(f"recon {slug}: {len(new)} URLs nuevas")
    if new:
        notify(f"🔎 {slug}: {len(new)} URLs vivas nuevas\n" + "\n".join(new[:25]))


# ================================================================ ACTIVO (nuclei)
def active(slug, only_new_templates=False):
    P = pol.load(slug)
    if not pol.active_allowed(P):
        log(f"active {slug}: NO permitido por política ({P.get('source')}/{P.get('automation')})")
        return 0
    d = pdir(slug)
    if not (d / "urls.txt").exists() or not (d / "urls.txt").read_text().strip():
        return 0
    D = cfg()["defaults"]
    rps = min(P.get("max_rps", 2), D["max_rps"])
    etags = D["nuclei_exclude_tags"]
    extra = [t for t in P.get("forbidden_tests", []) if t.isidentifier()]
    if extra:
        etags += "," + ",".join(extra)
    out = d / ("nuclei_new.jsonl" if only_new_templates else "nuclei.jsonl")
    args = [tool("nuclei"), "-l", d / "urls.txt", "-severity", D["nuclei_severity"], "-etags", etags,
            "-rl", str(rps), "-c", "5", "-bs", "5", "-silent", "-jsonl", "-o", out, "-ni", "-duc", "-timeout", "8"] + header_args(P)
    args += egress.args(slug, "nuclei")      # egress guard (ah/egress.py): [] si no está activado
    if only_new_templates:
        args.append("-nt")                 # n-day: solo templates publicados desde la última actualización
    else:
        args.append("-as")                 # solo templates de la tecnología detectada (wappalyzer)
    from .core import canary, wsl_guarded, emit
    canary_url = (d / "urls.txt").read_text(encoding="utf-8").split()[0]
    if canary(canary_url, P):
        log(f"active {slug}: el objetivo ya nos frena (429/challenge) antes de empezar; no lanzo nuclei")
        return 0
    from . import progress
    stats = d / "nuclei_stats.jsonl"
    stats.unlink(missing_ok=True)
    n_urls = len((d / "urls.txt").read_text(encoding="utf-8").split())
    progress.phase(slug, "activo", f"nuclei sobre {n_urls} URLs · {rps} req/s")
    args += ["-stats", "-sj", "-si", "10"]
    res = wsl_guarded(args, canary_url, P, kill_pattern=to_wsl(out), timeout=3 * 3600, stderr_to=stats)
    if res == "throttled":
        # el objetivo nos está frenando: paramos, bajamos el ritmo y no repetimos hoy
        P["max_rps"] = max(1, int(P.get("max_rps", 2)) // 2)
        P["notes"] = (P.get("notes", "") + f" | {now()[:10]}: freno 429/challenge con nuclei → rps {P['max_rps']}.").strip(" |")
        pol.save(slug, P)
        con = db()
        con.execute("update programs set last_active=? where slug=?", (now(), slug))
        con.commit()
        emit(con, slug, "throttled", f"{slug}: el objetivo frenó a nuclei (429/challenge); detenido y rps → {P['max_rps']}",
             f"canario: {canary_url}", 70)
    since = now()
    n = ingest_nuclei(slug, out)
    if n and res != "throttled":                       # menos FP: repetir cada hallazgo nuevo (ah/verify.py)
        from .verify import reverify_safe
        reverify_safe(slug, since)
    return n


def ingest_nuclei(slug, path):
    con, n = db(), 0
    sc = Scope(load_program(slug))
    if not path.exists():
        return 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        from urllib.parse import urlparse
        tgt = j.get("matched-at") or j.get("host") or ""
        if not sc.allows(urlparse(tgt if "://" in tgt else "http://" + tgt).hostname):
            continue
        info = j.get("info", {})
        detail = json.dumps({"name": info.get("name"), "extracted": j.get("extracted-results"),
                             "matcher": j.get("matcher-name"), "curl": (j.get("curl-command") or "")[:600],
                             "cve": (info.get("classification") or {}).get("cve-id")}, ensure_ascii=False)
        if add_finding(con, slug, "nuclei", j.get("template-id"), info.get("severity", "info"), tgt, detail):
            n += 1
    con.execute("update programs set last_active=? where slug=?", (now(), slug))
    con.commit()
    log(f"nuclei {slug}: {n} hallazgos nuevos")
    return n


# ================================================================ N-DAY
# Palabras que no identifican un producto: "Drupal Core" no debe casar con "Sitecore" ni "ASP.NET Core".
KEV_GENERIC = {"core", "server", "manager", "platform", "web", "enterprise", "suite", "management", "console",
               "service", "services", "system", "systems", "application", "applications", "software", "product",
               "products", "multiple", "edition", "framework", "client", "gateway", "cloud", "os", "for", "and",
               "the", "of", "pro", "plus", "center", "data", "portal", "module", "plugin", "http", "https", "labs",
               "group", "inc", "corporation", "foundation", "project", "technologies", "software"}
# Palabras de producto demasiado comunes para fiarse sin el fabricante ("SAP Commerce Cloud" ≠ Salesforce).
KEV_COMMON = {"commerce", "connect", "secure", "exchange", "access", "remote", "desktop", "files", "file", "transfer",
              "router", "firewall", "mail", "messaging", "network", "print", "search", "office", "explorer", "player",
              "reader", "studio", "storage", "backup", "monitor", "analytics", "identity", "directory", "database",
              "mobile", "email", "content", "share", "sync", "point", "smart", "vision", "control", "security"}
# Fabricantes con cientos de productos: sin producto concreto no se cruza por fabricante.
KEV_BROAD_VENDORS = {"microsoft", "apple", "google", "oracle", "cisco", "ibm", "adobe", "apache", "linux", "samsung"}
# Productos de escritorio/cliente: un host web que "corre Windows" o "Java" no es un candidato remoto.
KEV_NOT_REMOTE = {"windows", "win32k", "java se", "net framework", "internet explorer", "office", "chrome", "chromium",
                  "edge", "acrobat", "acrobat reader", "flash player", "safari", "ios", "android", "word", "excel"}


def _words(s):
    return re.findall(r"[a-z0-9]+", (s or "").lower())


def kev_matches(vendor, product, techs):
    """¿Alguna tecnología detectada (httpx `Nombre:versión` o cabecera Server) ES el producto del KEV?

    Palabras completas (no subcadenas) dentro de UNA misma tecnología:
    - producto distintivo (Confluence, WebLogic, Grafana) → basta el producto;
    - producto con palabras comunes (Commerce Cloud, Connect Secure) → producto + fabricante;
    - producto genérico (Core, HTTP Server) → fabricante (+ producto si el fabricante es enorme: Apache, Microsoft…);
    - productos de escritorio (Windows, Java SE…) → nunca.
    """
    pw, vw = _words(product), _words(vendor)
    if " ".join(pw) in KEV_NOT_REMOTE:
        return False
    sig_p = [w for w in pw if w not in KEV_GENERIC and len(w) > 2]
    sig_v = [w for w in vw if w not in KEV_GENERIC and len(w) > 1][:1]
    broad = " ".join(vw) in KEV_BROAD_VENDORS
    if broad and set(sig_p) <= set(vw):              # "Microsoft Multiple Products", "Apache Apache"
        sig_p = []
        need = sig_v + [w for w in pw if w not in {"and", "the", "of", "for"} and w not in vw]
        if len(need) < 2:
            return False
    elif not sig_p:
        need = sig_v
    elif all(w in KEV_COMMON or len(w) < 5 for w in sig_p):
        need = sig_p + sig_v
    else:
        need = sig_p
    if not need:
        return False
    for t in techs:
        name = set(_words(str(t).split(":")[0]))
        if all(w in name for w in need):
            return True
    return False


def nday(slugs=None):
    """1) actualiza templates y lanza SOLO los nuevos contra el inventario permitido (de `slugs`, o de todos).
       2) cruza CISA KEV recientes con la tecnología detectada en todos los programas."""
    con = db()
    wsl([tool("nuclei"), "-ut", "-silent"], timeout=900)
    for r in con.execute("select slug from programs where enrolled=1").fetchall():
        if slugs is None or r["slug"] in slugs:
            active(r["slug"], only_new_templates=True)
    # --- KEV
    try:
        kev = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=60).json()
    except Exception as e:
        log(f"KEV error {e}")
        return
    seen = set(kv_get(con, "kev_seen", []))
    fresh = [v for v in kev["vulnerabilities"] if v["cveID"] not in seen]
    if not seen:               # primera vez: solo últimos 60 días
        cut = (dt.date.today() - dt.timedelta(days=60)).isoformat()
        fresh = [v for v in fresh if v["dateAdded"] >= cut]
    hits = []
    assets = con.execute("select slug,url,tech,server from assets").fetchall()
    for v in fresh:
        for a in assets:
            if kev_matches(v["vendorProject"], v["product"], json.loads(a["tech"] or "[]") + [a["server"] or ""]):
                hits.append((v, a))
    kv_set(con, "kev_seen", sorted(seen | {v["cveID"] for v in kev["vulnerabilities"]}))
    for v, a in hits:
        if add_finding(con, a["slug"], "kev-match", v["cveID"], "high", a["url"],
                       json.dumps({"vendor": v["vendorProject"], "product": v["product"], "name": v["vulnerabilityName"],
                                   "tech_seen": a["tech"], "server": a["server"]}, ensure_ascii=False)):
            pass
    log(f"nday: {len(fresh)} KEV nuevos, {len(hits)} cruces con inventario")
    try:
        from .nday import run_daily
        run_daily()                     # versiones → CVE (NVD) + retire.js sobre JS archivados
    except Exception as e:
        log(f"nday motor: {e}")


def who_runs(term):
    """'¿Quién corre X?' – para replicar n-days / bugs de proyectos open source."""
    term = term.lower()
    rows = db().execute("select slug,url,status,server,tech from assets").fetchall()
    return [r for r in rows if term in (r["tech"] + " " + (r["server"] or "")).lower()]


# ================================================================ MÓVIL / REPOS
def mobile(slug):
    """Apps en scope. Fuente: SOLO Google Play oficial (apkeep, credenciales en ~/.config/apkeep/apkeep.ini
    de WSL creadas por el operador con setup_google_play.ps1) o APK que deje el operador. Nunca mirrors de terceros."""
    sc = Scope(load_program(slug))
    out = pdir(slug) / "apk"
    out.mkdir(exist_ok=True)
    if sc.android:
        from .mobile import play_download
        play_download(slug, sc.android, out)
    apks = [p for p in out.iterdir() if p.suffix.lower() in (".apk", ".xapk", ".apks")]
    if sc.android and not apks:
        log(f"mobile {slug}: {len(sc.android)} apps Android en scope ({', '.join(sc.android)}); deja el APK en {out}")
        return
    if apks:
        from .mobile import analyze
        try:
            analyze(slug)                               # jadx + manifest + secretos + endpoints (sin ejecutar)
        except Exception as e:
            log(f"mobile {slug}: análisis estático falló: {e}")
    m = cfg().get("mobsf") or {}
    if not m.get("api_key") or not apks:
        return
    for apk in apks:
        try:
            H = {"Authorization": m["api_key"]}
            up = requests.post(f"{m['url']}/api/v1/upload", headers=H, files={"file": (apk.name, apk.open("rb"), "application/octet-stream")}, timeout=600).json()
            requests.post(f"{m['url']}/api/v1/scan", headers=H, data={"hash": up["hash"]}, timeout=1800)
            rep = requests.post(f"{m['url']}/api/v1/report_json", headers=H, data={"hash": up["hash"]}, timeout=600).json()
            (out / f"{apk.stem}_mobsf.json").write_text(json.dumps(rep), encoding="utf-8")
            con = db()
            for sec in ("code_analysis", "manifest_analysis"):
                items = (rep.get(sec) or {})
                items = items.get("findings", items) if isinstance(items, dict) else {}
                for k, v in (items.items() if isinstance(items, dict) else []):
                    sev = str((v.get("metadata") or v).get("severity", "info")).lower()
                    if sev in ("high", "warning"):
                        add_finding(con, slug, "mobsf", k, "medium" if sev == "warning" else "high", apk.name,
                                    json.dumps((v.get("metadata") or v), ensure_ascii=False)[:1500])
            for s in rep.get("secrets", [])[:50]:
                add_finding(con, slug, "mobsf-secret", str(s)[:80], "medium", apk.name, str(s))
        except Exception as e:
            log(f"MobSF error {apk.name}: {e}")


def repos(slug):
    """Repos GitHub en scope: dependencias vulnerables (osv-scanner) + secretos (gitleaks)."""
    sc = Scope(load_program(slug))
    base = pdir(slug) / "repos"
    base.mkdir(exist_ok=True)
    con = db()
    for url in sorted(set(sc.repos)):
        name = url.rstrip("/").split("/")[-1]
        dst = base / name
        if dst.exists():
            wsl(["git", "-C", dst, "pull", "-q", "--depth", "1"], timeout=600)
        else:
            wsl(["git", "clone", "-q", "--depth", "1", url, dst], timeout=900)
        r = wsl([tool("osv-scanner"), "scan", "source", "-r", "--format", "json", dst], timeout=1800)
        try:
            j = json.loads(r.stdout)
            for res in j.get("results", []):
                for pk in res.get("packages", []):
                    for v in pk.get("vulnerabilities", []):
                        add_finding(con, slug, "osv", v["id"], "medium", f"{url} :: {pk['package']['name']}@{pk['package'].get('version')}",
                                    (v.get("summary") or "")[:500])
        except ValueError:
            pass
        rep = base / f"{name}_gitleaks.json"
        wsl([tool("gitleaks"), "dir", dst, "-f", "json", "-r", rep, "--no-banner", "--exit-code", "0"], timeout=900)
        if rep.exists():
            for s in json.loads(rep.read_text(encoding="utf-8") or "[]"):
                rel = (s.get("File") or "").split(f"/repos/{name}/", 1)[-1]
                add_finding(con, slug, "gitleaks", s.get("RuleID"), "medium", f"{url} :: {rel}:{s.get('StartLine')}",
                            (s.get("Match") or "")[:200])


# ================================================================ TRIAJE (cola para Claude)
def queue_triage(max_chars=7000):
    """Resumen compacto de hallazgos nuevos medium+ para que Claude los triague. Ahorra tokens:
    Claude nunca ve salidas crudas, solo esto."""
    from .findings import recompute, CLOSED
    con = db()
    recompute(con)
    rows = con.execute("select * from findings where queued=0 order by first_seen").fetchall()
    rows = [r for r in rows if r["status"] not in CLOSED and
            (SEV_RANK.get(r["severity"], 0) >= 2 or r["source"] in ("kev-match", "gitleaks", "mobsf-secret"))]
    if not rows:
        return 0
    rows.sort(key=lambda r: -(r["score"] or 0))
    lines, used = [], 0
    for r in rows:
        hint = f" | pista FP: {r['fp_hint']}" if r["fp_hint"] else ""
        l = f"#{r['id']} [{r['severity']} · score {r['score']}] {r['slug']} {r['source']}:{r['rule']} -> {r['target']}{hint} | {r['detail'][:300]}"
        if used + len(l) > max_chars:
            break
        lines.append(l)
        used += len(l)
    ids = [int(l.split()[0][1:]) for l in lines]
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    (QUEUE / f"triage_{ts}.md").write_text("\n".join(lines), encoding="utf-8")
    con.executemany("update findings set queued=1 where id=?", [(i,) for i in ids])
    con.commit()
    notify(f"🧪 {len(ids)} candidatos medium+ en cola de triaje (Claude los revisará).\n" + "\n".join(l[:160] for l in lines[:10]))
    return len(ids)
