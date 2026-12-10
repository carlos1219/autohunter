"""YWH AutoHunter — orquestador.

  python hunter.py baseline            # 1ª vez: registra los programas actuales SIN escanearlos
  python hunter.py run [ámbito]        # ronda (Programador de tareas: sin ámbito = plataformas, sin clientes)
                                       #   ámbito: pf:ywh | pf:secur0 | pf:hackerone | pf:intigriti | pf:cliente | <slug>
  python hunter.py enroll <slug>       # mete un programa ya existente en el pipeline
  python hunter.py recon|active|mobile|repos <slug>
  python hunter.py mobile-queue [n]    # descarga y analiza hasta n apps en scope (las de más bounty primero)
  python hunter.py passive <slug>     # recon pasivo (0 tráfico al objetivo)
  python hunter.py hunt <slug>               # brief de caza → Claude escribe el plan manual
  python hunter.py replicate CVE-2024-XXXX   # ¿qué hosts del inventario están en el rango afectado?
  python hunter.py nday-versions [slug]       # versiones detectadas → CVE (NVD)
  python hunter.py nday                # templates nuevos + cruce CISA KEV con el inventario
  python hunter.py who-runs <tecnologia>   # p.ej. who-runs confluence  (replicar n-days OSS)
  python hunter.py status
  python hunter.py notify "texto"
  python hunter.py finding-status <id[,id]> <estado> [nota]   # nuevo|triado|verificado|reportado|aceptado|duplicado|informativo|descartado|inestable|silenciado
  python hunter.py export <slug> [--novedades]   # dossier ZIP en data/exports/
"""
import sys, datetime as dt, traceback
from ah.core import db, log, notify, kv_get, kv_set, QUEUE
from ah import stages as S, policy as pol


def _passive_due(slug, days=7):
    import json as _j, datetime as _dt
    f = S.pdir(slug) / "passive.ok"
    if not f.exists():
        return True
    try:
        when = _dt.datetime.fromisoformat(_j.loads(f.read_text(encoding="utf-8"))["when"])
    except Exception:
        return True
    return (_dt.datetime.now() - when).days >= days


def _scans_pending(slug):
    try:
        from ah import scans
        return scans.pending(slug)
    except Exception:
        return False


def run(ambito="auto"):
    from ah import rounds
    ambito = rounds.normalize(ambito)
    mine = lambda slug: rounds.includes(ambito, slug)          # noqa: E731
    explicit = ambito not in ("auto",) and not ambito.startswith("pf:")   # un programa concreto: va sí o sí
    con = db()
    log(f"run: ámbito {ambito}")
    try:
        from ah import signing
        signing.check_pending()            # firmas de clientes recibidas → su autorización entra en vigor
    except Exception:
        log("ERROR firmas\n" + traceback.format_exc())
    plats = rounds.watch_platforms(ambito)
    todo = [s for s in (S.watch(only=plats) if plats is None or plats else []) if mine(s)]
    if explicit and ambito not in todo and db().execute("select 1 from programs where slug=? and enrolled=1",
                                                        (ambito,)).fetchone():
        todo.append(ambito)
    # programas cuya política acaba de escribir Claude y aún no tienen activo hecho
    for r in con.execute("select slug,last_active,last_recon from programs where enrolled=1").fetchall():
        if r["slug"] in todo or not mine(r["slug"]):
            continue
        P = pol.load(r["slug"])
        probed = (S.pdir(r["slug"]) / "probed.ok").exists()
        if (not r["last_recon"] or (not r["last_active"] and pol.active_allowed(P)) or _passive_due(r["slug"])
                or (not probed and pol.probe_allowed(P)) or _scans_pending(r["slug"])):
            todo.append(r["slug"])

    paused = [s for s in todo if pol.load(s).get("paused")]
    todo = [s for s in todo if s not in paused]
    if paused:
        log(f"run: en pausa desde el panel, me los salto: {paused}")

    def work(slug):
        from ah import progress
        progress.start(slug, ambito)
        try:
            row = db().execute("select last_recon from programs where slug=?", (slug,)).fetchone()
            P = pol.load(slug)
            if not row["last_recon"] or (not (S.pdir(slug) / "probed.ok").exists()
                                         and pol.probe_allowed(P)):
                progress.phase(slug, "recon", "subdominios y DNS (pasivo)")
                S.recon(slug)
                progress.phase(slug, "movil", "apps Android en scope")
                S.mobile(slug)
                S.repos(slug)
            if _passive_due(slug):
                from ah import passive
                progress.phase(slug, "pasivo", "URLs históricas, JS archivados, Shodan (0 tráfico)")
                passive.run(slug)              # cero tráfico al objetivo: corre también en `forbidden`
            try:
                from ah import scans                # escaneos extra por nivel (CDN, APIs, auditoría de clientes)
                scans.run(slug, force=explicit)
            except Exception:
                log(f"ERROR escaneos extra {slug}\n{traceback.format_exc()}")
            S.active(slug)
            n = db().execute("select count(*) from findings where slug=?", (slug,)).fetchone()[0]
            progress.finish(slug, "terminado", f"{n} hallazgos en total")
        except Exception:
            progress.finish(slug, "error")
            log(f"ERROR {slug}\n{traceback.format_exc()}")

    # cada programa respeta SU rate-limit; en paralelo van objetivos distintos
    from concurrent.futures import ThreadPoolExecutor
    log(f"run: {len(todo)} programas en cola, 6 en paralelo")
    with ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(work, todo))
    # cola móvil: apps en scope de todos los programas (no solo los del primer recon), con tope por ronda
    try:
        from ah import mobile as M
        M.queue([r["slug"] for r in con.execute("select slug from programs where enrolled=1").fetchall()
                 if mine(r["slug"]) and not pol.load(r["slug"]).get("paused")])
    except Exception:
        log("ERROR cola móvil\n" + traceback.format_exc())
    # recon de refresco semanal + n-day diario
    today = dt.date.today().isoformat()
    nday_key = "last_nday" if ambito == "auto" else f"last_nday:{ambito}"
    if kv_get(con, nday_key) != today:
        try:
            S.nday(slugs=[r["slug"] for r in con.execute("select slug from programs where enrolled=1").fetchall()
                          if mine(r["slug"])])
        except Exception:
            log("ERROR nday\n" + traceback.format_exc())
        kv_set(con, nday_key, today)
    week = (dt.datetime.now() - dt.timedelta(days=7)).isoformat()
    for r in con.execute("select slug from programs where enrolled=1 and last_recon < ?", (week,)).fetchall():
        if mine(r["slug"]) and not pol.load(r["slug"]).get("paused"):
            S.recon(r["slug"])
    # monitor de novedades: recon delta diario (subdominios/DNS pasivos + sondeo solo de lo nuevo)
    delta_key = "last_delta" if ambito == "auto" else f"last_delta:{ambito}"
    if kv_get(con, delta_key) != today:
        delta_todo = [r["slug"] for r in con.execute(
            "select slug from programs where enrolled=1 and last_recon is not null").fetchall()
            if mine(r["slug"]) and not pol.load(r["slug"]).get("paused")]
        log(f"run: recon delta diario en {len(delta_todo)} programas")

        def delta(slug):
            try:
                S.recon(slug, delta=True)
            except Exception:
                log(f"ERROR delta {slug}\n{traceback.format_exc()}")
        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(delta, delta_todo))
        kv_set(con, delta_key, today)
    S.queue_triage()
    pend = len(list(QUEUE.glob("rules_*.json")))
    if pend:
        log(f"{pend} reglas pendientes de lectura por Claude")


def rules_digest(limit=10):
    """Extracto barato de las reglas en cola: solo frases relevantes para la política."""
    import json, re
    kw = re.compile(r"automat|scann|tool|rate|request|per second|traffic|header|user.?agent|vpn|cve|n-?day|"
                    r"brute|fuzz|dos|denial|account|test(ing)? (env|account)|permission|allowed|forbid|prohib|not permitted|must not|do not", re.I)
    for f in sorted(QUEUE.glob("rules_*.json"))[:limit]:
        j = json.loads(f.read_text(encoding="utf-8"))
        sents = re.split(r"(?<=[.!?])\s+|\n+", j.get("rules") or "")
        hits = [x.strip(" -*#") for x in sents if kw.search(x) and len(x) < 400]
        print(f"=== {j['slug']} | UA_field={j.get('user_agent_field')!r} | vpn={j.get('vpn_active')}")
        oos_txt = [o for o in (j.get("out_of_scope") or []) if isinstance(o, str) and len(o.split()) >= 4]
        for o in oos_txt[:8]:
            print("  - [OOS texto]", o[:300])
        for x in hits[:22]:
            print("  -", x)
        print()


def status():
    con = db()
    for r in con.execute("select * from programs where enrolled=1").fetchall():
        p = pol.load(r["slug"])
        a = con.execute("select count(*) n from assets where slug=?", (r["slug"],)).fetchone()["n"]
        f = con.execute("select count(*) n from findings where slug=?", (r["slug"],)).fetchone()["n"]
        print(f"{r['slug'][:45]:45} pol={p.get('source')}/{p.get('automation'):9} activo={'SI' if pol.active_allowed(p) else 'no'} "
              f"urls={a:4} hallazgos={f:3} recon={r['last_recon'] or '-'}")
    print("programas totales vistos:", con.execute("select count(*) n from programs").fetchone()["n"])
    print("cola Claude:", [q.name for q in QUEUE.glob("*")])


if __name__ == "__main__":
    a = sys.argv[1:] or ["run"]
    cmd, arg = a[0], (a[1] if len(a) > 1 else None)
    if cmd == "baseline":
        S.watch(baseline=True)
    elif cmd == "run":
        from ah.core import DATA
        if (DATA / "PAUSED").exists() and not arg:
            # sin ámbito = la tarea programada: la pausa es justo para ella. Lo lanzado a mano (con ámbito) sí corre.
            log("run: ronda automática en pausa desde el panel, no hago nada")
            sys.exit(0)
        from ah import rounds
        ambito = rounds.normalize(arg)
        lock, busy = rounds.acquire(ambito)
        if not lock:
            log(f"run: ya hay una ronda en marcha que toca los mismos programas ({busy}), no arranco {ambito}")
            sys.exit(0)
        state, err = "failed", None
        try:
            from ah import egress
            try:
                egress.maybe_start(ambito)         # proxy de salida si egress.enabled (por defecto no)
            except Exception as e:                 # activado pero no arranca: la ronda NO sale sin él
                log(f"run: {e}; no lanzo la ronda {ambito} sin el egress guard")
                err = str(e)[:500]
                sys.exit(1)
            run(ambito)
            state = "done"
        except BaseException as e:
            err = repr(e)[:500]
            raise
        finally:
            from ah import egress
            egress.stop()
            rounds.release(lock, state, err)
    elif cmd == "enroll":
        S.enroll(arg)
    elif cmd == "passive":
        from ah import passive
        print(passive.run(arg))
    elif cmd == "recon-delta":
        S.recon(arg, delta=True)
    elif cmd in ("recon", "active", "mobile", "repos"):
        getattr(S, cmd)(arg)
    elif cmd == "mobile-queue":
        from ah import mobile as M
        slugs = [r["slug"] for r in db().execute("select slug from programs where enrolled=1").fetchall()
                 if not pol.load(r["slug"]).get("paused")]
        print(M.queue(slugs, max_apps=int(arg) if arg else None))
    elif cmd == "nday":
        S.nday()
    elif cmd == "who-runs":
        for r in S.who_runs(" ".join(a[1:])):
            print(r["slug"], r["url"], r["status"], r["server"], r["tech"])
    elif cmd == "export":
        from ah.export import build
        print(build(arg, diff="--novedades" in a))
    elif cmd == "hunt":
        from ah.hunt import queue
        print("brief en cola:", queue(arg))
    elif cmd == "replicate":
        import json as _json
        from ah.nday import replicate
        print(_json.dumps(replicate(arg), indent=1, ensure_ascii=False)[:6000])
    elif cmd == "nday-versions":
        from ah.nday import versions_to_cves
        print(versions_to_cves(arg), "candidatos nuevos")
    elif cmd == "findings-score":
        from ah.findings import recompute
        print(recompute(), "hallazgos puntuados")
    elif cmd == "finding-status":
        from ah.findings import set_status
        print(set_status(arg.split(","), a[2], " ".join(a[3:]) or None))
    elif cmd == "rules-digest":
        rules_digest(int(arg or 10))
    elif cmd == "triage":
        S.queue_triage()
    elif cmd == "status":
        status()
    elif cmd == "notify":
        notify(" ".join(a[1:]))
    else:
        print(__doc__)
