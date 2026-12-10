"""Modo "Claude hunter": brief compacto por programa → plan de caza manual hecho por Claude.

El brief resume solo lo útil (≤ ~9.000 caracteres) para que planificar cueste pocos tokens.
Claude devuelve un plan de tareas atómicas; NINGUNA se ejecuta sola: se hacen con el operador en
sesión, a ritmo humano y con la identificación del programa.
"""
import json, re
from .core import DATA, QUEUE, db, now, pdir
from .scope import Scope
from .export import _rules_digest, _interesting

HUNT = DATA / "hunt"


def brief(slug, max_chars=9000):
    d = pdir(slug)
    prog = json.loads((d / "program.json").read_text(encoding="utf-8"))
    pol = json.loads((d / "policy.json").read_text(encoding="utf-8")) if (d / "policy.json").exists() else {}
    sc = Scope(prog)
    con = db()
    assets = [dict(r) for r in con.execute("select url,status,title,server,tech from assets where slug=?", (slug,))]
    hot = [a for a in assets if _interesting(a)]
    vers = sorted({t for a in assets for t in json.loads(a["tech"] or "[]") if ":" in t})
    pv = lambda k, n: [r[0] for r in con.execute(
        "select value from passive where slug=? and kind=? order by first_seen desc limit ?", (slug, k, n))]
    fnd = [dict(r) for r in con.execute(
        "select id,severity,source,rule,target,score,fp_hint,coalesce(status,'nuevo') status from findings "
        "where slug=? and coalesce(status,'nuevo') not in ('descartado','duplicado','informativo','aceptado','inestable','silenciado') "
        "order by score desc limit 15", (slug,))]
    nq = prog.get("non_qualifying_vulnerability") or []
    q = prog.get("qualifying_vulnerability") or []
    L = [f"# Brief de caza — {prog.get('title', slug)} (`{slug}`) · {now()[:16]}",
         f"Bounty {prog.get('bounty_reward_min')}–{prog.get('bounty_reward_max')} · reports {prog.get('reports_count')} · "
         f"política `{pol.get('automation')}` {pol.get('max_rps')} rps · UA `{pol.get('user_agent') or '-'}` · "
         f"cabeceras `{json.dumps(pol.get('headers') or {})}`",
         f"Notas de reglas: {pol.get('notes', '-')}",
         "", "## Reglas clave", *[f"- {s}" for s in _rules_digest(prog.get("rules"), 14)],
         "", "## Premian (qualifying)", "; ".join(map(str, q[:25])) or "-",
         "", "## NO premian", "; ".join(map(str, nq[:30])) or "-",
         *(["", "## ⚠️ SOLO ZONAS SIN LOGIN: lo autenticado está FUERA de scope y no dan credenciales"] if sc.login_out_of_scope else []),
         *(["", "## Fuera de scope (texto literal del programa)", *[f"- {n}" for n in sc.oos_notes[:12]]] if sc.oos_notes else []),
         "", "## Scope", f"wildcards: {', '.join(sc.roots()) or '-'}", f"hosts: {', '.join(sc.exact()[:30]) or '-'}",
         f"OOS: {', '.join(sc.exc[:30]) or '-'}", f"apps: {len(sc.android)} android / {len(sc.ios)} ios · repos: {len(sc.repos)}",
         f"revisión manual: {'; '.join(sc.manual[:8]) or '-'}",
         "", f"## Superficie ({len(assets)} URLs vivas)",
         "### Interesantes (panel/API/login/no-prod/401)", *[f"- {a['url']} [{a['status']}] {(a['title'] or '')[:50]}" for a in hot[:35]],
         "### Tecnologías con versión", ", ".join(vers[:40]) or "-",
         "", "## Recon pasivo",
         "### Endpoints API (archivos)", *[f"- {x}" for x in pv("api", 30)],
         "### Endpoints en JS archivado", *[f"- {x}" for x in pv("js_endpoint", 25)],
         "### URLs con parámetros (muestra)", *[f"- {x}" for x in pv("param_url", 20)],
         "### Ficheros sensibles archivados", *[f"- {x}" for x in pv("file", 15)],
         "", "## Hallazgos automáticos abiertos (por score)",
         *[f"- #{f['id']} [{f['severity']}·{f['score']}] {f['source']}:{f['rule']} → {f['target'][:90]}"
           + (f" (⚠ {f['fp_hint']})" if f["fp_hint"] else "") for f in fnd]]
    text = "\n".join(L)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n…(recortado)"
    return text


def queue(slug):
    """Deja el brief en la cola de Claude y devuelve su ruta."""
    text = brief(slug)
    job = {"kind": "hunt", "slug": slug, "queued": now(), "brief": text,
           "write_plan_to": str(HUNT / f"{slug}_plan.md")}
    HUNT.mkdir(parents=True, exist_ok=True)
    (HUNT / f"{slug}_brief.md").write_text(text, encoding="utf-8")
    p = QUEUE / f"hunt_{slug}.json"
    p.write_text(json.dumps(job, ensure_ascii=False, indent=1), encoding="utf-8")
    return p


def plan(slug):
    p = HUNT / f"{slug}_plan.md"
    b = HUNT / f"{slug}_brief.md"
    return {"plan": p.read_text(encoding="utf-8") if p.exists() else None,
            "brief": b.read_text(encoding="utf-8") if b.exists() else None,
            "queued": (QUEUE / f"hunt_{slug}.json").exists()}


SLUG_RX = re.compile(r"^[a-z0-9][a-z0-9\-]{1,120}$")
