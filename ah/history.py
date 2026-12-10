"""Historial de escaneos en SQLite (tablas `scans` y `scan_steps`).

`ah/progress.py` sigue siendo la fuente del progreso en vivo (progress.json); cada vez que lo guarda llama a
`sync()`, que vuelca el mismo estado aquí. Así la ficha puede enseñar los escaneos anteriores (fecha, duración,
estado, hallazgos nuevos) sin depender de un único fichero que se sobrescribe en cada ronda.

Nada de esto puede tumbar una ronda: `progress` envuelve las llamadas en try/except.
"""
import datetime as dt
import json
from .core import db, now

SCHEMA = """
create table if not exists scans(
  id integer primary key, ambito text, slug text, started text, ended text, state text,
  summary text, findings_new int default 0);
create index if not exists scans_slug on scans(slug, started);
create table if not exists scan_steps(
  scan_id int, phase text, started text, ended text, state text, detail text, metrics text,
  primary key(scan_id, phase));
"""


def con():
    c = db()
    c.executescript(SCHEMA)
    return c


def open_scan(slug, ambito):
    """Abre un escaneo nuevo. Los que quedaron 'running' de ese programa (ronda muerta) pasan a interrumpido."""
    c = con()
    c.execute("update scans set state='interrumpido', ended=coalesce(ended, ?) where slug=? and state='running'",
              (now(), slug))
    cur = c.execute("insert into scans(ambito,slug,started,state) values(?,?,?, 'running')", (ambito, slug, now()))
    c.commit()
    return cur.lastrowid


def _findings_since(c, slug, since):
    if not since:
        return 0
    return c.execute("select count(*) from findings where slug=? and first_seen>=?", (slug, since)).fetchone()[0]


def sync(slug, p, nuclei=None):
    """Vuelca el progreso `p` (forma de progress.json) en `scans`/`scan_steps`. Idempotente."""
    sid = p.get("scan_id")
    if not sid:
        return
    c = con()
    row = c.execute("select started from scans where id=?", (sid,)).fetchone()
    if not row:
        return
    c.execute("update scans set state=?, ended=?, summary=?, findings_new=? where id=?",
              (p.get("state"), p.get("ended"), p.get("summary") or "", _findings_since(c, slug, row["started"]), sid))
    for phase, s in (p.get("steps") or {}).items():
        metrics = {"summary": s["summary"]} if s.get("summary") else {}
        if phase == "activo" and nuclei:
            metrics["nuclei"] = nuclei
        old = c.execute("select metrics from scan_steps where scan_id=? and phase=?", (sid, phase)).fetchone()
        if old and old["metrics"]:                       # no perder métricas guardadas en una llamada anterior
            metrics = {**json.loads(old["metrics"]), **metrics}
        c.execute("insert or replace into scan_steps(scan_id,phase,started,ended,state,detail,metrics) "
                  "values(?,?,?,?,?,?,?)", (sid, phase, s.get("started"), s.get("ended"), s.get("state"),
                                            s.get("detail") or "", json.dumps(metrics, ensure_ascii=False)))
    c.commit()


def _secs(a, b):
    try:
        return int((dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds())
    except (TypeError, ValueError):
        return None


def scans(slug, limit=10):
    """Últimos escaneos de un programa, el más reciente primero, con sus fases."""
    from . import rounds
    c = con()
    alive = any(rounds.includes(r, slug) for r in rounds.running())
    out = []
    rows = c.execute("select * from scans where slug=? order by id desc limit ?", (slug, int(limit))).fetchall()
    for i, r in enumerate(rows):
        d = dict(r)
        if d["state"] == "running" and not (i == 0 and alive):
            d["state"] = "interrumpido"                  # la ronda murió sin cerrarlo
        d["duration_s"] = _secs(d["started"], d["ended"] or (now() if d["state"] == "running" else None))
        d["steps"] = [{**dict(s), "metrics": json.loads(s["metrics"] or "{}")} for s in c.execute(
            "select phase,started,ended,state,detail,metrics from scan_steps where scan_id=? order by started",
            (d["id"],))]
        out.append(d)
    return out
