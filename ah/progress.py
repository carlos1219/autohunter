"""Progreso en vivo de un escaneo por programa/empresa (data/programs/<slug>/progress.json).

Lo escribe la ronda en cada fase y lo lee el panel para pintar la ficha "en vivo". Si la ronda muere sin
cerrarlo, `read()` lo da por interrumpido cuando no queda ninguna ronda en marcha que incluya ese programa.
"""
import json
from .core import now, pdir

PHASES = [("recon", "Recon"), ("sondeo", "Sondeo"), ("movil", "App móvil"), ("pasivo", "Pasivo"), ("extra", "CDN · APIs · auditoría"),
          ("activo", "Activo")]
_KEYS = {k for k, _ in PHASES}


def _f(slug):
    return pdir(slug) / "progress.json"


def _load(slug):
    try:
        return json.loads(_f(slug).read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save(slug, p, nuclei=None):
    p["updated"] = now()
    f = _f(slug)
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(p, ensure_ascii=False), encoding="utf-8")
    tmp.replace(f)
    try:                                   # historial en SQLite (ah/history.py): nunca tumba la ronda
        from . import history
        history.sync(slug, p, nuclei)
    except Exception:
        pass


def start(slug, ambito):
    sid = None
    try:
        from . import history
        sid = history.open_scan(slug, ambito)
    except Exception:
        pass
    _save(slug, {"state": "running", "ambito": ambito, "started": now(), "phase": None, "detail": "", "steps": {},
                 "scan_id": sid})


def phase(slug, name, detail=""):
    """Marca `name` en marcha (y la anterior en marcha como hecha). No hace nada si no hay escaneo abierto."""
    if name not in _KEYS:
        return
    p = _load(slug)
    if p.get("state") != "running":
        return
    for k, s in p["steps"].items():
        if s.get("state") == "running" and k != name:
            s.update(state="done", ended=now())
    left_active = p.get("phase") == "activo" and name != "activo"
    p["steps"].setdefault(name, {"started": now()}).update(state="running", detail=detail)
    p["phase"], p["detail"] = name, detail
    _save(slug, p, nuclei_stats(slug) if left_active else None)


def step_done(slug, name, summary=""):
    p = _load(slug)
    if p.get("state") != "running" or name not in _KEYS:
        return
    p["steps"].setdefault(name, {"started": now()}).update(state="done", ended=now(), summary=summary)
    if p.get("phase") == name:
        p["phase"], p["detail"] = None, ""
    _save(slug, p, nuclei_stats(slug) if name == "activo" else None)


def finish(slug, state="terminado", summary=""):
    p = _load(slug)
    if not p:
        return
    for s in p.get("steps", {}).values():
        if s.get("state") == "running":
            s.update(state="done" if state == "terminado" else state, ended=now())
    was_active = p.get("phase") == "activo"
    p.update(state=state, phase=None, detail="", ended=now(), summary=summary)
    _save(slug, p, nuclei_stats(slug) if was_active else None)


def nuclei_stats(slug):
    """Última línea de estadísticas de nuclei (-stats -sj): porcentaje, peticiones, hallazgos, rps."""
    f = pdir(slug) / "nuclei_stats.jsonl"
    if not f.exists():
        return None
    try:
        with open(f, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 4096))
            lines = [ln for ln in fh.read().decode("utf-8", "replace").splitlines() if ln.startswith("{")]
        s = json.loads(lines[-1]) if lines else None
    except Exception:
        return None
    if not s:
        return None
    pick = {k: s.get(k) for k in ("percent", "requests", "total", "matched", "hosts", "rps", "duration", "errors")}
    try:
        pick["percent"] = int(float(pick.get("percent") or 0))
    except (TypeError, ValueError):
        pick["percent"] = 0
    return pick


_tool_cache = {}


def running_tool(slug, ttl=8):
    """Herramienta de WSL que está tocando ahora los ficheros del programa (nuclei, httpx…), con caché corta."""
    import subprocess, time
    from .core import NO_WINDOW, cfg
    t, v = _tool_cache.get(slug, (0, None))
    if time.time() - t < ttl:
        return v
    v = None
    try:
        r = subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "ps", "-eo", "args="], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=10, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
        for line in r.stdout.splitlines():
            if f"programs/{slug}/" in line and not line.startswith(("bash", "sh ")):
                v = line.split()[0].rsplit("/", 1)[-1]
                break
    except Exception:
        pass
    _tool_cache[slug] = (time.time(), v)
    return v


def read(slug):
    import datetime as dt
    from . import rounds
    p = _load(slug)
    live = [r for r in rounds.running() if rounds.includes(r, slug)]
    alive = bool(live)
    started = (dt.datetime.fromtimestamp(rounds.lock_path(live[0]).stat().st_mtime).isoformat(timespec="seconds")
               if alive else None)
    if alive and (not p or (p.get("state") != "running" and (p.get("ended") or "") < started)):
        # hay una ronda en marcha que incluye este programa y su último progreso es de antes de esa ronda (aún en
        # cola, o lanzada con una versión anterior): se muestra como "escaneando" sin detalle por fases
        tool = running_tool(slug)
        p = {"state": "running", "untracked": True, "started": started, "steps": {}, "phase": None,
             "detail": f"{tool} en marcha" if tool else "en cola o preparando", "ambito": live[0]}
    if not p:
        return None
    if p.get("state") == "running" and not alive:
        p["state"] = "interrumpido"
    p["alive"] = alive
    p["phases"] = [{"key": k, "label": lbl, **p.get("steps", {}).get(k, {})} for k, lbl in PHASES]
    if p.get("phase") == "activo" and p.get("state") == "running":
        p["nuclei"] = nuclei_stats(slug)
    return p
