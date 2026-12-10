"""Ámbito de una ronda: qué programas toca y con qué otras rondas choca.

  auto            ronda automática / "Lanzar ronda" del inicio: todas las plataformas de bug bounty, SIN clientes
                  propios (salvo `clients.auto_round: true` en config.yaml). Los clientes se escanean cuando
                  El operador lo decide.
  pf:<plataforma> solo esa plataforma (ywh, secur0, hackerone, intigriti, cliente = todas mis empresas)
  <slug>          solo ese programa o empresa (p. ej. cliente-acme)

Cada ámbito tiene su propio cerrojo (`data/run.<ámbito>.lock`), así una ronda de YesWeHack y el escaneo de
una empresa pueden ir a la vez sin tocarse; dos rondas que comparten programas no arrancan a la vez.
"""
import os, re, time
from .core import DATA, cfg

LOCK_TTL = 6 * 3600
SLUG = re.compile(r"^[a-z0-9][a-z0-9\-]{1,120}$")


def normalize(ambito):
    from .platforms import ALL
    a = (ambito or "auto").strip().lower()
    if a == "auto":
        return a
    if a.startswith("pf:") and a[3:] in ALL:
        return a
    if SLUG.match(a):
        return a
    raise ValueError(f"ámbito de ronda no válido: {ambito!r}")


def clients_in_auto():
    return bool((cfg().get("clients") or {}).get("auto_round", False))


def includes(ambito, slug):
    from .platforms import platform_of
    a = normalize(ambito)
    plat = platform_of(slug)
    if a == "auto":
        return plat != "cliente" or clients_in_auto()
    if a.startswith("pf:"):
        return plat == a[3:]
    return slug == a


def watch_platforms(ambito):
    """Qué plataformas hay que vigilar (listado de programas nuevos) en esta ronda."""
    a = normalize(ambito)
    if a == "auto":
        return None                                  # todas
    if a.startswith("pf:") and a[3:] in ("ywh", "hackerone", "intigriti"):
        return [a[3:]]
    return []                                        # Secur0 (manual), clientes o un programa suelto: sin watch


def lock_path(ambito):
    a = normalize(ambito)
    return DATA / ("run.lock" if a == "auto" else f"run.{a.replace(':', '-')}.lock")


def running():
    """Ámbitos con una ronda en marcha (cerrojo reciente). Antes, `jobs.reap()` retira los cerrojos de trabajos
    cuyo proceso ya murió; los cerrojos sin trabajo en la tabla (versiones anteriores) se respetan como siempre."""
    try:
        from . import jobs
        jobs.reap()
    except Exception:
        pass
    return _locked()


def _locked():
    out = []
    for f in DATA.glob("run*.lock"):
        if time.time() - f.stat().st_mtime > LOCK_TTL:
            continue
        name = f.name[:-5]
        out.append("auto" if name == "run" else name[4:].replace("pf-", "pf:", 1))
    return sorted(out)


def overlaps(a, b):
    """¿Dos ámbitos pueden tocar el mismo programa?"""
    from .platforms import platform_of
    a, b = normalize(a), normalize(b)
    if a == b:
        return True

    def kind(x):
        if x == "auto":
            return ("auto", None)
        if x.startswith("pf:"):
            return ("pf", x[3:])
        return ("slug", x)
    (ka, va), (kb, vb) = kind(a), kind(b)
    if ka == "auto" or kb == "auto":
        other_k, other_v = (kb, vb) if ka == "auto" else (ka, va)
        plat = other_v if other_k == "pf" else platform_of(other_v)
        return plat != "cliente" or clients_in_auto()
    if ka == "pf" and kb == "pf":
        return va == vb
    if ka == "pf":
        return platform_of(vb) == va
    if kb == "pf":
        return platform_of(va) == vb
    return va == vb


def blocker(ambito):
    """Ronda en marcha que impide arrancar `ambito` (o None)."""
    return next((r for r in running() if overlaps(r, ambito)), None)


_JOB_OF = {}                                     # cerrojo → id de trabajo (ah/jobs.py)


def acquire(ambito):
    """Reclama el ámbito: (ruta del cerrojo, None) o (None, ronda que lo impide). Registra el trabajo en la tabla
    `jobs` (si el panel lo encoló, llega su id en AH_JOB_ID) y escribe el cerrojo de siempre."""
    from . import jobs
    jid, busy = jobs.claim(ambito, os.environ.pop("AH_JOB_ID", None))
    if not jid:
        return None, busy
    p = lock_path(ambito)
    _JOB_OF[str(p)] = jid
    return p, None


def release(lock, state="done", error=None):
    """Suelta el cerrojo y cierra el trabajo (done | failed)."""
    from . import jobs
    if not lock:
        return
    lock.unlink(missing_ok=True)
    jobs.finish(_JOB_OF.pop(str(lock), None), state, error)
