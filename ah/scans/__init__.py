"""Registro de escaneos extra, cada uno con su NIVEL, y el guardián de política que decide si corren.

Cada escaneo declara:
  - `name`, `label`
  - `level`: pasivo | ligero | activo
  - `applies`: "todos" | "plataformas" | "clientes"
  - `fn(ctx) -> dict` (resumen pequeño para la ficha)
  - `every_days`: cada cuánto se repite (una ronda explícita de esa empresa lo fuerza)

El guardián (`allowed`) manda:
  - pasivo  → siempre (salvo programa en pausa)
  - ligero  → solo si `policy.probe_allowed(P)`
  - activo  → solo si `policy.active_allowed(P)`; y para programas de PLATAFORMA, además, solo si su política lo
              habilita EXPLÍCITAMENTE por nombre (`extra_scans: ["auditoria"]`, que solo escribe Claude tras leer
              las reglas). Por defecto las plataformas solo reciben CDN y APIs.
  - un escaneo cuyo nombre o etiquetas aparezcan en `forbidden_tests` del programa no corre nunca.

Los resultados de cada escaneo quedan en `data/programs/<slug>/scans.json` (lo pinta la ficha del panel).
"""
import json
from dataclasses import dataclass, field
from typing import Callable

from ..core import log, now, pdir

LEVELS = ("pasivo", "ligero", "activo")


@dataclass(frozen=True)
class Scan:
    name: str
    label: str
    level: str
    applies: str
    fn: Callable
    every_days: int = 7
    tags: tuple = field(default_factory=tuple)

    def __post_init__(self):
        if self.level not in LEVELS:
            raise ValueError(f"nivel desconocido: {self.level}")
        if self.applies not in ("todos", "plataformas", "clientes"):
            raise ValueError(f"applies desconocido: {self.applies}")


REGISTRY: list[Scan] = []


def register(scan):
    if any(s.name == scan.name for s in REGISTRY):
        raise ValueError(f"escaneo duplicado: {scan.name}")
    REGISTRY.append(scan)
    return scan


def allowed(scan, P, slug):
    """(bool, motivo). Única puerta de entrada de cualquier escaneo extra."""
    from .. import policy as pol
    from ..clients import is_client
    client = is_client(slug)
    if P.get("paused"):
        return False, "programa en pausa"
    if scan.applies == "clientes" and not client and scan.name not in (P.get("extra_scans") or []):
        return False, "solo clientes (la política de la plataforma no lo habilita)"
    if scan.applies == "plataformas" and client:
        return False, "solo plataformas"
    forbidden = {str(t).lower() for t in P.get("forbidden_tests") or []}
    hit = forbidden & ({scan.name} | set(scan.tags))
    if hit:
        return False, f"prohibido por el programa ({', '.join(sorted(hit))})"
    if scan.level == "pasivo":
        return True, "pasivo"
    if scan.level == "ligero":
        return (True, "sondeo ligero permitido") if pol.probe_allowed(P) else (False, "sondeo ligero no permitido")
    if not pol.active_allowed(P):
        return False, "activo no permitido (política / autorización)"
    if not client and scan.name not in (P.get("extra_scans") or []):
        return False, "activo en plataforma solo con permiso explícito"
    return True, "activo permitido"


def _state_file(slug):
    return pdir(slug) / "scans.json"


def load_state(slug):
    try:
        return json.loads(_state_file(slug).read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_state(slug, st):
    f = _state_file(slug)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(f)


def _due(entry, days):
    import datetime as dt
    last = (entry or {}).get("last_run")
    if not last:
        return True
    try:
        return (dt.datetime.now() - dt.datetime.fromisoformat(last)).days >= days
    except ValueError:
        return True


def pending(slug):
    """¿Hay algún escaneo permitido y vencido? (para meter el programa en la ronda)."""
    from .. import policy as pol
    _load_builtin()
    P, st = pol.load(slug), load_state(slug)
    return any(allowed(sc, P, slug)[0] and _due(st.get(sc.name), sc.every_days) for sc in REGISTRY)


def run(slug, force=False, only=None):
    """Corre los escaneos registrados que el guardián permita. Nunca lanza excepciones hacia la ronda."""
    from .. import policy as pol, progress
    from .base import Ctx
    _load_builtin()
    P = pol.load(slug)
    st = load_state(slug)
    ran = []
    for sc in REGISTRY:
        if only and sc.name not in only:
            continue
        ok, why = allowed(sc, P, slug)
        entry = st.get(sc.name, {})
        entry.update(level=sc.level, label=sc.label)
        if not ok:
            entry.update(status="bloqueado", reason=why, checked=now())
            st[sc.name] = entry
            continue
        if not force and not _due(entry, sc.every_days):
            continue
        progress.phase(slug, "extra", f"{sc.label} ({sc.level})")
        try:
            summary = sc.fn(Ctx.build(slug, P)) or {}
            entry.update(status="ok", reason=why, last_run=now(), summary=summary)
            ran.append(sc.name)
        except Exception as e:                       # un escaneo roto no tumba la ronda
            import traceback
            log(f"ERROR escaneo {sc.name} {slug}\n{traceback.format_exc()}")
            entry.update(status="error", reason=str(e)[:200], last_run=now())
        st[sc.name] = entry
        _save_state(slug, st)
    _save_state(slug, st)
    return ran


_loaded = False


def _load_builtin():
    global _loaded
    if _loaded:
        return
    from . import cdn, apis, audit                        # noqa: F401  (se registran al importarse)
    _loaded = True
