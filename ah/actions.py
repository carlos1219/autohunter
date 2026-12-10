"""Acciones disparadas desde el panel o Telegram. Cada una valida su entrada."""
import os, re, subprocess, sys
from pathlib import Path
from .core import ROOT, HOME, DATA, db, log, save_cfg
from . import policy as pol

PYW = Path(sys.executable).with_name("pythonw.exe")
SLUG = re.compile(r"^[a-z0-9][a-z0-9\-]{1,120}$")


def _spawn(*args, env=None):
    env = dict(os.environ, AH_HOME=str(HOME), **(env or {}))
    exe = str(PYW if PYW.exists() else sys.executable)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return subprocess.Popen([exe, str(ROOT / "hunter.py"), *args], cwd=str(ROOT), env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=flags, close_fds=True)


def running(ambito=None):
    from . import rounds
    r = rounds.running()
    return bool(r) if ambito is None else rounds.normalize(ambito) in r


PAUSE = DATA / "PAUSED"


def paused():
    return PAUSE.exists()


def _kill_all():
    """Detiene la ronda en curso: procesos hunter.py (salvo el panel) y herramientas dentro de WSL."""
    from .core import NO_WINDOW, cfg
    ps = ("Get-CimInstance Win32_Process | Where-Object { ($_.Name -in 'python.exe','pythonw.exe') -and "
          "$_.CommandLine -like '*hunter.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; "
          "Get-CimInstance Win32_Process -Filter \"Name='java.exe'\" | Where-Object { $_.CommandLine -like '*JadxCLI*' } | "
          "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=60,
                   stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    # wsl pasa los argumentos por un shell: un "|" en el patrón se convertiría en tubería → dos pkill citados
    subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "bash", "-c", "pkill -f '[g]o/bin/'; pkill -f '[b]in/apkeep'; true"],
                   capture_output=True, timeout=60, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    (DATA / "run.lock").unlink(missing_ok=True)
    try:
        from . import jobs
        jobs.cancel(None, "AutoHunter en pausa")
    except Exception:
        pass


def _wsl_tools():
    """[(pid, slug)] de las herramientas de WSL que están tocando ficheros de un programa."""
    import re as _re
    from .core import NO_WINDOW, cfg
    r = subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "ps", "-eo", "pid=,args="], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=30, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    out = []
    for line in r.stdout.splitlines():
        m = _re.match(r"\s*(\d+)\s+(.*)", line)
        s = _re.search(r"/data/programs/([a-z0-9][a-z0-9\-]+)/", m.group(2)) if m else None
        if s:
            out.append((int(m.group(1)), s.group(1)))
    return out


def _kill_auto():
    """Detiene SOLO la ronda automática (la de la tarea programada, `hunter.py run` sin ámbito o `run auto`) y las
    herramientas de sus programas que no estén en un escaneo lanzado a mano. Los escaneos a mano siguen."""
    from . import rounds
    from .core import NO_WINDOW, cfg
    ps = ("Get-CimInstance Win32_Process | Where-Object { ($_.Name -in 'python.exe','pythonw.exe') -and "
          "$_.CommandLine -match 'hunter\\.py\"?\\s+run(\\s+auto)?\\s*$' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=60,
                   stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    manual = [r for r in rounds.running() if r != "auto"]
    victims = [pid for pid, slug in _wsl_tools()
               if rounds.includes("auto", slug) and not any(rounds.includes(m, slug) for m in manual)]
    if victims:
        subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "kill", *map(str, victims)], capture_output=True,
                       timeout=30, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    rounds.lock_path("auto").unlink(missing_ok=True)
    try:
        from . import jobs
        jobs.cancel("auto", "ronda automática en pausa")
    except Exception:
        pass


def set_global_pause(on):
    """La pausa es de la RONDA AUTOMÁTICA (tarea programada cada 2 h): la detiene y no deja que vuelva a arrancar.
    Los escaneos que el operador lanza a mano (una empresa, una plataforma) siguen funcionando con la pausa puesta.
    Para pararlo absolutamente todo está `stop_everything()`."""
    from .core import now
    if on:
        PAUSE.write_text(now(), encoding="utf-8")
        _kill_auto()
        log("panel: ronda automática EN PAUSA (los escaneos a mano siguen permitidos)")
        return "⏸ Ronda automática en pausa: no arrancará sola. Puedes seguir escaneando a mano."
    PAUSE.unlink(missing_ok=True)
    log("panel: ronda automática reanudada")
    return "▶ Ronda automática reanudada: la próxima ronda programada arrancará con normalidad."


def stop_everything():
    """Freno de emergencia: para todas las rondas (automática y a mano) y sus herramientas."""
    _kill_all()
    log("panel: TODO detenido (freno de emergencia)")
    return "⏹ Todo detenido: ronda automática y escaneos a mano."


def stop_run(ambito):
    """Detiene SOLO la ronda de ese ámbito (programa o empresa): su proceso y las herramientas que tocan sus
    ficheros. El resto de rondas sigue."""
    from . import rounds, progress
    from .core import NO_WINDOW, cfg
    a = rounds.normalize(ambito)
    if a == "auto" or a.startswith("pf:"):
        raise ValueError("solo se puede detener el escaneo de un programa o empresa concretos")
    if a not in rounds.running():
        return "No hay ningún escaneo en marcha de " + a
    ps = ("Get-CimInstance Win32_Process | Where-Object { ($_.Name -in 'python.exe','pythonw.exe') -and "
          f"$_.CommandLine -like '*hunter.py*run*{a}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=60,
                   stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "pkill", "-f", f"programs/{a}/"],
                   capture_output=True, timeout=60, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    from . import jobs
    for pid in jobs.cancel(a, "detenido a mano desde el panel"):     # el pid del trabajo, por si la línea
        if os.name == "nt":                                           # de comandos no casa con el patrón
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=30,
                           stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    rounds.lock_path(a).unlink(missing_ok=True)
    progress.finish(a, "detenido")
    log(f"panel: escaneo de {a} detenido a mano")
    return f"⏹ Escaneo de {a} detenido."


def start_run(ambito=None):
    """Escaneo lanzado a mano: se permite aunque la ronda automática esté en pausa."""
    from . import rounds
    from .platforms import NAMES
    a = rounds.normalize(ambito)
    busy = rounds.blocker(a)
    if busy:
        return f"Ya hay una ronda en marcha que toca esos programas ({busy}). Espera a que termine."
    if a not in ("auto",) and not a.startswith("pf:"):
        _known(a)
    from . import jobs
    jobs.start(jobs.enqueue("run", a), _spawn)        # cola (ah/jobs.py): hunter.py reclama el trabajo al arrancar
    log(f"panel: ronda lanzada a mano ({a})")
    what = ("todas las plataformas (sin tus empresas)" if a == "auto" else
            NAMES.get(a[3:], a[3:]) if a.startswith("pf:") else a)
    return f"▶ Ronda lanzada: {what}."


def _known(slug):
    if not slug or not SLUG.match(slug):
        raise ValueError("slug no válido")
    if not db().execute("select 1 from programs where slug=?", (slug,)).fetchone():
        raise ValueError("programa desconocido")
    return slug


def enroll(slug):
    _known(slug)
    _spawn("enroll", slug)
    log(f"panel: inscribiendo {slug}")
    return f"Inscribiendo {slug}: sus reglas quedan en cola para Claude; hasta entonces solo DNS pasivo."


def set_paused(slug, paused):
    _known(slug)
    p = pol.load(slug)
    p["paused"] = bool(paused)
    pol.save(slug, p)
    log(f"panel: {slug} {'en pausa' if paused else 'reanudado'}")
    return f"{slug}: {'en pausa' if paused else 'reanudado'}"


def hunt(slug):
    _known(slug)
    from .hunt import queue
    queue(slug)
    log(f"panel: brief de caza en cola para {slug}")
    return f"Brief de {slug} en cola: la tarea de Claude devolverá el plan (o pídeselo en una sesión)."


def save_mobsf(url, key):
    if url and not re.match(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?/?$", url):
        raise ValueError("MobSF debe ser local (127.0.0.1/localhost)")
    save_cfg({"mobsf": {"url": url or "http://127.0.0.1:8000", "api_key": key or ""}})
    return "MobSF guardado."


def save_client(b):
    """Alta/edición de un cliente propio (validación en ah/clients.py)."""
    from . import clients
    fields = ("name", "contact", "scope", "oos", "valid_from", "valid_to", "mode", "max_rps", "user_agent",
              "notes", "doc_b64", "doc_name")
    slug = clients.save({k: b.get(k) for k in fields})
    c = clients.load(slug)
    st = clients.status(c, slug)
    extra = "" if st == "en curso" else f" Sin autorización vigente ({st}): de momento solo recon pasivo."
    return f"Cliente guardado: {c['name']}.{extra}"
