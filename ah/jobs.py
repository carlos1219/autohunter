"""Cola de trabajos en SQLite (tabla `jobs`): encolar, arrancar, reclamar, terminar y cancelar rondas.

Estados: queued → running → done | failed | cancelled.

Cerrojo por ámbito (con migración suave):
  - Una ronda en marcha tiene una fila `running` con su pid Y su fichero `data/run.<ámbito>.lock` (el que ya
    usaban `rounds`, la carpeta estable en `main` y el panel). El fichero se mantiene mientras haya código que
    solo lo conozca a él; cuando `main` lleve esta cola, se puede retirar.
  - Si el proceso de una fila `running` ya no existe (PC suspendido, proceso matado), `reap()` la marca `failed`
    y borra su cerrojo: ya no hay que esperar las 6 h de caducidad del fichero.
  - Un `run*.lock` SIN fila en la tabla (ronda lanzada por una versión anterior) se respeta igual que antes.
  - Borrar el cerrojo (lo que hace `stop_run`, o una versión anterior al terminar) libera el ámbito: la fila
    pasa a `cancelled`/`done` en el siguiente `reap()`.

La tarea programada (`hunter.py run`) no cambia: reclama su propia fila al arrancar (`claim`).
"""
import os, sys
from .core import db, now

SCHEMA = """
create table if not exists jobs(
  id integer primary key, kind text, ambito text, state text, pid int,
  created text, started text, ended text, error text);
create index if not exists jobs_state on jobs(state, ambito);
"""
KINDS = {"run"}
ACTIVE = ("queued", "running")


def con():
    c = db()
    c.executescript(SCHEMA)
    return c


def pid_alive(pid):
    if not pid:
        return False
    pid = int(pid)
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)          # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
        k32.CloseHandle(h)
        return bool(ok) and code.value == 259            # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def reap(c=None):
    """Cierra las filas `running` cuyo proceso murió o cuyo cerrojo ya no existe."""
    from . import rounds
    c = c or con()
    for r in c.execute("select id, ambito, pid from jobs where state='running'").fetchall():
        lock = rounds.lock_path(r["ambito"])
        if not pid_alive(r["pid"]):
            c.execute("update jobs set state='failed', ended=?, error=coalesce(error,'el proceso terminó sin cerrar "
                      "su trabajo') where id=?", (now(), r["id"]))
            if lock.exists() and lock.read_text(errors="replace").strip() == str(r["pid"]):
                lock.unlink(missing_ok=True)
        elif not lock.exists():
            c.execute("update jobs set state='cancelled', ended=?, error=coalesce(error,'cerrojo retirado') "
                      "where id=?", (now(), r["id"]))
    c.commit()


def running_ambitos():
    """Ámbitos con un trabajo `running` vivo según la tabla."""
    c = con()
    reap(c)
    return sorted({r["ambito"] for r in c.execute("select ambito from jobs where state='running'")})


def enqueue(kind, ambito):
    from . import rounds
    if kind not in KINDS:
        raise ValueError(f"tipo de trabajo no válido: {kind!r}")
    a = rounds.normalize(ambito)
    c = con()
    cur = c.execute("insert into jobs(kind,ambito,state,created) values(?,?,'queued',?)", (kind, a, now()))
    c.commit()
    return cur.lastrowid


def get(job_id):
    r = con().execute("select * from jobs where id=?", (int(job_id),)).fetchone()
    return dict(r) if r else None


def start(job_id, spawn):
    """Arranca un trabajo en cola con `spawn(*args, env=...)` → objeto con `.pid` (o None)."""
    j = get(job_id)
    if not j or j["state"] != "queued":
        return None
    p = spawn(j["kind"], j["ambito"], env={"AH_JOB_ID": str(j["id"])})
    if p is not None and getattr(p, "pid", None):
        c = con()                                        # pid del lanzador; `claim` lo cambia por el suyo
        c.execute("update jobs set pid=? where id=? and state='queued'", (p.pid, j["id"]))
        c.commit()
    return p


def claim(ambito, job_id=None):
    """Reclama el ámbito para este proceso: (job_id, None) o (None, ámbito que lo bloquea).
    Comprueba y escribe dentro de una transacción inmediata para que dos procesos no entren a la vez."""
    from . import rounds
    a = rounds.normalize(ambito)
    c = con()
    reap(c)
    c.isolation_level = None
    c.execute("begin immediate")
    try:
        if job_id:
            j = c.execute("select state from jobs where id=?", (int(job_id),)).fetchone()
            if not j or j["state"] != "queued":          # cancelado antes de arrancar (o id ajeno)
                c.execute("commit")
                return None, (j["state"] if j else "desconocido")
        busy = next((r for r in rounds._locked() if rounds.overlaps(r, a)), None)
        if busy:
            if job_id:
                c.execute("update jobs set state='cancelled', ended=?, error=? where id=?",
                          (now(), f"bloqueado por la ronda {busy}", int(job_id)))
            c.execute("commit")
            return None, busy
        if job_id:
            c.execute("update jobs set state='running', pid=?, started=? where id=?", (os.getpid(), now(), int(job_id)))
            jid = int(job_id)
        else:
            jid = c.execute("insert into jobs(kind,ambito,state,pid,created,started) values('run',?,'running',?,?,?)",
                            (a, os.getpid(), now(), now())).lastrowid
        rounds.lock_path(a).write_text(str(os.getpid()))
        c.execute("commit")
        return jid, None
    except Exception:
        c.execute("rollback")
        raise


def finish(job_id, state="done", error=None):
    if not job_id:
        return
    c = con()
    c.execute("update jobs set state=?, ended=?, error=coalesce(?, error) where id=? and state='running'",
              (state, now(), error, int(job_id)))
    c.commit()


def cancel(ambito=None, reason="cancelado desde el panel"):
    """Marca como cancelados los trabajos en cola/en marcha de `ambito` (o todos). Devuelve los pids afectados;
    matar los procesos sigue siendo cosa de `actions` (también hay herramientas dentro de WSL)."""
    c = con()
    q, args = "select id, pid from jobs where state in ('queued','running')", []
    if ambito:
        from . import rounds
        q += " and ambito=?"
        args.append(rounds.normalize(ambito))
    rows = c.execute(q, args).fetchall()
    for r in rows:
        c.execute("update jobs set state='cancelled', ended=?, error=? where id=?", (now(), reason, r["id"]))
    c.commit()
    return [r["pid"] for r in rows if r["pid"]]


def recent(limit=20, ambito=None):
    q, args = "select * from jobs", []
    if ambito:
        q += " where ambito=?"
        args.append(ambito)
    return [dict(r) for r in con().execute(q + " order by id desc limit ?", (*args, int(limit)))]
