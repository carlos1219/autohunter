"""Config, rutas, SQLite, Telegram y ejecución de herramientas en WSL."""
import json, os, sys, sqlite3, subprocess, shlex, time, datetime as dt
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
from pathlib import Path
import requests, yaml

# Windows: lanzar wsl/powershell/java SIN abrir ventana de consola (si no, roban el foco al usuario)
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

ROOT = Path(__file__).resolve().parent.parent          # código
HOME = Path(os.environ.get("AH_HOME") or ROOT)           # datos + config (un worktree de desarrollo
DATA = HOME / "data"                                     #  puede apuntar a la carpeta estable)
QUEUE = DATA / "llm_queue"
LOG = DATA / "hunter.log"
for d in (DATA, QUEUE):
    d.mkdir(parents=True, exist_ok=True)


def cfg():
    p = HOME / "config.yaml"
    if not p.exists():
        p = ROOT / "config.example.yaml"
    return yaml.safe_load(p.read_text(encoding="utf-8"))


def save_cfg(updates):
    """Fusiona `updates` (dict anidado) en HOME/config.yaml."""
    c = cfg()
    for k, v in updates.items():
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            c[k].update(v)
        else:
            c[k] = v
    (HOME / "config.yaml").write_text(yaml.safe_dump(c, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return c


def now():
    return dt.datetime.now().isoformat(timespec="seconds")


def log(msg):
    line = f"[{now()}] {msg}"
    print(line)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def pdir(slug):
    d = DATA / "programs" / slug
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------- SQLite
SCHEMA = """
create table if not exists programs(
  slug text primary key, title text, last_update_at text, scope_hash text,
  first_seen text, enrolled int default 0, policy_status text default 'none',
  last_recon text, last_active text);
create table if not exists assets(
  slug text, url text, host text, status int, title text, server text,
  tech text, first_seen text, last_seen text, primary key(slug,url));
create table if not exists findings(
  id integer primary key, slug text, source text, rule text, severity text,
  target text, detail text, first_seen text, notified int default 0,
  queued int default 0, unique(slug,source,rule,target));
create table if not exists kv(k text primary key, v text);
create table if not exists events(
  id integer primary key, slug text, kind text, title text, detail text, prio int,
  ts text, seen int default 0, unique(slug,kind,title));
create table if not exists passive(
  slug text, kind text, value text, source text, first_seen text,
  primary key(slug,kind,value));
"""


def db():
    con = sqlite3.connect(DATA / "hunter.db", timeout=60)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def kv_get(con, k, default=None):
    r = con.execute("select v from kv where k=?", (k,)).fetchone()
    return json.loads(r["v"]) if r else default


def kv_set(con, k, v):
    con.execute("insert or replace into kv values(?,?)", (k, json.dumps(v)))
    con.commit()


# Prioridad base por tipo de novedad (0-100). Lo nuevo es lo menos probado.
EVENT_PRIO = {"program_new": 90, "scope_added": 85, "takeover": 95, "subdomain_new": 70, "url_new": 60,
              "version_change": 65, "tech_change": 45, "api_new": 55, "file_new": 50, "js_endpoint_new": 45,
              "scope_removed": 25, "rules_changed": 60}
FINDING_PRIO = {"critical": 98, "high": 88, "medium": 68}


def emit(con, slug, kind, title, detail="", prio=None):
    """Registra una novedad (idempotente por slug+kind+title). Devuelve True si es nueva."""
    cur = con.execute("insert or ignore into events(slug,kind,title,detail,prio,ts) values(?,?,?,?,?,?)",
                      (slug, kind, title[:300], (detail or "")[:4000], prio if prio is not None else EVENT_PRIO.get(kind, 50), now()))
    con.commit()
    return cur.rowcount == 1


def add_finding(con, slug, source, rule, severity, target, detail):
    """Devuelve True si es nuevo."""
    cur = con.execute(
        "insert or ignore into findings(slug,source,rule,severity,target,detail,first_seen) values(?,?,?,?,?,?,?)",
        (slug, source, rule, severity, target, detail[:2000], now()))
    con.commit()
    from . import verify                                  # menos FP: recurrencia y reglas silenciadas
    if cur.rowcount != 1:
        verify.mark_seen(con, slug, source, rule, target)
        return False
    try:
        silenced = verify.on_new(con, cur.lastrowid, source, rule)
    except Exception as e:
        log(f"verify.on_new: {e}")
        silenced = False
    if severity in FINDING_PRIO and not silenced:
        emit(con, slug, "takeover" if source == "takeover-dns" else "finding",
             f"[{severity}] {source}:{rule} → {target}"[:300], detail[:1500], FINDING_PRIO[severity])
    return True


# ---------------------------------------------------------------- Telegram
def notify(text):
    t = cfg().get("telegram") or {}
    if not t.get("bot_token") or not t.get("chat_id"):
        log("[notify:sin-telegram] " + text.replace("\n", " | ")[:400])
        return
    for i in range(0, len(text), 3900):
        try:
            requests.post(f"https://api.telegram.org/bot{t['bot_token']}/sendMessage",
                          data={"chat_id": t["chat_id"], "text": text[i:i + 3900],
                                "disable_web_page_preview": "true"}, timeout=20)
        except Exception as e:
            log(f"telegram error: {e}")


# ---------------------------------------------------------------- WSL
def to_wsl(p: Path):
    p = Path(p).resolve()
    return "/mnt/" + p.drive[0].lower() + p.as_posix()[2:]


def tool(name):
    c = cfg()
    base = c.get("wsl_bin") if name == "apkeep" else c.get("wsl_tools")
    return f"{base}/{name}"


def wsl(args, timeout=3600):
    """Ejecuta una lista de argumentos dentro de WSL. Rutas Windows -> /mnt/..."""
    conv = [to_wsl(a) if isinstance(a, Path) else str(a) for a in args]
    # el primer argumento puede llevar ~ : no lo citamos para que bash lo expanda
    cmd = conv[0] + " " + " ".join(shlex.quote(a) for a in conv[1:])
    t0 = time.time()
    r = subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "bash", "-lc", cmd],
                       stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    log(f"wsl {Path(conv[0]).name} rc={r.returncode} {time.time() - t0:.0f}s")
    if r.returncode != 0 and r.stderr:
        log("  stderr: " + r.stderr.strip()[-400:])
    return r


def canary(url, policy, timeout=12):
    """Una petición normal (UA/cabeceras del programa). True si el objetivo nos está frenando:
    429, o un 403/503 con desafío de Cloudflare (`cf-mitigated`)."""
    h = {"User-Agent": policy.get("user_agent") or "Mozilla/5.0"}
    h.update(policy.get("headers") or {})
    try:
        r = requests.get(url, headers=h, timeout=timeout, allow_redirects=False, verify=False)
    except Exception:
        return False
    return r.status_code == 429 or (r.status_code in (403, 503) and "cf-mitigated" in {k.lower() for k in r.headers})


def wsl_guarded(args, canary_url, policy, kill_pattern, timeout=3 * 3600, interval=60, stderr_to=None):
    """Como wsl() pero vigilando el objetivo: si el canario detecta freno (429/challenge), mata el proceso
    dentro de WSL (pkill por `kill_pattern`) y devuelve 'throttled'."""
    conv = [to_wsl(a) if isinstance(a, Path) else str(a) for a in args]
    cmd = conv[0] + " " + " ".join(shlex.quote(a) for a in conv[1:])
    if stderr_to:                                   # p. ej. estadísticas de nuclei para el progreso en vivo
        cmd += " 2>> " + shlex.quote(to_wsl(Path(stderr_to)))
    t0 = time.time()
    p = subprocess.Popen(["wsl", "-d", cfg()["wsl_distro"], "--", "bash", "-lc", cmd],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=NO_WINDOW)
    while True:
        try:
            p.wait(timeout=interval)
            log(f"wsl {Path(conv[0]).name} (vigilado) rc={p.returncode} {time.time() - t0:.0f}s")
            return "ok"
        except subprocess.TimeoutExpired:
            pass
        if time.time() - t0 > timeout or canary(canary_url, policy):
            reason = "timeout" if time.time() - t0 > timeout else "throttled"
            subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "pkill", "-f", kill_pattern],
                           stdin=subprocess.DEVNULL, capture_output=True, creationflags=NO_WINDOW)
            p.kill()
            log(f"wsl {Path(conv[0]).name} DETENIDO ({reason}) tras {time.time() - t0:.0f}s: {canary_url}")
            return reason


def header_args(policy, flag="-H"):
    out = []
    for k, v in (policy.get("headers") or {}).items():
        out += [flag, f"{k}: {v}"]
    if policy.get("user_agent"):
        out += [flag, f"User-Agent: {policy['user_agent']}"]
    return out
