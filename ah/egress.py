"""Egress guard: proxy HTTP/CONNECT local por el que salen las herramientas de la ronda (httpx, nuclei, katana).

Cada conexión se identifica con credenciales de proxy `http://<slug>:<herramienta>@<host>:<puerto>` (Go las manda
en `Proxy-Authorization` tanto en CONNECT como en HTTP plano), se comprueba y se registra en la tabla `egress_log`
(programa, herramienta, host:puerto, hora, bytes, permitido o motivo del bloqueo). Se RECHAZA:
  - un programa que no pertenece al ámbito de la ronda que levantó el proxy;
  - un host que no pasa `Scope.allows()` de ese programa (p. ej. un redirect a un dominio fuera de scope);
  - un destino que resuelve a loopback / link-local / multicast (el panel, metadatos, etc.), y uno privado salvo
    que el propio scope lo liste como IP.
Se conecta a la IP ya comprobada (sin segunda resolución DNS).

Activación: `egress.enabled: true` en config.yaml (por defecto false). Con el proxy activado, si no puede arrancar
la ronda NO se lanza (cerrado ante el fallo). Desde WSL2 (red NAT) el host Windows es la puerta de enlace por
defecto de WSL: `ip route show default | awk '{print $3}'` (es lo que hace `wsl_gateway()`); el proxy escucha en
esa IP (vEthernet de WSL), no en 0.0.0.0. En modo de red `mirrored` WSL ve 127.0.0.1 del host y se usa ese.
"""
import base64, ipaddress, re, selectors, socket, socketserver, subprocess, threading, time
from .core import db, log, now

SCHEMA = """
create table if not exists egress_log(
  id integer primary key, ts text, ambito text, slug text, tool text, method text, host text, port int,
  allowed int, reason text, bytes_up int default 0, bytes_down int default 0, ms int);
create index if not exists egress_slug on egress_log(slug, ts);
"""
SLUG = re.compile(r"^[a-z0-9][a-z0-9\-]{1,120}$")
TOOL = re.compile(r"^[a-z0-9_\-]{1,32}$")
MAX_HEAD = 64 * 1024
IDLE = 300

_current = None                          # Guard de esta ronda (un proceso hunter.py = una ronda = un proxy)
_wlock = threading.Lock()


def con():
    c = db()
    c.executescript(SCHEMA)
    return c


def _default_scope(slug):
    from .scope import Scope
    from .stages import load_program
    return Scope(load_program(slug))


class Guard:
    def __init__(self, ambito, host="127.0.0.1", port=0, public_host=None, allow_clients=None, scope_for=None,
                 includes=None):
        from . import rounds
        self.ambito = rounds.normalize(ambito)
        self.host, self.port = host, int(port or 0)
        self.public_host = public_host or host
        self.scope_for = scope_for or _default_scope
        self.includes = includes or (lambda slug: rounds.includes(self.ambito, slug))
        nets = list(allow_clients or [])
        if not ipaddress.ip_address(host).is_loopback:
            nets.append(f"{host}/20")                 # la subred NAT de WSL2 es una /20
        self.nets = [ipaddress.ip_network(n, strict=False) for n in ["127.0.0.0/8", "::1/128", *nets]]
        self._scopes, self.srv = {}, None
        self.block_local = True                       # solo los tests lo apagan (servidor de prueba en 127.0.0.1)
        con().close()

    # ------------------------------------------------------------ ciclo de vida
    def start(self):
        guard = self

        class Srv(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = False

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                guard._handle(self.request, self.client_address)

        self.srv = Srv((self.host, self.port), Handler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, name="egress-guard", daemon=True).start()
        log(f"egress: proxy en {self.host}:{self.port} para la ronda {self.ambito} (WSL → {self.public_host})")
        return self

    def stop(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None

    def url(self, slug, tool):
        return f"http://{slug}:{tool}@{self.public_host}:{self.port}"

    # ------------------------------------------------------------ decisión
    def scope(self, slug):
        if slug not in self._scopes:
            self._scopes[slug] = self.scope_for(slug)
        return self._scopes[slug]

    def decide(self, slug, host, port):
        """(None, [ips]) si se permite; (motivo, []) si se bloquea."""
        if not slug or not SLUG.match(slug):
            return "sin programa (credenciales de proxy)", []
        if not self.includes(slug):
            return f"programa fuera de la ronda {self.ambito}", []
        if not (0 < port < 65536):
            return "puerto no válido", []
        try:
            if not self.scope(slug).allows(host):
                return "fuera de scope", []
        except Exception as e:
            return f"scope ilegible: {e.__class__.__name__}", []
        literal = _ip(host)
        try:
            ips = [literal] if literal else sorted({ipaddress.ip_address(a[4][0].split("%")[0]) for a in
                                                    socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}, key=str)
        except (socket.gaierror, UnicodeError):
            return "no resuelve", []
        for ip in ips if self.block_local else []:
            if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
                return f"destino local ({ip})", []
            if ip.is_private and not literal:
                return f"resuelve a IP privada ({ip})", []
        return None, ips

    # ------------------------------------------------------------ conexión
    def _handle(self, cs, addr):
        t0, rec = time.time(), {"method": "?", "host": "", "port": 0, "slug": None, "tool": None}
        cs.settimeout(30)
        try:
            if not any(ipaddress.ip_address(addr[0].split("%")[0]) in n for n in self.nets):
                return self._log(rec, False, f"cliente no permitido {addr[0]}", t0)
            head, rest = _read_head(cs)
            if head is None:
                return
            lines = head.decode("latin-1").split("\r\n")
            try:
                method, target, version = lines[0].split(" ", 2)
            except ValueError:
                cs.sendall(_resp(400, "Bad Request"))
                return self._log(rec, False, "petición mal formada", t0)
            hdrs = [h.split(":", 1) for h in lines[1:] if ":" in h]
            rec["method"] = method.upper()
            rec["slug"], rec["tool"] = _creds(hdrs)
            if rec["method"] == "CONNECT":
                host, _, port = target.rpartition(":")
                host, port = host.strip("[]").lower(), int(port) if port.isdigit() else 0
            else:
                m = re.match(r"(?i)^http://(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?([^#]*)$", target)
                if not m:
                    cs.sendall(_resp(400, "Solo proxy HTTP absoluto o CONNECT"))
                    return self._log(rec, False, "destino no válido", t0)
                host, port, path = m.group(1).strip("[]").lower(), int(m.group(2) or 80), m.group(3) or "/"
            rec["host"], rec["port"] = host, port
            if not rec["slug"]:
                cs.sendall(_resp(407, "Proxy Authentication Required",
                                 extra="Proxy-Authenticate: Basic realm=\"autohunter\"\r\n"))
                return self._log(rec, False, "sin programa (credenciales de proxy)", t0)
            why, ips = self.decide(rec["slug"], host, port)
            if why:
                cs.sendall(_resp(403, f"AutoHunter egress: bloqueado ({why})"))
                return self._log(rec, False, why, t0)
            try:
                up = socket.create_connection((str(ips[0]), port), timeout=10)
            except OSError as e:
                cs.sendall(_resp(502, "Bad Gateway"))
                return self._log(rec, True, f"error de conexión: {e.__class__.__name__}", t0)
            with up:
                if rec["method"] == "CONNECT":
                    cs.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    first = rest
                else:
                    keep = [(k, v) for k, v in hdrs if k.strip().lower() not in
                            ("proxy-authorization", "proxy-connection", "connection", "keep-alive")]
                    if not any(k.strip().lower() == "host" for k, _ in keep):
                        keep.insert(0, ("Host", f" {host}" + ("" if port == 80 else f":{port}")))
                    first = (f"{method} {path} {version}\r\n" + "".join(f"{k}:{v}\r\n" for k, v in keep)
                             + "Connection: close\r\n\r\n").encode("latin-1") + rest
                rec["up"], rec["down"] = _relay(cs, up, first)
            self._log(rec, True, None, t0)
        except Exception as e:                                   # nunca tumba el proxy
            self._log(rec, False, f"error: {e.__class__.__name__}", t0)
        finally:
            try:
                cs.close()
            except OSError:
                pass

    def _log(self, rec, allowed, reason, t0):
        try:
            with _wlock:
                c = con()
                c.execute("insert into egress_log(ts,ambito,slug,tool,method,host,port,allowed,reason,bytes_up,"
                          "bytes_down,ms) values(?,?,?,?,?,?,?,?,?,?,?,?)",
                          (now(), self.ambito, rec.get("slug"), rec.get("tool"), rec.get("method"), rec.get("host"),
                           rec.get("port"), int(bool(allowed)), reason, rec.get("up", 0), rec.get("down", 0),
                           int((time.time() - t0) * 1000)))
                c.commit()
                c.close()
        except Exception:
            pass


# ---------------------------------------------------------------- utilidades de red
def _ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _resp(code, msg, extra=""):
    body = (msg + "\n").encode()
    return (f"HTTP/1.1 {code} {msg.split(':')[0][:60]}\r\n{extra}Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("latin-1") + body


def _read_head(cs):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = cs.recv(8192)
        if not chunk:
            return None, b""
        buf += chunk
        if len(buf) > MAX_HEAD:
            return None, b""
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head, rest


def _creds(hdrs):
    for k, v in hdrs:
        if k.strip().lower() == "proxy-authorization":
            try:
                kind, b64 = v.strip().split(" ", 1)
                user, _, pw = base64.b64decode(b64).decode("utf-8", "replace").partition(":")
            except ValueError:
                return None, None
            if kind.lower() == "basic" and SLUG.match(user):
                return user, (pw if TOOL.match(pw) else "desconocida")
    return None, None


def _relay(a, b, first=b""):
    """Copia en los dos sentidos hasta que uno cierre o pasen IDLE s sin tráfico. Devuelve (subida, bajada)."""
    up = down = 0
    if first:
        b.sendall(first)
        up += len(first)
    a.setblocking(False)
    b.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(a, selectors.EVENT_READ, b)
    sel.register(b, selectors.EVENT_READ, a)
    try:
        while True:
            ev = sel.select(timeout=IDLE)
            if not ev:
                break
            for key, _ in ev:
                try:
                    data = key.fileobj.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    data = b""
                if not data:
                    return up, down
                key.data.setblocking(True)
                key.data.sendall(data)
                key.data.setblocking(False)
                if key.fileobj is a:
                    up += len(data)
                else:
                    down += len(data)
    finally:
        sel.close()
    return up, down


# ---------------------------------------------------------------- integración con la ronda
def settings():
    from .core import cfg
    return {"enabled": False, "host": "auto", "port": 0, "allow_clients": [], **((cfg().get("egress") or {}))}


def wsl_gateway():
    """IP del host Windows vista desde WSL2 (NAT): la puerta de enlace por defecto de WSL."""
    from .core import NO_WINDOW, cfg
    r = subprocess.run(["wsl", "-d", cfg()["wsl_distro"], "--", "ip", "route", "show", "default"],
                       capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", r.stdout or "")
    return m.group(1) if m else None


def maybe_start(ambito):
    """Arranca el proxy si `egress.enabled`. Devuelve el Guard o None. Si está activado y no arranca, lanza."""
    global _current
    s = settings()
    if not s.get("enabled"):
        return None
    host = s.get("host") or "auto"
    if host == "auto":
        gw = wsl_gateway()
        candidates = [gw, "127.0.0.1"] if gw else ["127.0.0.1"]
    else:
        candidates = [host]
    last = None
    for h in candidates:
        try:
            _current = Guard(ambito, h, s.get("port") or 0, allow_clients=s.get("allow_clients")).start()
            return _current
        except OSError as e:                 # p. ej. modo mirrored: la "puerta de enlace" no es una IP de este PC
            last = e
    raise RuntimeError(f"egress: no puedo escuchar en {candidates}: {last}")


def stop():
    global _current
    if _current:
        _current.stop()
        _current = None


def args(slug, tool, flag="-proxy"):
    """Argumentos de proxy para una herramienta de esta ronda ([] si el egress guard no está activo)."""
    return [flag, _current.url(slug, tool)] if _current else []


def summary(slug, last=15):
    c = con()
    r = c.execute("select count(*) n, count(distinct host) h, coalesce(sum(allowed=0),0) k, "
                  "coalesce(sum(bytes_up+bytes_down),0) b, max(ts) ts from egress_log where slug=?", (slug,)).fetchone()
    top = c.execute("select host, count(*) n from egress_log where slug=? and allowed=1 group by host "
                    "order by n desc limit 8", (slug,)).fetchall()
    blocked = c.execute("select host, reason, count(*) n, max(ts) ts from egress_log where slug=? and allowed=0 "
                        "group by host, reason order by ts desc limit 10", (slug,)).fetchall()
    recent = c.execute("select ts, tool, method, host, port, allowed, reason, bytes_up, bytes_down from egress_log "
                       "where slug=? order by id desc limit ?", (slug, int(last))).fetchall()
    return {"enabled": bool(settings().get("enabled")), "connections": r["n"], "hosts": r["h"], "blocked": r["k"],
            "bytes": r["b"], "last_ts": r["ts"], "top_hosts": [dict(x) for x in top],
            "blocked_hosts": [dict(x) for x in blocked], "recent": [dict(x) for x in recent]}
