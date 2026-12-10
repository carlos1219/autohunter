"""Contexto común de los escaneos: scope, política, HTTP con UA/cabeceras del programa y ritmo (rps)."""
import json, time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..core import cfg, db, pdir


def host_of(u):
    try:
        return (urlparse(u if "://" in u else "http://" + u).hostname or "").lower().strip(".")
    except ValueError:
        return ""


@dataclass
class Ctx:
    slug: str
    P: dict
    scope: object
    dir: object
    rps: float = 1.0
    _last: float = field(default=0.0, repr=False)
    _session: object = field(default=None, repr=False)
    gated: dict = field(default_factory=dict, repr=False)      # base → redirección a login (no es la app)
    requests_made: int = 0

    @classmethod
    def build(cls, slug, P):
        from ..scope import Scope
        from ..stages import load_program
        rps = max(0.2, min(float(P.get("max_rps") or 1), float(cfg()["defaults"]["max_rps"])))
        return cls(slug=slug, P=P, scope=Scope(load_program(slug)), dir=pdir(slug), rps=rps)

    # ------------------------------------------------------------ objetivos
    def allows(self, url_or_host):
        return self.scope.allows(host_of(url_or_host))

    def hosts(self):
        """Hosts en scope conocidos: inventario (httpx) + resueltos por DNS."""
        hs = {r["host"] for r in db().execute("select distinct host from assets where slug=?", (self.slug,)) if r["host"]}
        f = self.dir / "resolved.txt"
        if f.exists():
            hs |= set(f.read_text(encoding="utf-8").split())
        return sorted(h for h in {host_of(h) for h in hs} if h and self.allows(h))

    def assets(self):
        """{host: {"urls": [...], "server": str, "tech": [...], "status": [...], "title": str}} del inventario."""
        out = {}
        for r in db().execute("select url,host,status,title,server,tech from assets where slug=?", (self.slug,)):
            h = host_of(r["host"] or r["url"])
            if not h or not self.allows(h):
                continue
            a = out.setdefault(h, {"urls": [], "server": "", "tech": [], "status": [], "title": ""})
            a["urls"].append(r["url"])
            a["server"] = a["server"] or (r["server"] or "")
            a["title"] = a["title"] or (r["title"] or "")
            a["status"].append(r["status"])
            try:
                a["tech"] += json.loads(r["tech"] or "[]")
            except ValueError:
                pass
        return out

    # ------------------------------------------------------------ HTTP
    def headers(self, extra=None):
        h = {"User-Agent": self.P.get("user_agent") or "Mozilla/5.0"}
        h.update(self.P.get("headers") or {})
        h.update(extra or {})
        return h

    def _wait(self):
        gap = 1.0 / self.rps
        dt = time.monotonic() - self._last
        if dt < gap:
            time.sleep(gap - dt)
        self._last = time.monotonic()

    def request(self, method, url, **kw):
        """Petición con el ritmo y la identidad del programa. Nunca sale de scope. None si falla."""
        if not self.allows(url):
            raise ValueError(f"fuera de scope: {url}")
        import requests, urllib3
        urllib3.disable_warnings()
        if self._session is None:
            self._session = requests.Session()
            from .. import egress
            px = egress.args(self.slug, "python")         # comprobaciones en Python (CDN, APIs, TLS…) por el proxy
            if px:
                self._session.proxies = {"http": px[1], "https": px[1]}
        self._wait()
        self.requests_made += 1
        kw.setdefault("timeout", 10)
        kw.setdefault("allow_redirects", False)
        kw.setdefault("verify", False)
        kw["headers"] = self.headers(kw.get("headers"))
        try:
            return self._session.request(method, url, **kw)
        except Exception:
            return None

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def fetch(self, url, limit=262144, **kw):
        """GET leyendo como mucho `limit` bytes del cuerpo. (respuesta, cuerpo) o (None, b"")."""
        r = self.request("GET", url, stream=True, **kw)
        if r is None:
            return None, b""
        try:
            body = r.raw.read(limit, decode_content=True) or b""
        except Exception:
            body = b""
        finally:
            r.close()
        return r, body
