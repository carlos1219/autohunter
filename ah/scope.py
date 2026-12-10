"""Normaliza el scope de YWH y decide si un host está dentro. Ante la duda: FUERA."""
import re
from urllib.parse import urlparse

WEB_TYPES = {"web-application", "api", "wildcard", "ip-address"}
# "lo que requiere login está fuera de scope" / "no damos credenciales": cambia por completo qué se puede cazar
LOGIN_OOS = re.compile(r"(requires? (a )?(login|authentication)[^.]{0,60}(out(side)? of (the )?scope|not (in )?scope|"
                       r"not eligible)|(will not|won.t|do not|don.t) provide (any )?(access )?(credentials|accounts?))", re.I)


def _expand(s):
    """'www.x.(com|de)' -> ['www.x.com','www.x.de'] (recursivo)."""
    m = re.search(r"\(([^()]+)\)", s)
    if not m:
        return [s]
    out = []
    for alt in m.group(1).split("|"):
        out += _expand(s[:m.start()] + alt + s[m.end():])
    return out


def _host_of(s):
    s = s.strip().replace(" ", "")
    if "://" not in s:
        s = "http://" + s
    try:
        return (urlparse(s).hostname or "").lower().strip(".")
    except ValueError:            # corchetes raros, etc. -> no es un host válido
        return ""


def host_patterns(raw):
    """De una entrada de scope saca patrones de host ('*.x.com' o 'x.com'). [] si no es web."""
    pats = []
    raw = re.sub(r"\*\.\s+", "*.", raw)          # "*. vfsevisa.id" (scope real de VFS) → "*.vfsevisa.id"
    for chunk in re.split(r"[\s,]+", raw.strip()):
        if not chunk or chunk.startswith(("play.google", "https://play.google", "https://apps.apple",
                                          "https://github.com", "github.com")):
            continue
        for e in _expand(chunk):
            bare = re.sub(r"^[a-z]+://", "", e.replace(" ", ""), flags=re.I)
            path = bare.split("/", 1)[1] if "/" in bare else ""
            if path.strip("/*"):          # scope restringido a una ruta -> revisión manual
                continue
            wild = bare.startswith("*")
            h = _host_of(bare.replace("*.", "").replace("*", ""))
            if h and re.fullmatch(r"[a-z0-9.\-]+", h) and "." in h:
                pats.append(("*." + h) if wild else h)
    return pats


def _spec(pat):
    """Especificidad de un patrón: host exacto > comodín; a igualdad, más etiquetas = más específico."""
    return (0 if pat.startswith("*.") else 1, pat.lstrip("*.").count(".") + 1)


def _match(host, pat):
    if pat.startswith("*."):
        base = pat[2:]
        return host == base or host.endswith("." + base)
    return host == pat


class Scope:
    def __init__(self, program):
        self.inc, self.exc, self.android, self.ios, self.repos, self.manual = [], [], [], [], [], []
        for s in program.get("scopes") or []:
            raw, t = s["scope"], s["scope_type"]
            self.android += re.findall(r"play\.google\.com/store/apps/details\?(?:\S*&)?id=([\w.]+)", raw)
            if t == "mobile-application-android" and re.fullmatch(r"[a-z][\w]*(\.[\w]+)+", raw.strip()):
                self.android.append(raw.strip())          # id de paquete a pelo
            if "apps.apple.com" in raw:
                self.ios.append(raw.split()[0])
            for m in re.findall(r"https?://github\.com/[\w.\-]+/[\w.\-]+", raw):
                self.repos.append(m)
            if t in WEB_TYPES or t in ("other", "application"):
                pats = host_patterns(raw)
                self.inc += pats
                if not pats and t in WEB_TYPES:
                    self.manual.append(raw)
            elif t not in ("mobile-application-android", "mobile-application-ios", "mobile-application"):
                self.manual.append(raw)
        self.oos_notes = []                    # frases de texto libre en "out of scope" (p.ej. "lo que requiere login")
        for o in program.get("out_of_scope") or []:
            o = o if isinstance(o, str) else str(o)
            pats = host_patterns(o)
            self.exc += pats
            if not pats and len(o.split()) >= 4:
                self.oos_notes.append(o.strip())
        nq = " ".join(map(str, program.get("non_qualifying_vulnerability") or []))
        self.login_out_of_scope = bool(LOGIN_OOS.search(" ".join(self.oos_notes) + " " + nq + " " + (program.get("rules") or "")))
        self.inc = sorted(set(self.inc))
        self.exc = sorted(set(self.exc))

    def roots(self):
        """Dominios para enumerar subdominios (solo wildcards)."""
        return sorted({p[2:] for p in self.inc if p.startswith("*.")})

    def exact(self):
        return sorted({p for p in self.inc if not p.startswith("*.")})

    def allows(self, host):
        """Dentro si casa con el scope y NO lo excluye un patrón OOS igual o más específico.
        Ej.: scope `m.pagoid.id` + OOS `*.pagoid.id` → dentro (lo explícito gana al comodín general);
        scope `*.nordtel.se` + OOS `*.tv.nordtel.se` → x.tv.nordtel.se fuera (OOS más específico)."""
        host = (host or "").lower().strip(".")
        if not host:
            return False
        ins = [p for p in self.inc if _match(host, p)]
        if not ins:
            return False
        best = max(_spec(p) for p in ins)
        return not any(_match(host, p) and _spec(p) >= best for p in self.exc)

    def summary(self):
        return (f"wildcards={len(self.roots())} hosts={len(self.exact())} OOS={len(self.exc)} "
                f"android={len(self.android)} ios={len(self.ios)} repos={len(self.repos)} manual={len(self.manual)}")
