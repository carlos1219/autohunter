"""Análisis estático de apps en scope (APK/XAPK) — sin descargar ni ejecutar nada por nuestra cuenta.

El operador deja el APK (sacado de su propio móvil o de Google Play) en data/programs/<slug>/apk/.
Se decompila con jadx (nunca se ejecuta) y se extrae: endpoints en scope, secretos, Firebase,
deeplinks y configuración insegura del manifest. Cero tráfico al objetivo.
"""
import hashlib, json, re, shutil, subprocess, zipfile
from pathlib import Path
from .core import cfg, db, log, now, pdir, add_finding, emit, NO_WINDOW

LIB_PREFIX = re.compile(r"[/\\](android|androidx|kotlin|kotlinx|com[/\\]google|com[/\\]facebook|okhttp3|okio|retrofit2|"
                        r"io[/\\]reactivex|org[/\\](apache|json|jetbrains|intellij|bouncycastle)|com[/\\]squareup|dagger|"
                        r"io[/\\]sentry|com[/\\]airbnb|com[/\\]bumptech|com[/\\]fasterxml|io[/\\]grpc|j\$)[/\\]")
TEXT_EXT = {".java", ".kt", ".xml", ".json", ".js", ".properties", ".txt", ".html", ".smali", ".yml", ".yaml"}
URL_RX = re.compile(r"https?://[a-z0-9][a-z0-9.\-]{1,200}\.[a-z]{2,24}(?::\d{2,5})?(?:/[^\s\"'<>\\)]{0,200})?", re.I)
SECRETS = [
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "low"),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"), "high"),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}"), "medium"),
    ("stripe-live", re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}\b"), "high"),
    ("github-token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"), "high"),
    ("sendgrid", re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b"), "high"),
    ("generic-secret", re.compile(r"(?i)\b(api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password)"
                                  r"\b\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=]{16,})[\"']"), "medium"),
]
FIREBASE_RX = re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com|[a-z0-9\-]+\.firebasestorage\.app|[a-z0-9\-]+\.appspot\.com", re.I)
PLACEHOLDER = re.compile(r"example|changeme|dummy|placeholder|xxxx|your|test|sample|\$\{", re.I)


PLAY_INI = "~/.config/apkeep/apkeep.ini"   # solo para comandos de shell; a apkeep se le pasa la ruta absoluta
_play_ini_abs = None


def play_ini_path():
    """Ruta absoluta del apkeep.ini en WSL. wsl() cita los argumentos, así que un '~' no se expandiría."""
    global _play_ini_abs
    if _play_ini_abs is None:
        from .core import wsl
        home = wsl(["bash", "-c", "printf %s \"$HOME\""], timeout=30).stdout.strip()
        if home.startswith("/"):
            _play_ini_abs = home.rstrip("/") + PLAY_INI[1:]
    return _play_ini_abs
PKG_RX = re.compile(r"^[a-zA-Z][\w]*(\.[\w]+)+$")


def play_configured():
    """¿Existe el apkeep.ini con las credenciales de Google Play (creado por el operador)?"""
    from .core import wsl
    r = wsl(["bash", "-c", f"test -s {PLAY_INI} && grep -q '^email' {PLAY_INI} && echo ok"], timeout=30)
    return r.stdout.strip() == "ok"


def play_download(slug, packages, out, every_days=7, pause=12):
    """Descarga desde Google Play (fuente oficial) las apps Android en scope, como mucho una vez por
    semana por app y con pausa entre descargas. Sin credenciales configuradas, no hace nada."""
    import time
    from .core import wsl, kv_get, kv_set
    if (cfg().get("mobile") or {}).get("auto_download") is False or not play_configured():
        return []
    ini = play_ini_path()
    if not ini:
        log("mobile: no pude resolver $HOME en WSL; no descargo")
        return []
    con = db()
    got = []
    for pkg in packages:
        if not PKG_RX.match(pkg):
            continue
        key = f"play_dl:{slug}:{pkg}"
        last = kv_get(con, key)
        if last and (time.time() - last) < every_days * 86400:
            continue
        dl = out / "_dl"
        shutil.rmtree(dl, ignore_errors=True)
        dl.mkdir()
        r = wsl(["~/bin/apkeep", "-a", pkg, "-d", "google-play", "-i", ini, dl], timeout=1800)
        files = [f for f in dl.iterdir() if f.suffix.lower() in (".apk", ".xapk")]
        for f in files:                                   # reemplaza la versión anterior (el análisis va por sha256)
            shutil.move(str(f), str(out / f.name))
        shutil.rmtree(dl, ignore_errors=True)
        ok = bool(files)
        # éxito: no repetir en `every_days`; fallo: reintentar al día siguiente, no dentro de una semana
        kv_set(con, key, time.time() if ok else time.time() - max(every_days - 1, 0) * 86400)
        log(f"mobile {slug}: Google Play {pkg} → {'descargada' if ok else 'fallo: ' + (r.stderr or r.stdout)[-160:]}")
        if ok:
            got.append(pkg)
        time.sleep(pause)
    return got


def jadx_jar():
    j = (cfg().get("mobile") or {}).get("jadx_jar")
    if j and Path(j).exists():
        return Path(j)
    base = Path.home() / "AppData/Local/Microsoft/WinGet/Packages"
    hits = sorted(base.glob("Skylot.jadx*/lib/jadx*all*.jar")) if base.exists() else []
    return hits[-1] if hits else None


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _base_apk(p, work):
    """XAPK/APKS = zip con varios APK: nos quedamos con el más grande (el base)."""
    if p.suffix.lower() == ".apk":
        return p
    with zipfile.ZipFile(p) as z:
        apks = sorted([i for i in z.infolist() if i.filename.endswith(".apk")], key=lambda i: -i.file_size)
        if not apks:
            return None
        out = work / Path(apks[0].filename).name
        with z.open(apks[0]) as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        return out


# jadx corre con prioridad baja de Windows: si el operador usa el PC, el sistema le da preferencia a él
LOW_PRIORITY = getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)


def free_ram_gb():
    """RAM física libre en GB (Windows, sin dependencias). None si no se puede saber."""
    try:
        import ctypes

        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        m = MS()
        m.dwLength = ctypes.sizeof(MS)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return None
        return m.ullAvailPhys / 2 ** 30
    except Exception:
        return None


def heap_gb():
    h = str((cfg().get("mobile") or {}).get("jadx_heap", "3g"))
    if not re.fullmatch(r"\d{1,3}[mg]", h):
        h = "3g"
    return int(h[:-1]) / (1024 if h.endswith("m") else 1)


def wait_for_ram(need_gb, max_wait=1800, step=30, sleep=None):
    """Antes de lanzar jadx: espera a que haya `need_gb` de RAM libre (como mucho `max_wait` s).
    Así dos análisis en paralelo no mandan el PC a la memoria virtual. Devuelve True si hubo RAM."""
    import time
    sleep = sleep or time.sleep
    waited = 0
    while True:
        free = free_ram_gb()
        if free is None or free >= need_gb:
            return True
        if waited >= max_wait:
            return False
        sleep(step)
        waited += step


def jadx_args(jar, apk, out, full):
    """Hilos y memoria por análisis, configurables (`mobile.jadx_threads`, `mobile.jadx_heap`)."""
    m = cfg().get("mobile") or {}
    threads = max(1, int(m.get("jadx_threads", 4)))
    heap = str(m.get("jadx_heap", "3g"))
    if not re.fullmatch(r"\d{1,3}[mg]", heap):
        heap = "3g"
    return (["java", f"-Xmx{heap}", "-cp", str(jar), "jadx.cli.JadxCLI", "-d", str(out), "-j", str(threads),
             "--no-imports", "--show-bad-code", "--log-level", "ERROR"] + ([] if full else ["--no-src"]) + [str(apk)])


def decompile(apk, out, timeout=1800, full=None):
    """Por defecto solo recursos (`--no-src`, segundos). `full=True` decompila también el código;
    si se corta por tiempo se analiza lo que haya salido en vez de perderlo."""
    jar = jadx_jar()
    if not jar:
        raise RuntimeError("jadx no encontrado (winget install Skylot.jadx o config mobile.jadx_jar)")
    full = (cfg().get("mobile") or {}).get("full_decompile", False) if full is None else full
    out.mkdir(parents=True, exist_ok=True)
    args = jadx_args(jar, apk, out, full)
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                         creationflags=NO_WINDOW | LOW_PRIORITY)
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        log(f"mobile: jadx cortado a los {timeout}s; analizo la salida parcial")
    return out


def dex_strings(apk, min_len=6):
    """Strings de todos los classes*.dex (las URLs y secretos están en claro en la tabla de strings)."""
    import re as _re
    out = []
    with zipfile.ZipFile(apk) as z:
        for name in z.namelist():
            if _re.fullmatch(r"classes\d*\.dex", name):
                data = z.read(name)
                out += [m.decode("latin-1") for m in _re.findall(rb"[ -~]{%d,}" % min_len, data)]
    return out


def scan_strings(strings):
    """Como scan_tree pero sobre strings sueltos del DEX (sin ruta de fichero)."""
    urls, secrets, firebase = {}, [], set()
    for t in strings:
        for u in URL_RX.findall(t):
            urls.setdefault(u.rstrip(".,;"), "classes.dex")
        for m in FIREBASE_RX.findall(t):
            firebase.add(m.lower())
        for kind, rx, sev in SECRETS:
            if kind == "generic-secret":
                continue                       # sin contexto de código da demasiados falsos positivos
            for m in rx.finditer(t):
                secrets.append({"kind": kind, "sev": sev, "file": "classes.dex", "match": m.group(0)[:120]})
    return urls, secrets, sorted(firebase)


def bundle_strings(apk, probe=False, min_len=6):
    """React Native: la lógica vive en assets/index.android.bundle (JS o bytecode Hermes).
    Las strings (URLs, rutas de API, claves) están en claro en ambos casos."""
    with zipfile.ZipFile(apk) as z:
        names = [n for n in z.namelist() if n.startswith("assets/") and n.endswith((".bundle", ".hbc", ".jsbundle"))]
        if probe:
            return names
        out = []
        for n in names:
            data = z.read(n)
            out += [m.decode("latin-1") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
        return out


# Reglas de código inseguro (Java/Kotlin decompilado). (id, regex, severidad, explicación)
CODE_RULES = [
    ("tls-trust-all", re.compile(r"void\s+checkServerTrusted\s*\([^)]*\)\s*(throws [\w.,\s]+)?\{\s*\}"), "high",
     "TrustManager que acepta cualquier certificado: MITM trivial."),
    ("tls-hostname-any", re.compile(r"boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true;"), "high",
     "HostnameVerifier que siempre devuelve true."),
    ("tls-allow-all-verifier", re.compile(r"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier"), "high",
     "Verificador de hostname permisivo."),
    ("webview-ssl-proceed", re.compile(r"onReceivedSslError\s*\([^)]*\)\s*\{[^}]{0,200}\.proceed\(\)"), "high",
     "WebView ignora errores TLS (handler.proceed())."),
    ("webview-js-interface", re.compile(r"\.addJavascriptInterface\s*\("), "medium",
     "Puente JS→nativo en WebView: si carga contenido no confiable puede exponer métodos nativos."),
    ("webview-file-access", re.compile(r"setAllowUniversalAccessFromFileURLs\s*\(\s*true|setAllowFileAccessFromFileURLs\s*\(\s*true"), "medium",
     "WebView con acceso universal desde file:// (robo de ficheros locales vía XSS)."),
    ("sql-concat", re.compile(r"\.(rawQuery|execSQL)\s*\(\s*\"[^\"]*\"\s*\+"), "medium",
     "SQL construido concatenando cadenas (posible inyección SQL local)."),
    ("world-readable", re.compile(r"MODE_WORLD_(READABLE|WRITEABLE)"), "medium",
     "Ficheros legibles/escribibles por cualquier app."),
    ("hardcoded-key", re.compile(r"new\s+SecretKeySpec\s*\(\s*\"[^\"]{8,}\"\.getBytes"), "medium",
     "Clave criptográfica embebida en el código."),
    ("hardcoded-iv", re.compile(r"new\s+IvParameterSpec\s*\(\s*\"[^\"]+\"\.getBytes"), "low",
     "IV fijo embebido."),
    ("weak-cipher", re.compile(r"Cipher\.getInstance\s*\(\s*\"(DES|DESede|RC4|AES/ECB|AES\")"), "low",
     "Cifrado débil o modo ECB."),
    ("weak-hash", re.compile(r"MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)\""), "low",
     "Hash débil (relevante solo si protege secretos o integridad)."),
    ("log-secret", re.compile(r"Log\.[dviwe]\s*\([^;]{0,80}(token|password|passwd|secret|authorization)", re.I), "low",
     "Datos sensibles en logcat."),
    ("intent-redirect", re.compile(r"startActivity\s*\(\s*\(?\s*Intent\s*\)?\s*\w+\.getParcelableExtra"), "medium",
     "Intent recibido reenviado a startActivity (intent redirection)."),
]


def code_scan(root, package=None, max_hits=300):
    """Reglas de código inseguro sobre el código PROPIO de la app (se saltan librerías conocidas)."""
    root = Path(root)
    src = root / "sources"
    if not src.exists():
        return []
    own = src / package.replace(".", "/") if package else None
    hits = []
    for f in src.rglob("*"):
        if f.suffix not in (".java", ".kt") or LIB_PREFIX.search(str(f)):
            continue
        try:
            t = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for rid, rx, sev, why in CODE_RULES:
            for m in rx.finditer(t):
                line = t.count("\n", 0, m.start()) + 1
                hits.append({"rule": rid, "sev": sev, "file": str(f.relative_to(src)), "line": line,
                             "propio": bool(own and own in f.parents), "snippet": m.group(0)[:160], "por_que": why})
                if len(hits) >= max_hits:
                    return hits
    hits.sort(key=lambda h: (not h["propio"], {"high": 0, "medium": 1, "low": 2}[h["sev"]]))
    return hits


def worth_reporting(hits):
    """Hits de código que merecen un hallazgo. Los de severidad baja fuera del paquete propio (librerías
    u ofuscado en `defpackage`) son ruido: logs, MD5... de SDKs de terceros. Se cuentan en el resumen, pero
    no se crean hallazgos. Lo medio/alto se mantiene aunque no sea propio: un TLS roto en código ofuscado
    puede ser de la app."""
    return [h for h in hits if h.get("propio") or h.get("sev") != "low"]


def manifest_issues(text):
    out = {"package": (re.search(r'package="([^"]+)"', text) or [None, None])[1]}
    out["debuggable"] = bool(re.search(r'android:debuggable="true"', text))
    out["allowBackup"] = bool(re.search(r'android:allowBackup="true"', text))
    out["cleartext"] = bool(re.search(r'android:usesCleartextTraffic="true"', text))
    exported = []
    for m in re.finditer(r"<(activity|service|receiver|provider)\b([^>]*)>", text):
        attrs = m.group(2)
        if 'android:exported="true"' in attrs and "android:permission=" not in attrs:
            name = (re.search(r'android:name="([^"]+)"', attrs) or [None, "?"])[1]
            exported.append(f"{m.group(1)}:{name}")
    out["exported_sin_permiso"] = exported
    links = set()
    for m in re.finditer(r"<data\b([^>]*)/?>", text):
        a = m.group(1)
        sch = (re.search(r'android:scheme="([^"]+)"', a) or [None, None])[1]
        host = (re.search(r'android:host="([^"]+)"', a) or [None, ""])[1]
        if sch and sch not in ("http", "https"):
            links.add(f"{sch}://{host}")
        elif sch and host:
            links.add(f"{sch}://{host} (app link)")
    out["deeplinks"] = sorted(links)
    return out


def scan_tree(root, max_files=40000, max_bytes=2_000_000):
    """Recorre el código decompilado (sin librerías de terceros) → urls, secretos, firebase."""
    urls, secrets, firebase, n = {}, [], set(), 0
    for f in Path(root).rglob("*"):
        if not f.is_file() or f.suffix.lower() not in TEXT_EXT or LIB_PREFIX.search(str(f)):
            continue
        n += 1
        if n > max_files:
            break
        try:
            t = f.read_text(encoding="utf-8", errors="replace")[:max_bytes]
        except Exception:
            continue
        rel = str(f.relative_to(root))
        for u in URL_RX.findall(t):
            urls.setdefault(u.rstrip(".,;"), rel)
        for m in FIREBASE_RX.findall(t):
            firebase.add(m.lower())
        for kind, rx, sev in SECRETS:
            for m in rx.finditer(t):
                val = m.group(0)
                if kind == "generic-secret" and PLACEHOLDER.search(m.group(2)):
                    continue
                secrets.append({"kind": kind, "sev": sev, "file": rel, "match": val[:120]})
    return urls, secrets, sorted(firebase), n


def apk_files(slug):
    d = pdir(slug) / "apk"
    return sorted(p for p in d.iterdir() if p.suffix.lower() in (".apk", ".xapk", ".apks")) if d.exists() else []


def pending(slug):
    """APK de la carpeta del programa que aún no se han analizado (por sha256)."""
    files = apk_files(slug)
    if not files:
        return []
    done = {r[0] for r in db().execute("select value from passive where slug=? and kind='apk_analyzed'", (slug,))}
    return [p for p in files if _sha(p) not in done]


def analyze(slug, files=None):
    """Analiza los APK de data/programs/<slug>/apk/ (solo los nuevos). `files` limita a esos ficheros."""
    from .stages import load_program
    from .scope import Scope
    from .passive import _store
    d = pdir(slug) / "apk"
    d.mkdir(exist_ok=True)
    files = apk_files(slug) if files is None else [Path(f) for f in files]
    if not files:
        return []
    sc = Scope(load_program(slug))
    con = db()
    done = {r[0] for r in con.execute("select value from passive where slug=? and kind='apk_analyzed'", (slug,))}
    results = []
    for p in files:
        sha = _sha(p)
        if sha in done:
            continue
        work = d / f"_{p.stem}"
        apk = _base_apk(p, d)
        if not apk:
            continue
        log(f"mobile {slug}: decompilando {p.name}")
        out = decompile(apk, work, timeout=600, full=False)     # fase 1: rápida (manifest + recursos)
        man_f = next(iter(out.rglob("AndroidManifest.xml")), None)
        man = manifest_issues(man_f.read_text(encoding="utf-8", errors="replace")) if man_f else {}
        urls, secrets, firebase, n = scan_tree(out)          # recursos (+ código si full_decompile)
        u2, s2, f2 = scan_strings(dex_strings(apk) + bundle_strings(apk))   # DEX + bundle RN/Hermes
        for k, v in u2.items():
            urls.setdefault(k, v)
        seen = {(x["kind"], x["match"]) for x in secrets}
        secrets += [x for x in s2 if (x["kind"], x["match"]) not in seen]
        firebase = sorted(set(firebase) | set(f2))
        hosts = sorted({(re.match(r"https?://([^/:]+)", u).group(1)).lower() for u in urls})
        in_scope = [h for h in hosts if sc.allows(h)]
        eps = sorted(u for u in urls if sc.allows(re.match(r"https?://([^/:]+)", u).group(1).lower()))
        _store(con, slug, "apk_host", in_scope, p.name)
        new_eps = _store(con, slug, "apk_endpoint", eps[:3000], p.name)
        if new_eps:
            emit(con, slug, "api_new", f"{len(new_eps)} endpoints en scope extraídos de {p.name}", "\n".join(new_eps[:200]), 60)
        for s in secrets:
            add_finding(con, slug, "apk-secret", s["kind"], s["sev"], f"{p.name} :: {s['file']}",
                        json.dumps({**s, "nota": "Secreto embebido en la app: comprobar si es válido y qué permite "
                                    "(las Google API keys suelen estar restringidas y muchos programas no las premian)."},
                                   ensure_ascii=False))
        for fb in firebase:
            add_finding(con, slug, "apk-firebase", "firebase", "low", fb,
                        json.dumps({"apk": p.name, "nota": "Comprobar a mano (1 petición, solo lectura) si las reglas "
                                    "permiten leer sin auth: <url>/.json. No escribir ni volcar datos."}, ensure_ascii=False))
        if man.get("debuggable"):
            add_finding(con, slug, "apk-manifest", "debuggable", "medium", p.name, json.dumps(man, ensure_ascii=False)[:1800])
        if man.get("cleartext"):
            add_finding(con, slug, "apk-manifest", "cleartext-traffic", "low", p.name, json.dumps({"package": man.get("package")}))
        if man.get("exported_sin_permiso"):
            add_finding(con, slug, "apk-manifest", "componentes-exportados", "info", p.name,
                        json.dumps({"componentes": man["exported_sin_permiso"][:60], "deeplinks": man.get("deeplinks")},
                                   ensure_ascii=False)[:1800])
        # ---- fase 2: decompilación completa + reglas de código inseguro (puede tardar; corre en segundo plano)
        code_hits = []
        mcfg = cfg().get("mobile") or {}
        if mcfg.get("full_decompile", True):
            full = d / f"_{p.stem}_full"
            decompile(apk, full, timeout=int(mcfg.get("full_timeout", 7200)), full=True)
            code_hits = code_scan(full, man.get("package"))
            for h in worth_reporting(code_hits):
                add_finding(con, slug, "apk-code", h["rule"], h["sev"], f"{p.name} :: {h['file']}:{h['line']}",
                            json.dumps(h, ensure_ascii=False)[:1800])
            u3, s3, f3, _ = scan_tree(full)
            for s in s3:
                if (s["kind"], s["match"]) not in seen:
                    add_finding(con, slug, "apk-secret", s["kind"], s["sev"], f"{p.name} :: {s['file']}", json.dumps(s, ensure_ascii=False))
            shutil.rmtree(full, ignore_errors=True)
        summary = {"apk": p.name, "sha256": sha, "cuando": now(), "ficheros_analizados": n, "package": man.get("package"),
                   "hosts": len(hosts), "hosts_en_scope": in_scope[:100], "endpoints_en_scope": len(eps),
                   "secretos": len(secrets), "firebase": firebase, "manifest": man,
                   "react_native": bool(bundle_strings(apk, probe=True)),
                   "codigo_inseguro": sorted({h["rule"] for h in code_hits}), "codigo_hits": len(code_hits),
                   "codigo_ruido_omitido": len(code_hits) - len(worth_reporting(code_hits))}
        (d / f"{p.stem}_analisis.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")
        _store(con, slug, "apk_analyzed", [sha], p.name)
        shutil.rmtree(work, ignore_errors=True)        # el código decompilado pesa mucho; nos quedamos el resumen
        if apk != p:
            apk.unlink(missing_ok=True)
        log(f"mobile {slug}: {p.name} → {len(eps)} endpoints en scope, {len(secrets)} secretos, {len(firebase)} firebase")
        results.append(summary)
    return results


def queue(slugs, parallel=None, max_apps=None, download=True):
    """Cola móvil de la ronda: descarga (si hace falta) y analiza las apps en scope de todos los programas,
    las de más bounty primero, como mucho `max_apps` por ronda y `parallel` a la vez (prioridad baja).
    Devuelve la lista de (slug, fichero) analizados."""
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from .stages import load_program
    from .scope import Scope
    m = cfg().get("mobile") or {}
    parallel = max(1, min(int(parallel or m.get("parallel", 2)), 4))
    max_apps = max(0, int(m.get("max_apps_per_round", 4) if max_apps is None else max_apps))
    progs = []
    for slug in slugs:
        try:
            p = load_program(slug)
        except Exception:
            continue
        android = Scope(p).android
        if android:
            progs.append((-(p.get("bounty_reward_max") or 0), slug, android))
    progs.sort()
    todo = []
    for _, slug, android in progs:
        if len(todo) >= max_apps:
            break
        if download:
            out = pdir(slug) / "apk"
            out.mkdir(exist_ok=True)
            play_download(slug, android, out)
        todo += [(slug, f) for f in pending(slug)]
    todo = todo[:max_apps]
    if not todo:
        return []
    log(f"mobile: cola de {len(todo)} apps, {parallel} en paralelo: {', '.join(f.name for _, f in todo)}")

    ram_lock = threading.Lock()
    running = [0]

    def one(item):
        slug, f = item
        started = False
        try:
            with ram_lock:                         # arranques escalonados: uno comprueba la RAM cada vez
                # la JVM crece poco a poco: si ya hay otro jadx en marcha, se le reserva también su heap
                need = heap_gb() * (1 + running[0]) + 1
                if not wait_for_ram(need):
                    log(f"mobile {slug}: sin {need:.0f} GB de RAM libre tras 30 min; aplazo {f.name} a otra ronda")
                    return None
                running[0] += 1
                started = True
            analyze(slug, [f])
            return item
        except Exception as e:
            log(f"mobile {slug}: análisis de {f.name} falló: {e}")
            return None
        finally:
            if started:
                with ram_lock:
                    running[0] -= 1
    with ThreadPoolExecutor(max_workers=parallel) as ex:
        return [r for r in ex.map(one, todo) if r]
