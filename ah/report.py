"""Informe de auditoría en PDF para un cliente propio (`cliente-*`), con la estructura obligatoria de la
plantilla de informe de pentest del auditor:

    portada · resumen ejecutivo · alcance y metodología · tabla resumen · detalle (Alta → Media → Baja)
    · lo que está bien protegido · recomendaciones priorizadas · anexo técnico

Reglas:
- Solo se afirma lo que está en los datos. Los hallazgos `verificado`/`reportado`/`aceptado` cuentan como
  confirmados; los abiertos sin verificar salen como **Pendiente**; descartados/duplicados/inestables, fuera.
- "Lo que está bien protegido" solo lista controles con evidencia recogida (CDN en la huella HTTP, TLS en
  httpx, escaneo completado sin altas…). Sin evidencia, no se afirma.
- Cada informe guarda una instantánea JSON en `data/programs/<slug>/reports/`; si hay una anterior, el PDF
  lleva "Cambios desde el informe anterior" (nuevos, corregidos o ya no presentes, que siguen).
"""
import datetime as dt
import json
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, KeepTogether, ListFlowable, ListItem, Paragraph, SimpleDocTemplate, Table, TableStyle

from . import authdoc, clients
from .core import db, now, pdir
from .findings import migrate

KIND = "Auditoría de seguridad"
SEV = {"critical": "alta", "high": "alta", "medium": "media", "low": "baja"}
SEV_ORDER = {"alta": 0, "media": 1, "baja": 2}
LABEL = {"alta": "Alta", "media": "Media", "baja": "Baja", "pendiente": "Pendiente", "na": "—"}
COLOR = {"alta": "#c0392b", "media": "#d68910", "baja": "#2e7d32", "pendiente": "#7f8c8d", "na": "#666666"}
EXCLUDED = {"descartado", "duplicado", "inestable"}           # nunca en el informe
CONFIRMED = {"verificado", "reportado", "aceptado"}
CDN = (("cloudflare", "Cloudflare"), ("akamai", "Akamai"), ("fastly", "Fastly"), ("cloudfront", "CloudFront"),
       ("imperva", "Imperva"), ("incapsula", "Imperva"), ("sucuri", "Sucuri"), ("azure front door", "Azure Front Door"))
SECRET_SOURCES = {"gitleaks", "jsluice-secret", "apk-secret", "mobsf-secret"}
SECRET_KEYS = re.compile(r"^(secret|match|password|passwd|token|value|api_?key|key_value|valor)$", re.I)

# ------------------------------------------------------------------ textos por regla / tipo conocido
# (fuente, regex sobre la regla o None, título, descripción, recomendación). Gana la primera que encaja.
# {name} = nombre de la plantilla de nuclei (o la regla), {rule} = regla, {n} = nº de objetivos.
TEMPLATES = [
    ("cdn-bypass", None, "Host que responde sin pasar por la CDN/WAF",
     "Uno o más hosts del alcance responden directamente desde el origen, sin la CDN/WAF que protege al resto. Por esa "
     "ruta no se aplican el WAF ni el rate-limiting configurados en la CDN.",
     "Poner esos registros DNS tras el proxy de la CDN con las mismas reglas que el resto, o retirarlos si no se usan; "
     "restringir el firewall del origen a los rangos de IP publicados por la CDN."),
    ("takeover-dns", None, "Posible subdomain takeover (CNAME colgante)",
     "Un registro CNAME apunta a un recurso de un proveedor externo que ya no existe. Un tercero podría reclamar ese "
     "recurso y servir contenido bajo el dominio del cliente.",
     "Eliminar el registro CNAME colgante o volver a reclamar el recurso en el proveedor."),
    ("kev-match", None, "Producto con vulnerabilidad explotada activamente ({rule}, CISA KEV)",
     "La versión observada del producto coincide con una vulnerabilidad del catálogo KEV de CISA (explotación activa "
     "conocida en Internet).",
     "Actualizar el producto a una versión corregida con prioridad y revisar indicios de compromiso previos."),
    ("nday-replicate", None, "Versión afectada por {rule}",
     "La versión publicada por el servicio está dentro del rango afectado por la vulnerabilidad indicada.",
     "Actualizar a una versión corregida; si hay backport del fabricante, documentarlo."),
    ("nday-version", None, "Versión con vulnerabilidades conocidas: {rule}",
     "La huella HTTP muestra una versión con CVE publicados (se excluyen los de denegación de servicio). Las "
     "distribuciones pueden parchear sin cambiar el número de versión (backports).",
     "Actualizar a la última versión soportada y ocultar la versión exacta en las cabeceras y páginas de error."),
    ("retire", None, "Librería JavaScript con vulnerabilidades conocidas: {rule}",
     "Una librería JavaScript servida por el sitio tiene vulnerabilidades publicadas en la versión detectada.",
     "Actualizar la librería a una versión corregida y retirar copias antiguas que sigan accesibles."),
    ("osv", None, "Dependencia vulnerable: {rule}",
     "Una dependencia del repositorio tiene una vulnerabilidad publicada en la versión usada.",
     "Actualizar la dependencia a una versión corregida y comprobar si el código vulnerable es alcanzable."),
    ("shodan-cve", None, "Servicio con CVE según Shodan: {rule}",
     "Shodan InternetDB asocia la IP del servicio a la vulnerabilidad indicada por su versión.",
     "Confirmar la versión real del servicio y actualizarla; cerrar el puerto si no necesita estar expuesto."),
    ("gitleaks", None, "Secreto en el repositorio de código",
     "El historial del repositorio contiene una credencial o clave en claro.",
     "Revocar y rotar la credencial, eliminarla del historial (git filter-repo) y usar un gestor de secretos."),
    ("jsluice-secret", None, "Secreto en JavaScript servido al cliente",
     "Un fichero JavaScript público contiene una clave o credencial.",
     "Revocar o rotar la clave y no incluir secretos en el código que se envía al navegador."),
    ("apk-secret|mobsf-secret", None, "Secreto embebido en la app móvil",
     "El binario de la app contiene una clave o credencial que cualquiera puede extraer decompilando el APK.",
     "Revocar o rotar la clave, restringirla (por paquete y firma en el caso de Google) y no embeber secretos en la app."),
    ("apk-firebase", None, "Base de datos Firebase referenciada por la app",
     "La app usa una base de datos Firebase Realtime. Si sus reglas permiten lectura sin autenticación, los datos son "
     "públicos.",
     "Revisar las reglas de seguridad de Firebase: lectura y escritura solo para usuarios autenticados y con su propio uid."),
    ("apk-manifest", "debuggable", "App Android compilada como depurable",
     "El manifest declara android:debuggable=\"true\": permite adjuntar un depurador y leer los datos de la app en el dispositivo.",
     "Publicar siempre builds de release con android:debuggable=\"false\" y firmadas con el certificado de producción."),
    ("apk-manifest", "cleartext", "App Android que permite tráfico HTTP en claro",
     "La configuración de red de la app permite conexiones sin cifrar (usesCleartextTraffic o network security config).",
     "Desactivar el tráfico en claro y limitar las excepciones a dominios concretos que lo necesiten."),
    ("apk-manifest", "exportad", "Componentes Android exportados sin permiso",
     "La app exporta actividades, servicios o receivers sin exigir permiso: otras apps del dispositivo pueden invocarlos.",
     "Marcar android:exported=\"false\" en lo que no deba ser público o protegerlo con un permiso de firma."),
    ("apk-code|mobsf", None, "Código o configuración insegura en la app móvil: {rule}",
     "El análisis estático del código decompilado marca este patrón como inseguro.",
     "Revisar el fragmento señalado y corregirlo si pertenece al código propio de la app."),
    ("wayback-file", None, "Fichero sensible accesible o archivado",
     "Un fichero con nombre sensible (copia de seguridad, configuración, volcado) aparece publicado o archivado.",
     "Retirar el fichero del servidor y revisar si su contenido sigue siendo válido (credenciales, datos)."),
    ("dns-private-ip", None, "IP interna publicada en DNS",
     "Un registro DNS público resuelve a una dirección privada: revela direccionamiento interno.",
     "Mover esos registros a una zona DNS interna."),
    ("nuclei", r"takeover", "Posible subdomain takeover: {name}",
     "La respuesta del host coincide con la de un recurso de terceros no reclamado.",
     "Eliminar el registro DNS que apunta al recurso o reclamarlo de nuevo en el proveedor."),
    ("nuclei", r"cors", "Configuración CORS permisiva: {name}",
     "El servidor refleja orígenes no confiables en Access-Control-Allow-Origin.",
     "Usar una lista blanca exacta de orígenes y no combinar orígenes reflejados con credenciales."),
    ("nuclei", r"swagger|openapi|graphql", "Documentación o consola de API expuesta: {name}",
     "La definición de la API (o su consola interactiva) es accesible sin autenticación y facilita mapear todos sus endpoints.",
     "Restringir la documentación de la API a la red interna o a usuarios autenticados."),
    ("nuclei", r"ssl|tls|cipher|cert", "Configuración TLS mejorable: {name}",
     "La configuración TLS del servicio admite protocolos, cifrados o certificados no recomendados.",
     "Permitir solo TLS 1.2 y 1.3 con cifrados modernos y renovar los certificados antes de su caducidad."),
    ("nuclei", r"redirect", "Redirección abierta: {name}",
     "Un parámetro permite redirigir al usuario a un dominio arbitrario (útil para phishing).",
     "Validar el destino de las redirecciones contra una lista de rutas o dominios permitidos."),
    ("nuclei", r"xss", "Cross-site scripting: {name}",
     "Una entrada del usuario se refleja en la respuesta sin codificar y se ejecuta como script en el navegador.",
     "Codificar la salida según el contexto y reforzar con una Content-Security-Policy estricta."),
    ("nuclei", r"sqli|sql-injection", "Inyección SQL: {name}",
     "Una entrada del usuario llega a una consulta SQL sin parametrizar.",
     "Usar consultas parametrizadas en todos los accesos a base de datos."),
    ("nuclei", r"ssrf", "Server-side request forgery: {name}",
     "El servidor hace peticiones a URLs controladas por el usuario.",
     "Validar los destinos contra una lista blanca y bloquear direcciones internas y de metadatos."),
    ("nuclei", r"lfi|traversal", "Lectura de ficheros del servidor: {name}",
     "Una ruta controlada por el usuario permite leer ficheros fuera del directorio previsto.",
     "Normalizar y validar las rutas contra una lista de ficheros permitidos."),
    ("nuclei", r"panel|login|dashboard|console", "Panel de administración expuesto: {name}",
     "Un panel de gestión es accesible desde Internet.",
     "Restringir el acceso al panel por VPN, lista de IPs o SSO, y activar MFA."),
    ("nuclei", r"exposure|exposed|disclosure|config|backup|\benv\b|git|svn|dump|log", "Exposición de información: {name}",
     "El servidor publica un fichero o dato interno que no debería ser accesible.",
     "Retirar el recurso del directorio público y bloquear su acceso en el servidor web."),
    ("nuclei", r"cve-\d{4}", "Vulnerabilidad conocida: {name}",
     "La respuesta del servicio coincide con la firma de la vulnerabilidad publicada indicada.",
     "Aplicar el parche o la actualización del fabricante."),
    ("nuclei", None, "{name}",
     "El escáner nuclei detectó esta condición con la plantilla `{rule}`.",
     "Aplicar la corrección del fabricante o la configuración segura indicada por la referencia de la plantilla."),
]
FALLBACK = ("{name}", "Detectado automáticamente por {source} (regla `{rule}`).",
            "Revisar el hallazgo con el equipo responsable y aplicar la corrección que corresponda.")


def template(source, rule, name=None):
    """(título, descripción, recomendación) para una fuente/regla; texto genérico si no se conoce."""
    rule = rule or ""
    for src, rx, title, desc, rec in TEMPLATES:
        if re.fullmatch(src, source or "") and (rx is None or re.search(rx, rule, re.I)):
            break
    else:
        title, desc, rec = FALLBACK
    vals = {"name": name or rule or source, "rule": rule, "source": source}
    return tuple(s.format(**vals) for s in (title, desc, rec))


# ------------------------------------------------------------------ datos
def _json(s, default=None):
    try:
        return json.loads(s)
    except Exception:
        return default


def _host(target):
    t = (target or "").split("::")[0].strip()
    m = re.match(r"(?:[a-z]+://)?([^/:\s]+)", t, re.I)
    return m.group(1).lower() if m else t


def classify(f):
    """'confirmado' | 'pendiente' | 'info' | None (fuera del informe)."""
    st = (f.get("status") or "nuevo").lower()
    if st in EXCLUDED:
        return None
    if st == "informativo" or f.get("severity") not in SEV:
        return "info"
    return "confirmado" if st in CONFIRMED else "pendiente"


def _redact(v, key=""):
    if isinstance(v, dict):
        return {k: _redact(x, k) for k, x in v.items()}
    if isinstance(v, list):
        return [_redact(x, key) for x in v]
    if isinstance(v, str) and SECRET_KEYS.match(key or "") and len(v) > 6:
        return v[:4] + "…[oculto]"
    return v


def evidence(f, limit=900):
    """Texto de la evidencia guardada (PoC), sin secretos en claro."""
    det = _json(f.get("detail") or "")
    if f.get("source") in SECRET_SOURCES and not isinstance(det, dict):
        return "(valor del secreto omitido en el informe)"
    if isinstance(det, dict):
        det = _redact(det)
        if f.get("source") == "nuclei":
            parts = [f"Plantilla: {f.get('rule')}"]
            if det.get("matcher"):
                parts.append(f"Coincidencia: {det['matcher']}")
            if det.get("extracted"):
                parts.append("Extraído: " + ", ".join(map(str, det["extracted"]))[:300])
            if det.get("cve"):
                parts.append("CVE: " + ", ".join(det["cve"]) if isinstance(det["cve"], list) else f"CVE: {det['cve']}")
            if det.get("curl"):
                parts.append("Petición: " + det["curl"])
            txt = "\n".join(parts)
        else:
            txt = "\n".join(f"{k}: {json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v}"
                            for k, v in det.items() if v not in (None, "", [], {}))
    else:
        txt = str(det if det is not None else f.get("detail") or "")
    return txt[:limit] + ("…" if len(txt) > limit else "")


def _group_findings(rows):
    """Agrupa por (fuente, regla, clase, severidad): un hallazgo con varios objetivos, como hace el operador a mano."""
    groups = {}
    for f in rows:
        kind = classify(f)
        if not kind:
            continue
        sev = SEV.get(f.get("severity"), "na")
        g = groups.setdefault((f["source"], f["rule"], kind, sev), {
            "source": f["source"], "rule": f["rule"], "kind": kind, "sev": sev, "targets": [], "ids": [],
            "evidence": [], "notes": [], "first_seen": f.get("first_seen") or "", "name": None})
        g["targets"].append(f["target"])
        g["ids"].append(f["id"])
        if len(g["evidence"]) < 2:
            g["evidence"].append(evidence(f))
        if f.get("notes"):
            g["notes"].append(f["notes"])
        if not g["name"] and f["source"] == "nuclei":
            g["name"] = (_json(f.get("detail") or "", {}) or {}).get("name")
    out = list(groups.values())
    for g in out:
        g["title"], g["desc"], g["rec"] = template(g["source"], g["rule"], g["name"])
        if g["source"] in SECRET_SOURCES:                     # la regla de algunos secretos ES el secreto
            g["title"] = template(g["source"], "")[0]
    order = {"confirmado": 0, "pendiente": 1, "info": 2}
    out.sort(key=lambda g: (order[g["kind"]], SEV_ORDER.get(g["sev"], 3), g["title"]))
    for i, g in enumerate(out, 1):
        g["n"] = i
    return out


def _hosts(assets):
    hosts = {}
    for a in assets:
        h = hosts.setdefault(a["host"], {"host": a["host"], "status": set(), "tech": set(), "cdn": None, "urls": 0})
        h["urls"] += 1
        if a["status"]:
            h["status"].add(a["status"])
        for t in _json(a["tech"] or "[]", []) or []:
            h["tech"].add(t)
        if a["server"]:
            h["tech"].add(a["server"])
    for h in hosts.values():
        blob = " ".join(h["tech"]).lower()
        h["cdn"] = next((label for k, label in CDN if k in blob), None)
    return sorted(hosts.values(), key=lambda h: h["host"])


def _tls(slug):
    """{host: versión TLS} si httpx guardó la información TLS (-tls-grab). Sin datos → {}."""
    out = {}
    for name in ("httpx.jsonl", "httpx_delta.jsonl"):
        f = pdir(slug) / name
        if not f.exists():
            continue
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            j = _json(line, {}) or {}
            t = j.get("tls") or {}
            ver = t.get("tls_version") or t.get("version")
            if ver and (j.get("host") or j.get("input")):
                out[_host(j.get("url") or j.get("input"))] = str(ver).lower()
    return out


def _protections(slug, client, hosts, groups, last_active, passive, apks):
    """Controles con evidencia en los datos recogidos. Nada se afirma sin dato que lo respalde."""
    out = []
    behind = [h for h in hosts if h["cdn"]]
    if behind:
        names = sorted({h["cdn"] for h in behind})
        out.append(("Hosts tras CDN/WAF (" + ", ".join(names) + ")",
                    f"{len(behind)} de {len(hosts)} hosts vivos responden a través de {', '.join(names)} según la huella HTTP "
                    f"(cabecera Server y tecnologías detectadas): " + ", ".join(h["host"] for h in behind[:8])
                    + ("…" if len(behind) > 8 else "") + "."))
    tls = _tls(slug)
    bad_tls = any(g["source"] == "nuclei" and re.search(r"ssl|tls|cipher|cert", g["rule"] or "", re.I) and g["kind"] != "info"
                  for g in groups)
    modern = {h: v for h, v in tls.items() if v in ("tls12", "tls13", "tls1.2", "tls1.3")}
    if modern and len(modern) == len(tls) and not bad_tls:
        out.append(("TLS moderno", f"Los {len(modern)} servicios HTTPS sondeados negociaron TLS 1.2 o 1.3 "
                                   f"({', '.join(sorted(modern)[:6])}{'…' if len(modern) > 6 else ''})."))
    nuclei_high = any(g["source"] == "nuclei" and g["sev"] == "alta" for g in groups)
    if last_active and client.get("mode") == "activo" and not nuclei_high:
        out.append(("Escaneo nuclei sin hallazgos de severidad alta",
                    f"nuclei (plantillas no destructivas, máx. {client.get('max_rps')} rps) se completó por última vez el "
                    f"{last_active[:10]} sin ningún resultado de severidad alta o crítica."))
    if passive:
        if passive.get("takeover_candidatos") == 0:
            out.append(("Sin CNAME colgantes", "La revisión DNS de los subdominios conocidos no encontró registros CNAME "
                                               f"que apunten a recursos no reclamados ({passive.get('when', '')[:10]})."))
        if (passive.get("js") or 0) > 0 and passive.get("js_secretos") == 0:
            out.append(("Sin secretos en JavaScript", f"Se analizaron {passive['js']} ficheros JavaScript publicados o archivados "
                                                      "y no contenían claves ni credenciales."))
    if apks and not any(g["source"] in ("apk-secret", "mobsf-secret") for g in groups):
        out.append(("App móvil sin secretos embebidos",
                    "El análisis estático de " + ", ".join(apks) + " no encontró claves ni credenciales en el binario."))
    return out


def collect(slug):
    """Todo lo que necesita el informe, ya filtrado. Lanza ValueError si no es un cliente."""
    c = clients.load(slug) if clients.is_client(slug) else None
    if not c:
        raise ValueError("cliente desconocido")
    con = migrate(db())
    rows = [dict(r) for r in con.execute("select * from findings where slug=? order by id", (slug,))]
    assets = [dict(r) for r in con.execute("select url,host,status,title,server,tech from assets where slug=? order by host,url", (slug,))]
    p = con.execute("select last_recon,last_active from programs where slug=?", (slug,)).fetchone()
    last_recon, last_active = (p["last_recon"], p["last_active"]) if p else (None, None)
    d = pdir(slug)
    passive = _json((d / "passive.ok").read_text(encoding="utf-8"), None) if (d / "passive.ok").exists() else None
    apks = []
    if (d / "apk").exists():
        for f in sorted((d / "apk").glob("*_analisis.json")):
            j = _json(f.read_text(encoding="utf-8"), {}) or {}
            apks.append(j.get("package") or f.name.replace("_analisis.json", ""))
    groups = _group_findings(rows)
    hosts = _hosts(assets)
    return {"slug": slug, "client": c, "groups": groups, "hosts": hosts, "assets": assets, "last_recon": last_recon,
            "last_active": last_active, "passive": passive, "apks": apks,
            "verified_n": sum(1 for r in rows if (r.get("status") or "") == "verificado"),
            "protections": _protections(slug, c, hosts, groups, last_active, passive, apks),
            "auth": clients.authorized(c, slug), "auth_status": clients.status(c, slug)}


# ------------------------------------------------------------------ instantáneas y cambios
def snapshot(data):
    findings = []
    for g in data["groups"]:
        for t in g["targets"]:
            findings.append({"key": f"{g['source']}|{g['rule']}|{t}", "title": g["title"], "sev": g["sev"], "kind": g["kind"], "target": t})
    return {"generated": now(), "slug": data["slug"], "findings": findings, "assets": [h["host"] for h in data["hosts"]]}


def reports_dir(slug):
    d = pdir(slug) / "reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def last_snapshot(slug):
    snaps = sorted(reports_dir(slug).glob("informe_*.json"))
    return _json(snaps[-1].read_text(encoding="utf-8"), None) if snaps else None


def diff(prev, cur):
    """Compara dos instantáneas: hallazgos nuevos / corregidos (ya no presentes) / que siguen, y hosts."""
    if not prev:
        return None
    P = {f["key"]: f for f in prev.get("findings", [])}
    C = {f["key"]: f for f in cur.get("findings", [])}
    pa, ca = set(prev.get("assets", [])), set(cur.get("assets", []))
    return {"since": prev.get("generated"),
            "new": [C[k] for k in C if k not in P], "gone": [P[k] for k in P if k not in C],
            "kept": [C[k] for k in C if k in P],
            "hosts_new": sorted(ca - pa), "hosts_gone": sorted(pa - ca)}


# ------------------------------------------------------------------ PDF
def filename(client):
    return f"{KIND} — {client['name']}.pdf"


def _sev(key):
    return f'<font color="{COLOR[key]}"><b>{LABEL[key]}</b></font>'


def _state(g):
    if g["kind"] == "confirmado":
        return "Confirmado"
    if g["kind"] == "pendiente":
        return f"Pendiente de verificación manual (detectado como {LABEL.get(g['sev'], '—').lower()})"
    return "Informativo, sin impacto explotable"


def _targets(g, n=6):
    t = sorted(dict.fromkeys(g["targets"]))
    return ", ".join(t[:n]) + (f" y {len(t) - n} más" if len(t) > n else "")


def _phases(data):
    c, ph = data["client"], []
    passive = data["passive"]
    ph.append(("Reconocimiento pasivo", "certificados, DNS público, URLs históricas (Wayback/CommonCrawl/OTX/URLScan), "
               "Shodan InternetDB y JavaScript archivado, sin tráfico de ataque al objetivo"
               + (f"; última pasada el {passive.get('when', '')[:10]}" if passive else "; sin ejecutar todavía")))
    if c.get("mode") in ("ligero", "activo"):
        ph.append(("Sondeo HTTP ligero (httpx)", f"una petición por host y puerto, {len(data['hosts'])} hosts vivos inventariados "
                   "con su estado, título, servidor y tecnologías"
                   + (f"; última pasada el {data['last_recon'][:10]}" if data["last_recon"] else "; sin ejecutar todavía")))
    if data["apks"]:
        ph.append(("Análisis estático de la app móvil", f"{', '.join(data['apks'])} decompilada con jadx (sin instalarla ni "
                   "ejecutarla): manifest, endpoints, secretos embebidos y patrones de código inseguro"))
    if c.get("mode") == "activo":
        ph.append(("Escaneo automatizado de vulnerabilidades (nuclei)", f"plantillas no destructivas (se excluyen dos, fuzz, "
                   f"intrusive, bruteforce y default-login), máximo {c.get('max_rps')} peticiones/s, con parada automática ante "
                   "429 o desafío del WAF" + (f"; última pasada el {data['last_active'][:10]}" if data["last_active"]
                                               else "; sin ejecutar todavía")))
    if data["hosts"]:
        ph.append(("Correlación de versiones", "las versiones observadas se cruzan con NVD y el catálogo KEV de CISA "
                   "(sin tráfico adicional)"))
    ph.append(("Verificación manual", f"{data['verified_n']} hallazgo(s) verificados a mano con el mínimo de peticiones; "
               "lo que no se ha verificado figura como Pendiente"))
    return ph


def _limits(c):
    out = ["No se ejecutaron ataques destructivos, de denegación de servicio (DoS) ni fuerza bruta real contra producción.",
           "No se accedió a datos de usuarios reales más allá de lo imprescindible para confirmar un hallazgo.",
           "No se crearon cuentas reales ni se alteraron o borraron datos de producción.",
           "No se modificó ninguna configuración de DNS, CDN, servidores ni cuentas de terceros.",
           "No se realizó ingeniería social ni se enviaron mensajes a usuarios reales.",
           "No se tocó ningún sistema fuera del alcance autorizado"
           + (f" (excluidos expresamente: {', '.join(c['out_of_scope'])})." if c.get("out_of_scope") else ".")]
    if c.get("mode") == "pasivo":
        out.insert(0, "Modo pasivo: no se envió tráfico de sondeo ni de escaneo a los servidores del cliente.")
    elif c.get("mode") == "ligero":
        out.insert(0, "Modo ligero: no se lanzaron escáneres de vulnerabilidades; solo una petición HTTP por host.")
    else:
        out.insert(0, f"El escaneo automatizado se limitó a {c.get('max_rps')} peticiones/s y se detiene solo ante cualquier "
                      "señal de freno (429 o desafío del WAF).")
    return out


def _auth_text(c, data):
    doc = c.get("doc") or {}
    owner = c["contact"].split("·")[0].strip()
    if not doc:
        return f"<b>Autorización:</b> no consta documento firmado ({data['auth_status']}). Este informe es un borrador."
    if doc.get("source") == "docuseal":
        how = (f"firmada electrónicamente vía DocuSeal por {escape(doc.get('signer') or owner)}"
               + (f" el {escape(authdoc._date(doc['signed_at'][:10]))}" if doc.get("signed_at") else ""))
    else:
        how = (f"firmada por {escape(owner)} (PDF firmado registrado el "
               f"{escape(authdoc._date(doc['uploaded'][:10])) if doc.get('uploaded') else '—'})")
    return (f"<b>Autorización:</b> carta de autorización {how}. Vigencia del {authdoc._date(c['valid_from'])} al "
            f"{authdoc._date(c['valid_to'])}; pruebas permitidas: {escape(c['mode'])}"
            + (f", máximo {c['max_rps']} peticiones/s" if c["mode"] == "activo" else "")
            + f". Estado a la fecha del informe: {escape(data['auth_status'])}.")


def _styles():
    S = authdoc._styles()
    from reportlab.lib.styles import ParagraphStyle
    S["h2"] = ParagraphStyle("h2", parent=S["h1"], fontSize=11.5, leading=15, spaceBefore=8, spaceAfter=4)
    S["code"] = ParagraphStyle("code", parent=S["body"], fontName="Courier", fontSize=7.5, leading=9.5, textColor=colors.HexColor("#333333"),
                               backColor=colors.HexColor("#f4f5f7"), borderPadding=4, spaceBefore=2, spaceAfter=6)
    S["warn"] = ParagraphStyle("warn", parent=S["body"], textColor=colors.HexColor("#c0392b"), fontName="Helvetica-Bold")
    return S


def render(data, out_path, changes=None, today=None):
    c = data["client"]
    S = _styles()
    W = A4[0] - 4 * cm
    today = today or dt.date.today()
    name = escape(c["name"])
    groups = data["groups"]
    conf = [g for g in groups if g["kind"] == "confirmado"]
    pend = [g for g in groups if g["kind"] == "pendiente"]
    info = [g for g in groups if g["kind"] == "info"]
    P = lambda t, s="body": Paragraph(t, S[s])  # noqa: E731

    def table(rows, widths):
        t = Table([[Paragraph(str(x), S["cellh"]) for x in rows[0]]] + [[Paragraph(str(x), S["cell"]) for x in r] for r in rows[1:]],
                  colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), authdoc.NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, authdoc.LINE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f7f9")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        return t

    def bullets(items):
        return ListFlowable([ListItem(Paragraph(i, S["body"]), leftIndent=12) for i in items], bulletType="bullet",
                            start="•", leftIndent=14)

    # ---- portada
    st = [Paragraph(f"{KIND} — {name}", S["title"]),
          P(f"{authdoc._long_date(today)} · {authdoc.auditor_handle()}", "meta"),
          HRFlowable(width="100%", color=authdoc.LINE, thickness=0.6, spaceAfter=8)]
    if not data["auth"]:
        st.append(P(f"BORRADOR — no consta una autorización firmada y vigente ({escape(data['auth_status'])}).", "warn"))

    # ---- resumen ejecutivo
    scope = c.get("scope") or []
    scope_txt = ", ".join(f"<b>{escape(s)}</b>" for s in scope[:5]) + (f" y {len(scope) - 5} activos más" if len(scope) > 5 else "")
    tipo = {"pasivo": "pasivo (reconocimiento sin tráfico de ataque)",
            "ligero": "externo de caja negra, pasivo con sondeo HTTP ligero",
            "activo": "externo de caja negra, automatizado (reconocimiento, inventario y escaneo no destructivo) con verificación manual"
            }.get(c.get("mode"), "externo")
    owner = escape(c["contact"].split("·")[0].strip())
    counts = {k: sum(1 for g in conf if g["sev"] == k) for k in ("alta", "media", "baja")}
    if conf:
        concl = (f"se confirmaron {len(conf)} hallazgo(s): " + ", ".join(f"{v} de severidad {k}" for k, v in counts.items() if v) + ".")
        highs = [g for g in conf if g["sev"] == "alta"]
        if highs:
            concl += " Los de severidad alta: " + "; ".join(escape(g["title"]) for g in highs[:4]) + "."
    else:
        concl = "no se ha confirmado ningún hallazgo de severidad alta, media ni baja hasta la fecha."
    if pend:
        concl += (f" Quedan {len(pend)} candidato(s) detectados automáticamente pendientes de verificación manual; "
                  "no se dan por confirmados.")
    if data["protections"]:
        concl += " Con evidencia en los datos recogidos: " + "; ".join(escape(t[0][0].lower() + t[0][1:]) for t in data["protections"]) + "."
    st += [P("Resumen ejecutivo", "h1"),
           P(f"Se realizó un análisis de seguridad de tipo {tipo} sobre {scope_txt or 'el alcance acordado'}, "
             + (f"con autorización expresa del propietario ({owner})." if data["auth"] else "sin autorización firmada vigente registrada.")),
           P("<b>Preocupación principal del cliente:</b> " + (escape(c["concern"]) if c.get("concern")
             else "no registrada en la ficha del cliente (pendiente de completar antes de entregar).")),
           P("<b>Conclusión:</b> " + concl)]

    # ---- alcance y metodología
    st += [P("Alcance y metodología", "h1"), P("<b>Activos analizados:</b>"),
           bullets([escape(s) for s in scope] or ["—"])]
    if c.get("out_of_scope"):
        st.append(P("Fuera de alcance: " + escape(", ".join(c["out_of_scope"])) + ".", "small"))
    st += [P(f"<b>Fase {i} — {escape(t)}:</b> {escape(d)}.") for i, (t, d) in enumerate(_phases(data), 1)]
    st.append(P(_auth_text(c, data)))
    st += [P("<b>Límites respetados deliberadamente (no se hizo, por política, independientemente de la autorización del cliente):</b>"),
           bullets([escape(x) for x in _limits(c)])]
    if c.get("notes"):
        st.append(P("Condiciones acordadas con el cliente: " + escape(c["notes"]), "small"))

    # ---- tabla resumen
    rows = [["#", "Hallazgo", "Severidad", "Estado"]]
    for g in groups:
        sev = "pendiente" if g["kind"] == "pendiente" else ("na" if g["kind"] == "info" else g["sev"])
        rows.append([g["n"], escape(g["title"]) + (f" ({len(set(g['targets']))} objetivos)" if len(set(g["targets"])) > 1 else ""),
                     _sev(sev), _state(g)])
    n = len(groups)
    for t, _ in data["protections"]:
        n += 1
        rows.append([n, escape(t), _sev("na"), "Verificado correcto"])
    rows.append([n + 1, "Ataques DoS, fuerza bruta real, ingeniería social, borrado de datos", _sev("na"),
                 "No realizado (política / fuera de alcance)"])
    st += [P("Tabla resumen de hallazgos", "h1"), table(rows, [1 * cm, W - 8.6 * cm, 2.3 * cm, 5.3 * cm]),
           P("Escala de severidad: " + " · ".join(_sev(k) for k in ("alta", "media", "baja", "pendiente"))
             + " (detectado, sin verificar a mano) · — (no aplica / informativo / verificado correcto).", "small")]

    # ---- cambios desde el informe anterior
    if changes:
        def lst(items, n=25):
            if not items:
                return [P("Ninguno.", "small")]
            b = [f"{escape(f['title'])} — {escape(f['target'])} ({LABEL.get('pendiente' if f['kind'] == 'pendiente' else f['sev'], '—')})"
                 for f in items[:n]]
            return [bullets(b + ([f"… y {len(items) - n} más"] if len(items) > n else []))]
        st += [P("Cambios desde el informe anterior", "h1"),
               P(f"Comparado con el informe generado el {escape((changes['since'] or '')[:16].replace('T', ' '))}: "
                 f"{len(changes['new'])} nuevo(s), {len(changes['gone'])} ya no presente(s), {len(changes['kept'])} que siguen; "
                 f"{len(changes['hosts_new'])} host(s) nuevo(s) y {len(changes['hosts_gone'])} que ya no responden."),
               P("Nuevos", "h2"), *lst(changes["new"]),
               P("Corregidos o ya no presentes", "h2"),
               P("Estaban en el informe anterior y ya no aparecen: corregidos por el cliente o descartados tras verificación.", "small"),
               *lst(changes["gone"]),
               P("Siguen abiertos", "h2"), *lst(changes["kept"])]
        if changes["hosts_new"] or changes["hosts_gone"]:
            st.append(P("Hosts nuevos: " + (escape(", ".join(changes["hosts_new"][:20])) or "—")
                        + " · Hosts que ya no responden: " + (escape(", ".join(changes["hosts_gone"][:20])) or "—") + ".", "small"))

    # ---- detalle
    def block(g, poc=True):
        b = [P(f"{g['n']}. {escape(g['title'])}", "h2"),
             P(escape(g["desc"]) + f" Afecta a: {escape(_targets(g))}."
               + f" Detectado por {escape(g['source'])} el {escape(g['first_seen'][:10])}.")]
        if poc:
            b.append(P("<b>Vector de ataque / PoC (evidencia guardada):</b>"))
            b += [P(escape(e).replace("\n", "<br/>"), "code") for e in g["evidence"] if e]
            for note in g["notes"][:2]:
                b.append(P("<b>Verificación manual:</b> " + escape(note)))
        b.append(P("<b>Recomendación:</b> " + escape(g["rec"])))
        return KeepTogether(b[:3]) if len(b) > 3 else KeepTogether(b), b[3:]

    def section(title, items, poc_low=True, empty="Ninguno."):
        st.append(P(title, "h1"))
        if not items:
            st.append(P(empty))
        for g in items:
            head, rest = block(g, poc=poc_low or g["sev"] != "baja")
            st.append(head)
            st.extend(rest)

    section("Detalle — hallazgos de severidad alta", [g for g in conf if g["sev"] == "alta"],
            empty="No se ha confirmado ningún hallazgo de severidad alta.")
    section("Detalle — hallazgos medios y bajos", [g for g in conf if g["sev"] in ("media", "baja")],
            empty="No se ha confirmado ningún hallazgo de severidad media ni baja.")
    if pend:
        section("Detalle — pendientes de verificación manual", pend)

    # ---- bien protegido
    st.append(P("Lo que está bien protegido (verificado, no solo asumido)", "h1"))
    if data["protections"]:
        st.append(bullets([f"<b>{escape(t)}:</b> {escape(e)}" for t, e in data["protections"]]))
    else:
        st.append(P("Sin evidencia suficiente en los datos recogidos para afirmar ningún control: no se afirma ninguno."))

    # ---- recomendaciones priorizadas
    recs, seen = [], {}
    for g in conf:
        if g["rec"] in seen:
            seen[g["rec"]][1].append(g["n"])
        else:
            seen[g["rec"]] = (g["sev"], [g["n"]])
            recs.append(g["rec"])
    items = [f"<b>({LABEL[seen[r][0]]})</b> {escape(r)} — hallazgo{'s' if len(seen[r][1]) > 1 else ''} "
             + ", ".join(f"#{x}" for x in seen[r][1]) for r in recs]
    items += [f"<b>(Pendiente)</b> Verificar a mano «{escape(g['title'])}» antes de darlo por confirmado — hallazgo #{g['n']}"
              for g in pend[:15]]
    if len(pend) > 15:
        items.append(f"<b>(Pendiente)</b> Verificar los {len(pend) - 15} candidatos restantes de la tabla resumen.")
    st.append(P("Recomendaciones priorizadas", "h1"))
    st.append(ListFlowable([ListItem(Paragraph(i, S["body"]), leftIndent=12) for i in items], bulletType="1", leftIndent=14)
              if items else P("Sin recomendaciones derivadas de hallazgos confirmados."))
    if info:
        st.append(P(f"Además hay {len(info)} observación(es) informativa(s) en la tabla resumen, sin acción necesaria.", "small"))

    # ---- anexo
    refs = {}
    for g in groups:
        for t in g["targets"]:
            refs.setdefault(_host(t), set()).add(g["n"])
    tls = _tls(data["slug"])
    any_cdn = any(h["cdn"] for h in data["hosts"])
    rows = [["Endpoint / activo", "Protección observada"]]
    for h in data["hosts"][:120]:
        prot = [f"Tras {h['cdn']}" if h["cdn"] else ("Sin CDN (el resto sí la tiene)" if any_cdn else "Sin CDN/WAF detectada")]
        if h["host"] in tls:
            prot.append("TLS " + tls[h["host"]])
        prot.append("HTTP " + ", ".join(str(s) for s in sorted(h["status"])) if h["status"] else "sin respuesta HTTP")
        if refs.get(h["host"]):
            prot.append("hallazgos " + ", ".join(f"#{x}" for x in sorted(refs[h["host"]])))
        rows.append([escape(h["host"]), escape(" · ".join(prot))])
    for s in scope:
        if s.startswith("android:"):
            pkg = s[8:]
            done = pkg in data["apks"] or any(g["source"].startswith(("apk-", "mobsf")) for g in groups)
            hs = sorted({g["n"] for g in groups if g["source"].startswith(("apk-", "mobsf"))})
            rows.append([escape(s), "Análisis estático hecho" + (" · hallazgos " + ", ".join(f"#{x}" for x in hs) if done and hs else "")
                         if done else "Pendiente (APK no analizado todavía)"])
    st.append(P("Anexo técnico — mapa de endpoints / activos", "h1"))
    if len(rows) > 1:
        st.append(table(rows, [W * 0.45, W * 0.55]))
        if len(data["hosts"]) > 120:
            st.append(P(f"… y {len(data['hosts']) - 120} hosts más (lista completa en el dossier del panel).", "small"))
    else:
        st.append(P("Sin hosts vivos registrados (sondeo no permitido por el modo de la autorización o pendiente de ejecutar)."))
    tech = {}
    for h in data["hosts"]:
        for t in {x.lower(): x for x in h["tech"]}.values():   # "cloudflare" y "Cloudflare" son lo mismo
            k = next((x for x in tech if x.lower() == t.lower()), t)
            tech[k] = tech.get(k, 0) + 1
    if tech:
        top = sorted(tech.items(), key=lambda x: (-x[1], x[0]))[:12]
        st.append(P("<b>Nota sobre el stack:</b> tecnologías observadas en la huella HTTP (nº de hosts): "
                    + escape(", ".join(f"{t} ({n})" for t, n in top)) + ". Es lo que exponen los servidores; no se ha "
                    "verificado la arquitectura interna."))

    def footer(cv, d):
        cv.saveState()
        cv.setFont("Helvetica", 7.5)
        cv.setFillColor(authdoc.GREY)
        cv.drawString(2 * cm, 1.2 * cm, f"{KIND} — {c['name']} · confidencial")
        cv.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Página {d.page}")
        cv.restoreState()

    SimpleDocTemplate(str(out_path), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm,
                      bottomMargin=1.8 * cm, title=f"{KIND} — {c['name']}", author=authdoc.auditor_handle()).build(st, onFirstPage=footer, onLaterPages=footer)
    return out_path


def build(slug, today=None):
    """Genera el PDF, guarda la instantánea y devuelve la ruta del PDF (en `reports/`)."""
    data = collect(slug)
    snap = snapshot(data)
    changes = diff(last_snapshot(slug), snap)
    d = reports_dir(slug)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    base, i = f"informe_{stamp}", 1
    while (d / f"{base}.json").exists():
        i += 1
        base = f"informe_{stamp}_{i}"
    pdf = render(data, d / f"{base}.pdf", changes=changes, today=today)
    (d / f"{base}.json").write_text(json.dumps(snap, indent=1, ensure_ascii=False), encoding="utf-8")
    return pdf
