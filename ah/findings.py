"""Ciclo de vida de hallazgos: estados, puntuación, pistas de falso positivo y borrador de informe.

Score 0-100 = severidad + explotabilidad + valor del programa + frescura − ruido.
Nada se descarta solo: las pistas de FP bajan la prioridad; el estado lo decide el operador (o el triaje).
"""
import json, re, datetime as dt
from .core import db, now, pdir

STATUSES = ["nuevo", "triado", "verificado", "reportado", "aceptado", "duplicado", "informativo", "descartado",
            "inestable", "silenciado"]
# inestable = no se reprodujo al re-verificar; silenciado = regla silenciada (a mano o aprendida). Ver ah/verify.py
CLOSED = {"aceptado", "duplicado", "informativo", "descartado", "inestable", "silenciado"}
SEV_W = {"critical": 45, "high": 35, "medium": 22, "low": 10, "info": 3}
SOURCE_ADJ = {"takeover-dns": 20, "kev-match": 15, "nday-replicate": 8, "nday-version": -8, "retire": -8, "nuclei": 5, "jsluice-secret": 0, "gitleaks": -5,
              "mobsf-secret": -5, "osv": -8, "shodan-cve": -12, "wayback-file": -8, "dns-private-ip": -5}
FP_PATH = re.compile(r"(^|[/\\._-])(tests?|spec|specs|fixtures?|examples?|samples?|mocks?|dummy|fake|testdata|"
                     r"docs?|demo|third[_-]?party|vendor|node_modules)([/\\._-]|$)|\.md(:\d+)?$|readme", re.I)
FP_VALUE = re.compile(r"example|changeme|dummy|placeholder|xxxx|your[_-]?(api|key|token)|<.*?>|\$\{|test", re.I)
# Palabras de la lista "non qualifying" de cada programa → fuentes que suelen caer ahí
NQ_MAP = [(re.compile(r"cve.*(without|no).*(exploit|poc)|outdated|version disclosure|banner", re.I),
           {"shodan-cve", "osv", "nday-version", "retire"}),
          (re.compile(r"recently disclosed|less than \d+ days", re.I), {"kev-match", "shodan-cve"}),
          # OJO: "no aceptamos leaks encontrados FUERA de scope" (plantilla YWH) no aplica a repos en scope
          (re.compile(r"(hard.?coded|leaked|exposed) (api )?(keys?|credentials?|secrets?)(?! (that are not|not applicable|identified outside))", re.I),
           {"gitleaks", "jsluice-secret", "mobsf-secret"}),
          (re.compile(r"internal ip|ip address disclosure", re.I), {"dns-private-ip"})]


def migrate(con=None):
    con = con or db()
    cols = {r[1] for r in con.execute("pragma table_info(findings)")}
    for c, ddl in (("status", "text default 'nuevo'"), ("score", "int default 0"), ("fp_hint", "text"),
                   ("notes", "text"), ("updated", "text"),
                   # ah/verify.py: re-verificación (si/no/error/saltado) y recurrencia entre escaneos
                   ("reverified", "text"), ("seen_count", "int default 1"), ("last_seen", "text")):
        if c not in cols:
            con.execute(f"alter table findings add column {c} {ddl}")
    # targets antiguos de gitleaks con ruta local de WSL → ruta relativa al repo
    for r in con.execute("select id,target from findings where source='gitleaks' and target like '%/mnt/%'").fetchall():
        m = re.match(r"(\S+)\s+/mnt/\S*?/repos/[^/]+/(.*)", r[1])
        if m:
            try:
                con.execute("update findings set target=? where id=?", (f"{m.group(1)} :: {m.group(2)}", r[0]))
            except Exception:
                pass                                          # ya existe el normalizado (unique)
    con.commit()
    return con


def _program_ctx(slug, cache):
    if slug not in cache:
        try:
            p = json.loads((pdir(slug) / "program.json").read_text(encoding="utf-8"))
        except Exception:
            p = {}
        nq = " ".join(map(str, p.get("non_qualifying_vulnerability") or []))
        cache[slug] = {"bounty": p.get("bounty_reward_max") or 0, "nq": nq}
    return cache[slug]


def fp_hint(f):
    src, tgt, det = f["source"], f["target"] or "", f["detail"] or ""
    if src == "apk-secret" and "google-api-key" in (f.get("rule") if hasattr(f, "get") else f["rule"]):
        return "Google API key embebida: suelen estar restringidas y muchos programas no las premian"
    if src in ("gitleaks", "jsluice-secret", "mobsf-secret", "apk-secret"):
        path = tgt.split("::")[-1].strip()
        if FP_PATH.search(path):
            return "ruta de test, ejemplo o documentación"
        if FP_VALUE.search(det[:300]):
            return "valor con pinta de ejemplo/placeholder"
    if src == "shodan-cve":
        return "CVE inferido por versión (Shodan), sin verificar"
    if src == "nday-version":
        if re.search(r"ubuntu|debian|centos|red ?hat|rhel|el[0-9]", det, re.I):
            return "versión de distro: Ubuntu/Debian/RHEL parchean sin cambiar el número (backports)"
        return "versión por fingerprint: confirmar versión real y que el CVE aplica a la configuración"
    if src == "retire":
        return "librería en JS archivado: confirmar que sigue servida y que la función vulnerable se usa"
    if src == "osv":
        return "dependencia vulnerable: demostrar que es alcanzable/explotable"
    return None


def score(f, ctx):
    s = SEV_W.get(f["severity"], 5) + SOURCE_ADJ.get(f["source"], 0)
    s += min(15, int((ctx["bounty"] or 0) / 1000 * 3))
    try:
        if (dt.datetime.now() - dt.datetime.fromisoformat(f["first_seen"])).days <= 7:
            s += 8
    except Exception:
        pass
    hint = fp_hint(f)
    if hint and ("ruta" in hint or "placeholder" in hint):
        s -= 25
    for rx, sources in NQ_MAP:
        if f["source"] in sources and rx.search(ctx["nq"]):
            s -= 15
            hint = (hint + "; " if hint else "") + "posible 'no cualificable' según el programa"
            break
    return max(0, min(100, s)), hint


def recompute(con=None):
    con = migrate(con)
    cache = {}
    rows = con.execute("select * from findings").fetchall()
    for f in rows:
        s, hint = score(f, _program_ctx(f["slug"], cache))
        con.execute("update findings set score=?, fp_hint=? where id=?", (s, hint, f["id"]))
    con.commit()
    return len(rows)


def set_status(ids, status, note=None):
    if status not in STATUSES:
        raise ValueError("estado no válido")
    ids = [int(i) for i in ids if str(i).isdigit()][:500]
    if not ids:
        raise ValueError("sin ids")
    con = migrate()
    for i in ids:
        if note is not None:
            con.execute("update findings set status=?, notes=?, updated=? where id=?", (status, note[:4000], now(), i))
        else:
            con.execute("update findings set status=?, updated=? where id=?", (status, now(), i))
    con.commit()
    return f"{len(ids)} hallazgo(s) → {status}"


# ------------------------------------------------------------------ borrador de informe (formato YWH)
CVSS_HINT = {"critical": "9.0–10.0", "high": "7.0–8.9", "medium": "4.0–6.9", "low": "0.1–3.9", "info": "0.0"}
REMEDIATION = {
    "takeover-dns": "Eliminar el registro CNAME colgante o volver a reclamar el recurso en el proveedor.",
    "gitleaks": "Revocar y rotar la credencial expuesta, eliminarla del historial (git filter-repo) y usar un gestor de secretos.",
    "jsluice-secret": "Revocar/rotar la clave y no incluir secretos en el JavaScript servido al cliente.",
    "mobsf-secret": "Revocar/rotar la clave y no incluir secretos en el binario de la app.",
    "osv": "Actualizar la dependencia a una versión corregida.",
    "nuclei": "Aplicar la corrección del fabricante o la configuración segura indicada por la referencia.",
    "kev-match": "Actualizar el producto a una versión corregida (vulnerabilidad explotada activamente según CISA KEV).",
    "wayback-file": "Retirar el fichero del servidor y revisar si su contenido sigue siendo válido (credenciales, datos).",
}


def draft(fid):
    con = migrate()
    f = con.execute("select * from findings where id=?", (int(fid),)).fetchone()
    if not f:
        raise ValueError("hallazgo no encontrado")
    try:
        p = json.loads((pdir(f["slug"]) / "program.json").read_text(encoding="utf-8"))
    except Exception:
        p = {}
    try:
        pol = json.loads((pdir(f["slug"]) / "policy.json").read_text(encoding="utf-8"))
    except Exception:
        pol = {}
    try:
        det = json.loads(f["detail"])
        det_txt = json.dumps(det, indent=2, ensure_ascii=False)
    except Exception:
        det_txt = f["detail"] or ""
    asset = f["target"].split("::")[0].strip()
    hint = f["fp_hint"]
    ua = pol.get("user_agent") or ""
    hdrs = pol.get("headers") or {}
    lines = [
        f"<!-- BORRADOR generado por AutoHunter el {dt.datetime.now():%d/%m/%Y %H:%M}. NO enviar sin validar a mano. -->",
        f"# {f['rule']} en {asset}",
        "",
        f"**Programa:** {p.get('title', f['slug'])}  ",
        f"**Activo afectado:** `{asset}`  ",
        f"**Severidad sugerida:** {f['severity']} (CVSS orientativo {CVSS_HINT.get(f['severity'], '?')}; ajustar con el impacto demostrado)  ",
        f"**Tipo:** {f['source']} / {f['rule']}",
        "",
        "## Descripción",
        "",
        f"_[Explicar en 2–3 frases qué es la vulnerabilidad y dónde está.]_ Detectado por `{f['source']}` el {f['first_seen'][:10]}.",
        "",
        "## Pasos para reproducir",
        "",
        "1. _[Petición exacta. Incluir siempre la identificación exigida por el programa:]_"
        + (f" User-Agent `{ua}`" if ua else "") + (f" cabeceras `{json.dumps(hdrs)}`" if hdrs else ""),
        "2. _[Respuesta observada]_",
        "3. _[Resultado que demuestra el impacto]_",
        "",
        "## Prueba de concepto",
        "",
        "```", det_txt[:3000], "```",
        "",
        "_[Añadir petición/respuesta HTTP completas y capturas. Sin PII: redactar datos de terceros.]_",
        "",
        "## Impacto",
        "",
        "_[Impacto real y demostrado sobre la empresa y sus usuarios; no hipotético.]_",
        "",
        "## Remediación",
        "",
        REMEDIATION.get(f["source"], "_[Recomendación concreta.]_"),
        "",
        "---",
        "### Checklist antes de enviar (no incluir en el informe)",
        f"- [ ] Reproducido a mano respetando las reglas (`{pol.get('automation', '?')}`, {pol.get('max_rps', '?')} rps).",
        "- [ ] El activo sigue en scope y no está en la lista de fuera de scope.",
        "- [ ] No figura entre los 'non qualifying' del programa.",
        "- [ ] Sin datos personales de terceros en las pruebas.",
    ]
    if pol.get("nday_embargo_days"):
        lines.append(f"- [ ] Han pasado más de {pol['nday_embargo_days']} días desde el parche (embargo de n-days).")
    if hint:
        lines.append(f"- [ ] Descartado el posible falso positivo: **{hint}**.")
    return "\n".join(lines), f"borrador_{f['slug']}_{f['id']}.md"
