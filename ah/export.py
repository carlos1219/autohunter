"""Dossier por empresa: todo lo que AutoHunter sabe de un programa, en un ZIP.

    build(slug)              -> ZIP completo
    build(slug, diff=True)   -> solo lo nuevo desde la última descarga
"""
import csv, html, io, json, re, zipfile, datetime as dt
from collections import Counter
from .core import DATA, db, kv_get, kv_set, now, pdir
from .scope import Scope

EXPORTS = DATA / "exports"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
RAW_FILES = ["program.json", "policy.json", "roots.txt", "subs.txt", "resolved.txt", "urls.txt",
             "httpx.jsonl", "nuclei.jsonl", "nuclei_new.jsonl"]
RULE_KW = re.compile(r"\bautomat|\bscann|\btools?\b|\brate.?limit|requests? per|per second|\btraffic\b|"
                     r"\bheaders?\b|user.?agent|\bvpn required|\bcves?\b|brute|\bfuzz|denial of service|\bdos\b|"
                     r"test accounts?|own accounts?|\balias|forbidden|prohibit|not (be )?(allowed|permitted)|"
                     r"must not|\bdo not\b|\bdon'?t\b|takeover|time window", re.I)


INTERESTING = re.compile(r"(?<![a-z])(admin|login|signin|sso|auth|dashboard|portal|panel|console|jenkins|grafana|"
                         r"kibana|swagger|graphql|api|internal|staging|stage|dev|test|uat|gitlab|jira|confluence)(?![a-z])", re.I)


def _interesting(a):
    """Panel/API/entorno no productivo o 401; ignora retos de Cloudflare."""
    title = a.get("title") or ""
    if "just a moment" in title.lower():
        return False
    host = a["url"].split("//")[-1].split("/")[0].split(":")[0]
    return a.get("status") == 401 or bool(INTERESTING.search(host + " " + title))


def _rules_digest(text, limit=30):
    sents = re.split(r"(?<=[.!?])\s+|\n+", text or "")
    out, seen = [], set()
    for s in sents:
        s = s.strip(" -*#+\t")
        if 20 < len(s) < 400 and RULE_KW.search(s) and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out[:limit]


def _csv(rows, cols):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([r.get(c, "") if isinstance(r, dict) else r[c] for c in cols])
    return "\ufeff" + buf.getvalue()          # BOM: Excel abre bien los acentos


def _tech_summary(assets):
    techs = Counter()
    versions = {}
    for a in assets:
        for t in json.loads(a["tech"] or "[]"):
            name, _, ver = t.partition(":")
            techs[name] += 1
            if ver and len(ver) < 20:
                versions.setdefault(name, set()).add(ver)
    return [(n, c, sorted(versions.get(n, []))) for n, c in techs.most_common()]


def _next_steps(pol, sc, assets, findings, techs):
    s = []
    auto = pol.get("automation", "unknown")
    if auto in ("forbidden", "unknown"):
        s.append("Escáneres prohibidos o reglas sin aclarar: el trabajo es **manual** (lógica, IDOR con 2 cuentas propias, flujos de auth/pago).")
    elif auto in ("allowed", "limited"):
        s.append(f"Escaneo activo permitido a {pol.get('max_rps')} rps: revisar resultados de nuclei y ampliar con DAST sobre URLs con parámetros.")
    if pol.get("user_agent") or pol.get("headers"):
        s.append(f"Configura Burp con UA `{pol.get('user_agent') or '-'}` y cabeceras `{json.dumps(pol.get('headers') or {})}` antes de probar.")
    if sc.manual:
        s.append(f"{len(sc.manual)} entradas de scope requieren revisión manual (rutas concretas o tipos no web).")
    if sc.android or sc.ios:
        s.append(f"Apps en scope: {len(sc.android)} Android / {len(sc.ios)} iOS: análisis estático (jadx/MobSF) en busca de endpoints y claves.")
    if sc.repos:
        s.append(f"{len(sc.repos)} repositorios en scope: revisar hallazgos de osv/gitleaks y auditar el código.")
    with_ver = [t for t in techs if t[2]]
    if with_ver:
        s.append("Tecnologías con versión visible (candidatas a n-day): " +
                 ", ".join(f"{n} {' '.join(v[:3])}" for n, _, v in with_ver[:8]) + ".")
    interesting = [a for a in assets if _interesting(a)]
    if interesting:
        s.append(f"{len(interesting)} URLs con pinta de panel, API, login o entorno no productivo (marcadas con ★ en la tabla de superficie).")
    if findings:
        s.append(f"{len(findings)} hallazgos automáticos pendientes de validar a mano antes de reportar.")
    if pol.get("nday_embargo_days"):
        s.append(f"Ojo: los CVE con menos de {pol['nday_embargo_days']} días desde el parche no cualifican.")
    return s


def _md_table(rows, cols, heads=None):
    heads = heads or cols
    out = ["| " + " | ".join(heads) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        out.append("| " + " | ".join(str(r.get(c, "") if isinstance(r, dict) else r[c]).replace("|", "\\|").replace("\n", " ")[:160]
                                     for c in cols) + " |")
    return "\n".join(out)


def build(slug, diff=False):
    d = pdir(slug)
    prog = json.loads((d / "program.json").read_text(encoding="utf-8"))
    pol = json.loads((d / "policy.json").read_text(encoding="utf-8")) if (d / "policy.json").exists() else {}
    sc = Scope(prog)
    con = db()
    since = kv_get(con, f"export_last:{slug}") if diff else None
    q_since = " and first_seen > ?" if since else ""
    args = (slug, since) if since else (slug,)
    assets = [dict(r) for r in con.execute(f"select url,host,status,title,server,tech,first_seen,last_seen from assets where slug=?{q_since} order by url", args)]
    findings = [dict(r) for r in con.execute(f"select id,severity,source,rule,target,detail,first_seen,queued from findings where slug=?{q_since}", args)]
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["id"]))
    all_assets = [dict(r) for r in con.execute("select url,status,title,tech from assets where slug=?", (slug,))]
    techs = _tech_summary(assets if diff else all_assets)
    triage = []
    for f in sorted((DATA / "triage").glob("*.md")) if (DATA / "triage").exists() else []:
        t = f.read_text(encoding="utf-8", errors="replace")
        if slug in t:
            triage.append((f.name, t))

    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M")
    title = prog.get("title", slug)
    cur = (prog.get("business_unit") or {}).get("currency", "")
    hosts_live = len({a["host"] for a in assets})
    sev = Counter(f["severity"] for f in findings)
    star = lambda a: "★ " if _interesting(a) else ""

    md = [f"# Dossier — {title}",
          "",
          f"*Generado por AutoHunter el {dt.datetime.now():%d/%m/%Y %H:%M}*" + (f" · **solo novedades desde {since}**" if since else "") + "  ",
          (f"Cliente propio · slug `{slug}`" if slug.startswith("cliente-") else f"Programa: {prog.get('url') or 'https://yeswehack.com/programs/' + slug} · slug `{slug}`"),
          "",
          "## 1. Resumen",
          "",
          _md_table([{"k": k, "v": v} for k, v in [
              ("Recompensa", f"{prog.get('bounty_reward_min')}–{prog.get('bounty_reward_max')} {cur}" if prog.get("bounty") else "sin bounty (VDP)"),
              ("Reports recibidos (competencia)", prog.get("reports_count")),
              ("Última actualización del programa", prog.get("last_update_at")),
              ("Política AutoHunter", f"{pol.get('automation', '—')} ({pol.get('source', '—')}) · {pol.get('max_rps', '—')} rps" + (" · EN PAUSA" if pol.get("paused") else "")),
              ("Scope", sc.summary()),
              ("Superficie" + (" nueva" if since else ""), f"{hosts_live} hosts vivos · {len(assets)} URLs"),
              ("Hallazgos" + (" nuevos" if since else ""), ", ".join(f"{k} {v}" for k, v in sorted(sev.items(), key=lambda x: SEV_ORDER.get(x[0], 9))) or "0"),
          ]], ["k", "v"], ["Dato", "Valor"]),
          "",
          "## 2. Reglas que importan",
          "",
          f"- **Escaneo automático:** `{pol.get('automation', 'unknown')}`" + (f" · máx. {pol.get('max_rps')} rps" if pol.get("max_rps") else ""),
          f"- **User-Agent obligatorio:** `{pol.get('user_agent') or '—'}`",
          f"- **Cabeceras obligatorias:** `{json.dumps(pol.get('headers') or {}, ensure_ascii=False)}`",
          f"- **Tests prohibidos:** {', '.join(pol.get('forbidden_tests') or []) or '—'}",
          f"- **VPN:** {'sí' if pol.get('vpn_required') else 'no'} · **Embargo CVE:** {str(pol.get('nday_embargo_days')) + ' días' if pol.get('nday_embargo_days') else '—'}",
          ""]
    if pol.get("notes"):
        md += [f"> {pol['notes']}", ""]
    md += ["**Frases clave de las reglas** (extracto automático; el texto completo está en `raw/program.json`):", ""]
    md += [f"- {s}" for s in _rules_digest(prog.get("rules"))] + [""]
    nq = prog.get("non_qualifying_vulnerability") or []
    if nq:
        md += ["**No cualifican:** " + "; ".join(str(x) for x in nq[:40]), ""]

    md += ["## 3. Scope", "",
           f"- **Wildcards:** {', '.join(f'`*.{r}`' for r in sc.roots()) or '—'}",
           f"- **Hosts:** {', '.join(f'`{h}`' for h in sc.exact()) or '—'}",
           f"- **Fuera de scope (OOS):** {', '.join(f'`{h}`' for h in sc.exc) or '—'}",
           *([f"- **⚠️ Solo zonas sin login:** lo que requiere autenticación está fuera de scope / no dan credenciales."]
             if sc.login_out_of_scope else []),
           *[f"- OOS (texto): {n}" for n in sc.oos_notes[:12]],
           f"- **Android:** {', '.join(sc.android) or '—'} · **iOS:** {', '.join(sc.ios) or '—'}",
           f"- **Repositorios:** {', '.join(sc.repos) or '—'}",
           f"- **Revisión manual:** {'; '.join(sc.manual) or '—'}", ""]

    md += ["## 4. Superficie" + (" nueva" if since else ""), ""]
    if techs:
        md += ["**Tecnologías detectadas**", "",
               _md_table([{"t": n, "c": c, "v": " ".join(v[:6])} for n, c, v in techs[:40]], ["t", "c", "v"], ["Tecnología", "URLs", "Versiones vistas"]), ""]
    if assets:
        md += [f"**URLs vivas** ({len(assets)}; ★ = panel, API, login, entorno no productivo o 401; lista completa en `assets.csv`)", "",
               _md_table([{"u": star(a) + a["url"], "s": a["status"], "t": a["title"] or "", "w": a["server"] or ""} for a in assets[:300]],
                         ["u", "s", "t", "w"], ["URL", "Status", "Título", "Servidor"]), ""]
    else:
        md += ["Sin URLs vivas registradas" + (" nuevas." if since else " (recon pendiente o sondeo HTTP no permitido)."), ""]

    md += ["## 5. Hallazgos automáticos" + (" nuevos" if since else ""), ""]
    if findings:
        md += ["*Sin validar: confirmar a mano y respetar las reglas antes de reportar.*", "",
               _md_table([{"i": f["id"], "s": f["severity"], "o": f["source"], "r": f["rule"], "t": f["target"], "e": "en triaje" if f["queued"] else "nuevo"} for f in findings],
                         ["i", "s", "o", "r", "t", "e"], ["#", "Sev", "Fuente", "Regla", "Objetivo", "Estado"]), ""]
    else:
        md += ["Ninguno.", ""]
    ps = d / "passive.ok"
    if ps.exists():
        s = json.loads(ps.read_text(encoding="utf-8"))
        items = lambda k, n=60: [r[0] for r in con.execute(
            "select value from passive where slug=? and kind=? order by value limit ?", (slug, k, n))]
        md += ["## 5b. Recon pasivo (cero tráfico al objetivo)", "",
               f"*Wayback/CommonCrawl/OTX/URLScan, DNS público, Shodan InternetDB y JS archivados · {s.get('when')}*", "",
               _md_table([{"k": k, "v": v} for k, v in [
                   ("URLs históricas en scope", s.get("urls_historicas")), ("Endpoints API", s.get("api")),
                   ("URLs con parámetros (únicas)", s.get("urls_con_parametros")), ("Ficheros sensibles archivados", s.get("ficheros_sensibles")),
                   ("JS archivados / endpoints extraídos", f"{s.get('js')} / {s.get('js_endpoints')}"),
                   ("Secretos en JS archivado", s.get("js_secretos")), ("CNAME colgantes (takeover)", s.get("takeover_candidatos")),
                   ("Servicios según Shodan / CVEs", f"{s.get('servicios_shodan')} / {s.get('cves_shodan')}")]], ["k", "v"], ["Fuente", "Resultado"]), ""]
        for k, label in (("api", "Endpoints API"), ("file", "Ficheros sensibles archivados (comprobar a mano, 1 petición)"),
                         ("js_endpoint", "Endpoints extraídos de JS archivado"), ("service", "Servicios expuestos (Shodan)"),
                         ("private_ip", "IPs internas publicadas en DNS")):
            vals = items(k)
            if vals:
                md += [f"**{label}**", "", "```", *vals, "```", ""]
        md += ["Listas completas en `raw/passive/`.", ""]
    if triage:
        md += ["## 6. Notas de triaje de Claude", ""] + [f"### {n}\n\n{t}\n" for n, t in triage]
    md += ["## 7. Siguientes pasos sugeridos", ""] + [f"{i}. {s}" for i, s in enumerate(_next_steps(pol, sc, assets, findings, techs), 1)]
    md += ["", "---", "Contenido del ZIP: `dossier.md` / `dossier.html` · `assets.csv` · `findings.csv` · `findings.json` · "
           "`subdominios.txt` · `raw/` (salidas originales de las herramientas, reglas y política)."]
    md_text = "\n".join(md)

    EXPORTS.mkdir(parents=True, exist_ok=True)
    out = EXPORTS / f"{slug}_{'novedades_' if diff else ''}{stamp}.zip"
    root = f"{slug}_{stamp}/"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(root + "dossier.md", md_text)
        z.writestr(root + "dossier.html", _to_html(title, md_text))
        z.writestr(root + "assets.csv", _csv(assets, ["url", "host", "status", "title", "server", "tech", "first_seen", "last_seen"]))
        z.writestr(root + "findings.csv", _csv(findings, ["id", "severity", "source", "rule", "target", "detail", "first_seen"]))
        z.writestr(root + "findings.json", json.dumps(findings, indent=1, ensure_ascii=False))
        z.writestr(root + "subdominios.txt", "\n".join(sorted({a["host"] for a in assets})))
        if not diff:
            for name in RAW_FILES:
                if (d / name).exists():
                    z.write(d / name, root + "raw/" + name)
            for f in list(d.glob("passive_*.txt")) + [d / "gau_scope.txt", d / "passive.ok"]:
                if f.exists():
                    z.write(f, root + "raw/passive/" + f.name)
            for f in (d / "repos").glob("*_gitleaks.json") if (d / "repos").exists() else []:
                z.write(f, root + "raw/repos/" + f.name)
            for f in list((d / "apk").glob("*_analisis.json")) + list((d / "apk").glob("*_mobsf.json")) if (d / "apk").exists() else []:
                z.write(f, root + "raw/apk/" + f.name)
        for n, t in triage:
            z.writestr(root + "triage/" + n, t)
    kv_set(con, f"export_last:{slug}", now())
    return out


# ------------------------------------------------------------ HTML imprimible (→ PDF desde el navegador)
def _inline(s):
    s = html.escape(s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"\*(.+?)\*", r"<i>\1</i>", s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return re.sub(r"(https?://[^\s<|]+)", r'<a href="\1">\1</a>', s)


def _to_html(title, md):
    out, in_table, in_list = [], False, None
    for line in md.splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split(" | ")]
            if set(line.replace("|", "").strip()) <= {"-"}:
                continue
            if not in_table:
                out.append("<table><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr>")
                in_table = True
            else:
                out.append("<tr>" + "".join(f"<td>{_inline(c.replace(chr(92) + '|', '|'))}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        m = re.match(r"^(\d+\.|-) (.*)", line)
        if m:
            tag = "ol" if m.group(1)[0].isdigit() else "ul"
            if in_list != tag:
                if in_list:
                    out.append(f"</{in_list}>")
                out.append(f"<{tag}>")
                in_list = tag
            out.append(f"<li>{_inline(m.group(2))}</li>")
            continue
        if in_list:
            out.append(f"</{in_list}>")
            in_list = None
        if line.startswith("#"):
            n = len(line) - len(line.lstrip("#"))
            out.append(f"<h{n}>{_inline(line[n:].strip())}</h{n}>")
        elif line.startswith(">"):
            out.append(f"<blockquote>{_inline(line[1:].strip())}</blockquote>")
        elif line.strip() == "---":
            out.append("<hr>")
        elif line.strip():
            out.append(f"<p>{_inline(line)}</p>")
    if in_table:
        out.append("</table>")
    if in_list:
        out.append(f"</{in_list}>")
    css = """body{font:13px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1b2430;max-width:1100px;margin:32px auto;padding:0 24px}
h1{font-size:24px;border-bottom:3px solid #6fbf1f;padding-bottom:8px}h2{font-size:17px;margin-top:28px;color:#24364a;border-bottom:1px solid #d9e0e8;padding-bottom:4px}
h3{font-size:14px}table{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:12px}th,td{border:1px solid #d9e0e8;padding:5px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f1f5f9}code{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-size:12px}blockquote{border-left:3px solid #e6b800;background:#fffbe6;margin:8px 0;padding:6px 12px}
a{color:#1d6fb8}@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}"""
    return (f"<!doctype html><html lang='es'><head><meta charset='utf-8'><title>Dossier — {html.escape(title)}</title>"
            f"<style>{css}</style></head><body>{''.join(out)}</body></html>")
