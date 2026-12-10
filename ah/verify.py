"""Menos falsos positivos: re-verificación, silenciado aprendido, ruido por plantilla y recurrencia.

- Re-verificación: tras una ronda de nuclei, cada hallazgo NUEVO se repite con SOLO su plantilla
  (`-id`) contra SOLO su URL, con el rps/UA/cabeceras del programa y solo si `pol.active_allowed`
  sigue siendo cierto. Se reproduce → `verificado`; no se reproduce → `inestable` (cerrado).
  Error de la herramienta → no se toca el estado. Máximo `fp.reverify_max` por ronda.
- Silenciado aprendido: una (source, rule) descartada ≥ `fp.silence_after` veces en
  ≥ `fp.silence_min_programs` programas hace que sus nuevos entren como `silenciado` (con nota).
  El operador puede silenciar/reactivar una regla a mano desde el panel; lo manual manda sobre lo aprendido.
- Ruido por plantilla: métrica por (source, rule) para `/api/noise`.
- Recurrencia: `seen_count` (>1 = ya salió en un escaneo anterior del mismo programa).
"""
import json, re, datetime as dt
from urllib.parse import urlparse
from .core import cfg, kv_get, kv_set, log, now, pdir, tool, header_args, wsl

KV_RULES = "fp_rules"                    # {"source\trule": {"state": "silenced"|"active", "by", "ts", "note"}}
TEMPLATE_ID = re.compile(r"^[A-Za-z0-9][\w.-]{0,150}$")
URL_OK = re.compile(r"^https?://[^\s'\"<>]+$")
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
VERIFIED = ("verificado", "reportado", "aceptado")


def settings():
    f = (cfg() or {}).get("fp") or {}
    return {"reverify_max": max(0, int(f.get("reverify_max", 10))),
            "silence_after": max(1, int(f.get("silence_after", 3))),
            "silence_min_programs": max(1, int(f.get("silence_min_programs", 2)))}


def _key(source, rule):
    return f"{source}\t{rule}"


def _note(con, fid, text):
    r = con.execute("select notes from findings where id=?", (fid,)).fetchone()
    old = (r["notes"] or "") if r else ""
    con.execute("update findings set notes=?, updated=? where id=?",
                (((old + "\n" if old else "") + f"[{now()[:16]}] {text}")[:4000], now(), fid))


# ------------------------------------------------------------------ silenciado aprendido
def rule_state(con, source, rule):
    """(silenciada?, motivo). Manual manda: una regla reactivada a mano no se vuelve a silenciar sola."""
    st = (kv_get(con, KV_RULES, {}) or {}).get(_key(source, rule))
    if st:
        return st.get("state") == "silenced", st.get("note") or ""
    s = settings()
    r = con.execute("select count(*) n, count(distinct slug) p from findings where source=? and rule=? and status='descartado'",
                    (source, rule)).fetchone()
    if r["n"] >= s["silence_after"] and r["p"] >= s["silence_min_programs"]:
        return True, (f"silenciado automáticamente: {source}:{rule} se ha descartado {r['n']} veces en {r['p']} programas "
                      "(reversible en Hallazgos → Ruido por plantilla)")
    return False, ""


_COLS_OK = set()


def _ensure_cols(con):
    """migrate() completo una vez por proceso y base de datos (add_finding se llama miles de veces)."""
    from .core import DATA
    k = str(DATA)
    if k not in _COLS_OK:
        from .findings import migrate
        migrate(con)
        _COLS_OK.add(k)


def on_new(con, fid, source, rule):
    """Llamado por core.add_finding al insertar. Devuelve True si el hallazgo entra silenciado."""
    _ensure_cols(con)
    silenced, why = rule_state(con, source, rule)
    if silenced:
        con.execute("update findings set status='silenciado' where id=?", (fid,))
        _note(con, fid, why or f"regla {source}:{rule} silenciada")
        con.commit()
    return silenced


def set_rule(source, rule, silenced, note=None):
    """Silencia o reactiva una regla a mano (panel). Silenciar cierra sus `nuevo`; reactivar los devuelve a `nuevo`."""
    source, rule = (source or "").strip()[:80], (rule or "").strip()[:200]
    if not source or not rule:
        raise ValueError("falta source/rule")
    from .findings import migrate
    con = migrate()
    rules = kv_get(con, KV_RULES, {}) or {}
    why = note or (f"regla {source}:{rule} silenciada a mano desde el panel" if silenced
                   else f"regla {source}:{rule} reactivada a mano desde el panel")
    rules[_key(source, rule)] = {"state": "silenced" if silenced else "active", "by": "manual", "ts": now(), "note": why}
    frm, to = ("nuevo", "silenciado") if silenced else ("silenciado", "nuevo")
    ids = [r["id"] for r in con.execute("select id from findings where source=? and rule=? and coalesce(status,'nuevo')=?",
                                        (source, rule, frm))]
    for i in ids:
        con.execute("update findings set status=? where id=?", (to, i))
        _note(con, i, why)
    kv_set(con, KV_RULES, rules)                 # hace commit
    return f"{source}:{rule} {'silenciada' if silenced else 'reactivada'} ({len(ids)} hallazgo(s) → {to})"


# ------------------------------------------------------------------ ruido por plantilla
def noise(limit=200):
    from .findings import migrate
    con = migrate()
    rules = kv_get(con, KV_RULES, {}) or {}
    rows = con.execute(
        "select source, rule, count(*) total, count(distinct slug) programs,"
        " sum(coalesce(status,'nuevo') in ('nuevo','triado')) pendientes,"
        " sum(status='descartado') descartados,"
        f" sum(status in ({','.join('?' * len(VERIFIED))})) verificados,"
        " sum(status='inestable') inestables, sum(status='silenciado') silenciados,"
        " sum(coalesce(seen_count,1)>1) recurrentes"
        " from findings group by source, rule"
        " order by (sum(status='descartado')+sum(status='inestable')+sum(status='silenciado')) desc, count(*) desc limit ?",
        (*VERIFIED, int(limit))).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        judged = d["descartados"] + d["inestables"] + d["verificados"]
        d["ruido_pct"] = round(100 * (d["descartados"] + d["inestables"]) / judged) if judged else None
        silenced, why = rule_state(con, d["source"], d["rule"])
        st = rules.get(_key(d["source"], d["rule"])) or {}
        d.update(silenced=silenced, silenced_by=st.get("by") or ("auto" if silenced else None), silenced_note=why if silenced else "")
        out.append(d)
    return out


# ------------------------------------------------------------------ re-verificación de nuclei
def _candidates(con, slug, since):
    rows = con.execute("select id, rule, severity, target from findings where slug=? and source='nuclei'"
                       " and coalesce(status,'nuevo')='nuevo' and reverified is null and first_seen>=?", (slug, since)).fetchall()
    return sorted(rows, key=lambda r: (SEV_RANK.get(r["severity"], 9), -r["id"]))


def reverify(slug, since, max_n=None):
    """Repite cada hallazgo nuevo de nuclei (desde `since`) con su plantilla y su URL. Devuelve resumen."""
    from . import policy as pol
    from .findings import migrate
    from .scope import Scope
    from .stages import load_program
    res = {"verificado": 0, "inestable": 0, "error": 0, "saltado": 0}
    max_n = settings()["reverify_max"] if max_n is None else max_n
    if max_n <= 0:
        return res
    con = migrate()
    cands = _candidates(con, slug, since)
    if not cands:
        return res
    D = cfg()["defaults"]
    sc = Scope(load_program(slug))
    out = pdir(slug) / "reverify.jsonl"
    for f in cands[:max_n]:
        P = pol.load(slug)                         # se relee: la política o la pausa pueden cambiar a mitad
        P.setdefault("slug", slug)
        if not pol.active_allowed(P):
            log(f"reverify {slug}: la política ya no permite tráfico activo; paro")
            break
        tid, url = f["rule"] or "", f["target"] or ""
        host = urlparse(url).hostname if URL_OK.match(url) else None
        if not TEMPLATE_ID.match(tid) or not host or not sc.allows(host):
            con.execute("update findings set reverified='saltado' where id=?", (f["id"],))
            res["saltado"] += 1
            continue
        rps = max(1, min(int(P.get("max_rps", 2)), int(D["max_rps"])))
        etags = D["nuclei_exclude_tags"]
        extra = [t for t in P.get("forbidden_tests", []) if t.isidentifier()]
        if extra:
            etags += "," + ",".join(extra)
        out.unlink(missing_ok=True)
        args = [tool("nuclei"), "-id", tid, "-u", url, "-etags", etags, "-rl", str(rps), "-c", "1", "-bs", "1",
                "-silent", "-jsonl", "-o", out, "-ni", "-duc", "-timeout", "8"] + header_args(P)
        try:
            r = wsl(args, timeout=300)
            ok_run = r.returncode == 0
        except Exception as e:
            log(f"reverify {slug} #{f['id']}: {e}")
            ok_run = False
        if not ok_run:
            con.execute("update findings set reverified='error' where id=?", (f["id"],))
            res["error"] += 1
            continue
        hit = False
        if out.exists():
            for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    hit = hit or json.loads(line).get("template-id") == tid
                except ValueError:
                    pass
        state = "verificado" if hit else "inestable"
        con.execute("update findings set status=?, reverified=? where id=?", (state, "si" if hit else "no", f["id"]))
        _note(con, f["id"], "re-verificado automáticamente: se reproduce con la misma plantilla" if hit else
              "inestable: no se reproduce al repetir la misma plantilla contra la misma URL (posible FP); reábrelo si quieres")
        res[state] += 1
    con.commit()
    out.unlink(missing_ok=True)
    log(f"reverify {slug}: {res}")
    return res


def reverify_safe(slug, since):
    """Envoltorio para el pipeline: un fallo aquí nunca rompe la ronda."""
    try:
        return reverify(slug, since)
    except Exception as e:
        log(f"reverify {slug}: error {e}")
        return None


def mark_seen(con, slug, source, rule, target):
    """El hallazgo ya existía: se ha vuelto a ver en un escaneo posterior (recurrente). Las repeticiones
    dentro de la misma ingesta (nuclei saca una línea por matcher) no cuentan: hace falta ≥ 10 min."""
    t = now()
    cut = (dt.datetime.fromisoformat(t) - dt.timedelta(minutes=10)).isoformat(timespec="seconds")
    try:
        con.execute("update findings set seen_count=coalesce(seen_count,1)"
                    " + (case when coalesce(last_seen,first_seen) < ? then 1 else 0 end), last_seen=? "
                    "where slug=? and source=? and rule=? and target=?", (cut, t, slug, source, rule, target))
        con.commit()
    except Exception:
        pass                                          # columnas aún sin migrar: da igual

