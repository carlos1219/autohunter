"""Firma de autorizaciones con DocuSeal (autoalojado, edición gratuita).

La edición gratuita no permite crear envíos ni plantillas desde un PDF por la API (es de la Pro), pero sí enviar
una plantilla existente. Flujo:
  1. El panel genera la carta del cliente con los campos de firma y una referencia (`ref`) que resume sus
     condiciones; el operador la sube en DocuSeal como plantilla (Nueva plantilla → subir PDF).
  2. *Enviar a firmar* busca la plantilla con esa `ref` (si las condiciones cambiaron, la ref no coincide y
     no se envía nada) y crea el envío (`POST /submissions`)
→ DocuSeal manda el email con el enlace al propietario y, después, al auditor → AutoHunter pregunta a DocuSeal
(no necesita exponer nada: el panel sigue siendo solo local) y, cuando está firmada, descarga el PDF firmado y el
certificado de auditoría y los deja como autorización del cliente. A partir de ahí el gate de `clients.authorized`
funciona igual que con un PDF subido a mano.
"""
import hashlib, json, re, unicodedata
from urllib.parse import urlsplit, urlunsplit

import requests

from .core import cfg, log, now, pdir, save_cfg

EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
AUDIT = "autorizacion_auditoria.pdf"


def conf():
    return cfg().get("docuseal") or {}


def configured():
    c = conf()
    return bool(c.get("url") and c.get("api_key") and c.get("auditor_email"))


def save_settings(url, api_key, auditor_email):
    url = (url or "").strip().rstrip("/")
    if not re.match(r"^https?://[\w.\-]+(:\d+)?$", url):
        raise ValueError("URL de DocuSeal no válida (p. ej. http://127.0.0.1:3000)")
    if auditor_email and not EMAIL.match(auditor_email.strip()):
        raise ValueError("tu email no es válido")
    cur = dict(conf())
    cur["url"] = url
    if api_key:
        if not re.fullmatch(r"[\w\-]{10,200}", api_key.strip()):
            raise ValueError("la API key tiene caracteres raros")
        cur["api_key"] = api_key.strip()
    if auditor_email:
        cur["auditor_email"] = auditor_email.strip()
    save_cfg({"docuseal": cur})
    return "DocuSeal guardado."


def status():
    c = conf()
    return {"configured": configured(), "url": c.get("url", ""), "auditor_email": c.get("auditor_email", ""),
            "key_hint": ("…" + c["api_key"][-4:]) if c.get("api_key") else ""}


def _api(method, path, **kw):
    c = conf()
    r = requests.request(method, c["url"].rstrip("/") + "/api" + path, timeout=60,
                         headers={"X-Auth-Token": c["api_key"], "Accept": "application/json"}, **kw)
    if r.status_code == 401:
        raise ValueError("DocuSeal rechaza la API key")
    r.raise_for_status()
    return r.json()


def test_connection():
    if not configured():
        raise ValueError("faltan URL, API key o tu email")
    _api("GET", "/submissions", params={"limit": 1})
    return "DocuSeal responde."


def _local(url):
    """Las URLs de descarga llevan el host público (túnel); se descargan por la URL local configurada."""
    base, u = urlsplit(conf()["url"]), urlsplit(url)
    return urlunsplit((base.scheme, base.netloc, u.path, u.query, ""))


def ref(c):
    """Huella de lo que se autoriza: si cambia el alcance, las fechas o las condiciones, cambia la ref."""
    from .clients import CRITICAL
    blob = json.dumps([c.get("name")] + [c.get(k) for k in CRITICAL], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()[:8].upper()


def letter_filename(c):
    """Nombre del PDF a subir: DocuSeal nombra la plantilla con él, y la ref sirve para encontrarla."""
    name = unicodedata.normalize("NFKD", c["name"]).encode("ascii", "ignore").decode()
    name = re.sub(r"[^\w .\-]", "", name).strip()[:60] or "cliente"
    return f"Autorizacion - {name} - ref {ref(c)}.pdf"


def find_template(c):
    r = ref(c)
    res = _api("GET", "/templates", params={"q": f"ref {r}", "limit": 20})
    items = res.get("data") if isinstance(res, dict) else res
    ok = [t for t in items or [] if f"ref {r}".lower() in (t.get("name") or "").lower() and not t.get("archived_at")]
    if not ok:
        raise ValueError(f"no encuentro en DocuSeal la plantilla con «ref {r}». Descarga «Carta DocuSeal» del panel, "
                         "súbela en DocuSeal (Nueva plantilla → subir PDF) y vuelve a pulsar Enviar a firmar.")
    t = sorted(ok, key=lambda t: t.get("id") or 0)[-1]
    from . import authdoc
    roles = {s.get("name"): s.get("uuid") for s in t.get("submitters") or []}
    if not {authdoc.OWNER, authdoc.AUDITOR} <= set(roles):
        raise ValueError(f"en la plantilla los firmantes tienen que llamarse «{authdoc.OWNER}» (primero) y "
                         f"«{authdoc.AUDITOR}» (segundo); ahora son: {', '.join(roles) or 'ninguno'}")
    own = [f for f in t.get("fields") or [] if f.get("submitter_uuid") == roles[authdoc.OWNER]]
    aud = [f for f in t.get("fields") or [] if f.get("submitter_uuid") == roles[authdoc.AUDITOR]]
    missing = []
    if not any(f.get("type") == "signature" for f in own):
        missing.append(f"una firma de {authdoc.OWNER}")
    if not any(f.get("type") == "checkbox" for f in own):
        missing.append(f"una casilla de aceptación de {authdoc.OWNER}")
    if not any(f.get("type") == "signature" for f in aud):
        missing.append(f"una firma de {authdoc.AUDITOR}")
    if missing:
        raise ValueError("a la plantilla le falta " + ", ".join(missing) + ": añádelo en el editor de DocuSeal y guarda")
    return t


def accept_fields(t):
    """Nombres de las casillas del propietario: todas tienen que estar marcadas para que la firma valga."""
    from . import authdoc
    owner = next((s.get("uuid") for s in t.get("submitters") or [] if s.get("name") == authdoc.OWNER), None)
    return sorted(f.get("name") or "" for f in t.get("fields") or []
                  if f.get("submitter_uuid") == owner and f.get("type") == "checkbox")


def send(slug, email):
    from . import authdoc, clients
    if not configured():
        raise ValueError("configura DocuSeal en Ajustes primero")
    c = clients.load(slug)
    if not c:
        raise ValueError("cliente desconocido")
    email = (email or "").strip()
    if not EMAIL.match(email):
        raise ValueError("email del propietario no válido")
    tpl = find_template(c)
    owner = c["contact"].split("·")[0].strip()
    body = {
        "template_id": tpl["id"],
        "submitters": [
            {"role": authdoc.OWNER, "email": email, "name": owner},
            {"role": authdoc.AUDITOR, "email": conf()["auditor_email"], "name": authdoc.auditor_name()},
        ],
        "send_email": True, "order": "preserved",
        "message": {"subject": f"Autorización de pruebas de seguridad — {c['name']}",
                    "body": (f"Hola {owner},\n\nTe envío la autorización para las pruebas de seguridad de {c['name']}. "
                             "Revísala y, si estás de acuerdo, fírmala en este enlace:\n\n{{submitter.link}}\n\n"
                             "Gracias,\n" + authdoc.auditor_name())},
    }
    res = _api("POST", "/submissions", json=body)
    sub_id = res.get("id") if isinstance(res, dict) else (res[0].get("submission_id") if res else None)
    if not sub_id:
        raise ValueError("DocuSeal no devolvió el id del envío")
    c["signing"] = {"provider": "docuseal", "submission_id": sub_id, "email": email, "sent_at": now(), "status": "enviado",
                    "template_id": tpl["id"], "ref": ref(c), "accept_fields": accept_fields(tpl)}
    clients.write(slug, c)
    log(f"firma: {slug} enviado a firmar a {email} (DocuSeal #{sub_id})")
    return f"Enviado a {email}. Cuando firme, el panel descargará el documento firmado solo."


def check(slug):
    """Consulta el envío. Si está completo y es válido, guarda el PDF firmado + auditoría como autorización."""
    from . import authdoc, clients
    c = clients.load(slug)
    s = (c or {}).get("signing") or {}
    if s.get("provider") != "docuseal" or not s.get("submission_id"):
        raise ValueError("este cliente no tiene ningún envío a firmar")
    sub = _api("GET", f"/submissions/{int(s['submission_id'])}")
    subs = {x.get("role"): x for x in sub.get("submitters") or []}
    owner = subs.get(authdoc.OWNER) or {}
    if any(x.get("declined_at") or x.get("status") == "declined" for x in subs.values()):
        s["status"] = "rechazado"
    elif sub.get("status") == "completed" or (sub.get("completed_at") and all(x.get("completed_at") for x in subs.values())):
        if (owner.get("email") or "").lower() != s["email"].lower():
            raise ValueError("el firmante no coincide con el email al que se envió")
        vals = {v.get("field"): v.get("value") for v in owner.get("values") or []}
        need = s.get("accept_fields") or ["Acepto"]
        if not all(str(vals.get(n)).lower() in ("true", "1", "yes", "si", "sí", "checked") for n in need):
            raise ValueError("el propietario firmó sin marcar la aceptación")
        url = sub.get("combined_document_url") or ((sub.get("documents") or [{}])[0].get("url"))
        pdf = requests.get(_local(url), timeout=60).content
        audit = requests.get(_local(sub["audit_log_url"]), timeout=60).content if sub.get("audit_log_url") else b""
        if not pdf.startswith(b"%PDF-"):
            raise ValueError("el documento firmado descargado no es un PDF")
        d = pdir(slug)
        (d / clients.DOC).write_bytes(pdf)
        if audit.startswith(b"%PDF-"):
            (d / AUDIT).write_bytes(audit)
        c["doc"] = {"name": "Firmado con DocuSeal", "uploaded": now(), "bytes": len(pdf), "source": "docuseal",
                    "submission_id": s["submission_id"], "signer": owner.get("email"), "signed_at": owner.get("completed_at"),
                    "audit": audit.startswith(b"%PDF-")}
        s["status"] = "firmado"
        log(f"firma: {slug} firmado por {owner.get('email')} (DocuSeal #{s['submission_id']})")
    else:
        s["status"] = "abierto" if owner.get("opened_at") else "enviado"
    s["checked_at"] = now()
    c["signing"] = s
    clients.write(slug, c)
    return {"firmado": "Firmado: la autorización ya está vigente.", "rechazado": "El propietario ha rechazado la firma.",
            "abierto": "Lo ha abierto pero aún no ha firmado.", "enviado": "Enviado, todavía sin abrir."}[s["status"]]


def check_pending():
    """Para la ronda: comprueba los envíos pendientes sin tumbar nada si DocuSeal no responde."""
    from . import clients
    if not configured():
        return 0
    n = 0
    for c in clients.all_clients():
        if (c.get("signing") or {}).get("status") in ("enviado", "abierto"):
            try:
                check(c["slug"])
                n += 1
            except Exception as e:
                log(f"firma: no pude comprobar {c['slug']}: {e}")
    return n
