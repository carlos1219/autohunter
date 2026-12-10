"""Carta de autorización de pruebas de seguridad para un cliente propio (PDF con reportlab).

Con `tags=True` incluye las etiquetas de campo de DocuSeal ({{...}}) donde firma el propietario: email,
teléfono, aceptación expresa, firma y fecha (la fecha la pone DocuSeal al firmar). DocuSeal las convierte en
campos y las borra del documento final (`remove_tags`).
"""
import datetime as dt
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (HRFlowable, KeepTogether, ListFlowable, ListItem, Paragraph, SimpleDocTemplate,
                                Table, TableStyle)

OWNER, AUDITOR = "Propietario", "Auditor"
def _auditor():
    """Nombre y alias del auditor, de `auditor:` en config.yaml (los PDF y la firma los usan)."""
    try:
        from .core import cfg
        a = cfg().get("auditor") or {}
    except Exception:
        a = {}
    return (a.get("name") or "Auditor").strip(), (a.get("handle") or "@auditor").strip()


def auditor_name():
    return _auditor()[0]


def auditor_handle():
    return _auditor()[1]


def auditor_label():
    n, h = _auditor()
    return f"{n} ({h})" if h else n
NAVY, GREY, LINE = colors.HexColor("#2b3a4f"), colors.HexColor("#666666"), colors.HexColor("#cccccc")
MONTHS = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
          "noviembre", "diciembre"]
EXCLUDED = [
    "Denegación de servicio, pruebas de carga o flood volumétrico.",
    "Fuerza bruta real contra autenticación de producción.",
    "Creación de cuentas reales, alteración o borrado de datos de producción.",
    "Acceso a datos de usuarios reales más allá de lo imprescindible para evidenciar un hallazgo.",
    "Cambios en DNS, CDN, servidores o cuentas de terceros.",
    "Ingeniería social o envío de mensajes a usuarios reales.",
]


def _styles():
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["Normal"], fontName="Helvetica", fontSize=9.5, leading=13.5, spaceAfter=5)
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26,
                                alignment=TA_LEFT, spaceAfter=2),
        "meta": ParagraphStyle("m", parent=ss["Normal"], fontSize=9.5, textColor=GREY, spaceAfter=10),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=14, leading=18,
                             spaceBefore=12, spaceAfter=6),
        "body": body,
        "small": ParagraphStyle("s", parent=body, fontSize=8.5, leading=12, textColor=GREY),
        "cell": ParagraphStyle("c", parent=body, fontSize=9, leading=12, spaceAfter=0),
        "cellh": ParagraphStyle("ch", parent=body, fontSize=9, leading=12, spaceAfter=0, fontName="Helvetica-Bold",
                                textColor=colors.white),
        "tag": ParagraphStyle("tag", parent=body, fontSize=8, leading=10, spaceAfter=0, textColor=GREY),
    }


def _date(iso):
    return dt.date.fromisoformat(iso).strftime("%d/%m/%Y")


def _long_date(d):
    return f"{d.day} de {MONTHS[d.month - 1]} de {d.year}"


def _activities(mode, rps):
    acts = ["Reconocimiento pasivo: certificados, DNS, URLs históricas y fuentes públicas.",
            "Análisis estático de las apps móviles del alcance (sin instalarlas contra producción)."]
    if mode in ("ligero", "activo"):
        acts.append("Sondeo HTTP ligero (una petición por host) e inventario de tecnologías y versiones.")
    if mode == "activo":
        acts.append("Escaneo automatizado de vulnerabilidades web y de infraestructura en modos no destructivos, con un "
                    f"máximo de <b>{rps} peticiones por segundo</b> por herramienta.")
    acts.append("Verificación manual de cada hallazgo con el mínimo de peticiones necesario.")
    return acts


def build(client, out_path, tags=True, today=None, ref=None):
    """`client`: dict de client.json. Escribe el PDF en `out_path` y devuelve la ruta."""
    S = _styles()
    W = A4[0] - 4 * cm
    name, contact = escape(client["name"]), escape(client["contact"])
    owner = escape(client["contact"].split("·")[0].strip())
    today = today or dt.date.today()

    def table(rows, widths):
        data = [[Paragraph(str(x), S["cellh"]) for x in rows[0]]] + [[Paragraph(str(x), S["cell"]) for x in r] for r in rows[1:]]
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, LINE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f7f9")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        return t

    def bullets(items):
        return ListFlowable([ListItem(Paragraph(i, S["body"]), leftIndent=12) for i in items], bulletType="bullet",
                            start="•", leftIndent=14)

    def tag(s):
        return escape(s) if tags else ""

    email_cell = (f"Email: {tag('{{Email;type=text;role=' + OWNER + ';width=170;height=14}}') or '______________________'}"
                  f" · Teléfono: {tag('{{Telefono;type=text;role=' + OWNER + ';width=110;height=14}}') or '______________'}")
    st = [Paragraph(f"Autorización de pruebas de seguridad — {name}", S["title"]),
          Paragraph(f"Reglas de enganche · {_long_date(today)} · {auditor_handle()}" + (f" · ref. {escape(ref)}" if ref else ""), S["meta"]),
          HRFlowable(width="100%", color=LINE, thickness=0.6, spaceAfter=8)]
    st += [Paragraph("Objeto", S["h1"]), Paragraph(
        f"Este documento autoriza a {escape(auditor_name())} a realizar pruebas de seguridad sobre los sistemas de {name} "
        "listados en el apartado 3, de forma continua durante el periodo indicado. Parte de las pruebas se ejecutan de "
        "forma automatizada (reconocimiento, inventario y, si se autoriza, escaneo con límite de peticiones) y parte "
        "de forma manual.", S["body"])]
    st += [Paragraph("1. Partes", S["h1"]), table([
        ["Rol", "Datos"],
        ["Propietario (autoriza)", f"{contact}<br/>{email_cell}"],
        ["Auditor (ejecuta las pruebas)", escape(auditor_label())],
    ], [4.2 * cm, W - 4.2 * cm])]
    st += [Paragraph("2. Declaración de titularidad", S["h1"]), Paragraph(
        "El firmante declara que es titular de los sistemas del apartado 3, o que tiene autoridad suficiente sobre "
        "ellos, y que puede autorizar las pruebas descritas, incluido su posible efecto sobre los datos de usuarios "
        "alojados. Los servicios de terceros (CDN, nube, proveedores) se usan conforme a sus propias políticas; esta "
        "autorización no sustituye a la de esos proveedores.", S["body"])]
    rows = [["Activo"]] + [[escape(s)] for s in client.get("scope") or []]
    st += [Paragraph("3. Alcance autorizado", S["h1"]), table(rows, [W])]
    if client.get("out_of_scope"):
        st += [Paragraph("Fuera de alcance: " + escape(", ".join(client["out_of_scope"])) + ".", S["small"])]
    st += [Paragraph("Cualquier otro dominio o sistema queda fuera salvo ampliación por escrito.", S["small"])]
    st += [Paragraph("4. Actividades autorizadas", S["h1"]), bullets(_activities(client["mode"], client["max_rps"]))]
    st += [Paragraph("5. Excluido siempre (por política del auditor)", S["h1"]), bullets(EXCLUDED)]
    st += [Paragraph("6. Periodo y forma de ejecución", S["h1"]), table([
        ["Concepto", "Valor"],
        ["Vigencia", f"Del <b>{_date(client['valid_from'])}</b> al <b>{_date(client['valid_to'])}</b>, ambos incluidos"],
        ["Ejecución", "Rondas automáticas periódicas + pruebas manuales puntuales"],
        ["Límite de peticiones", f"{client['max_rps']} peticiones/s por herramienta"],
    ], [4.2 * cm, W - 4.2 * cm]), Paragraph(
        "Al vencer la fecha final, la automatización se detiene sola. Para continuar hace falta una nueva autorización.",
        S["small"])]
    if client.get("notes"):
        st += [Paragraph("Condiciones acordadas: " + escape(client["notes"]), S["small"])]
    st += [Paragraph("7. Parada y contacto", S["h1"]), Paragraph(
        "El propietario puede ordenar el cese inmediato de las pruebas por cualquier canal (teléfono, email o "
        "mensajería). El auditor detendrá toda actividad al recibir el aviso, y también por iniciativa propia ante "
        "cualquier indicio de degradación del servicio.", S["body"])]
    st += [Paragraph("8. Confidencialidad y datos", S["h1"]), bullets([
        "Los hallazgos y cualquier dato observado son confidenciales y solo se usan para esta auditoría.",
        "Los hallazgos se comunican únicamente al propietario, mediante informe.",
        "No se conservan datos personales de terceros más allá de lo necesario para evidenciar un hallazgo.",
    ])]
    accept = (tag("{{Acepto;type=checkbox;role=" + OWNER + "}}") + " " if tags else "[  ] ") + (
        "He leído este documento, declaro ser titular o tener autoridad sobre los sistemas del apartado 3 y autorizo "
        "las pruebas descritas en las condiciones indicadas.")
    sig = Table([
        [Paragraph(f"<b>Propietario</b><br/>{owner}", S["cell"]), Paragraph(f"<b>Auditor</b><br/>{escape(auditor_label())}", S["cell"])],
        [Paragraph(tag("{{Firma;type=signature;role=" + OWNER + ";width=200;height=60}}") or "<br/><br/>Firma: ________________", S["tag"]),
         Paragraph(tag("{{FirmaAuditor;type=signature;role=" + AUDITOR + ";width=200;height=60}}") or "<br/><br/>Firma: ________________", S["tag"])],
        [Paragraph("Fecha: " + (tag("{{Fecha;type=datenow;role=" + OWNER + "}}") or "____/____/________"), S["cell"]),
         Paragraph("Fecha: " + (tag("{{FechaAuditor;type=datenow;role=" + AUDITOR + "}}") or "____/____/________"), S["cell"])],
    ], colWidths=[W / 2, W / 2])
    sig.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 6)]))
    st += [KeepTogether([Paragraph("9. Aceptación y firmas", S["h1"]), Paragraph(accept, S["body"]), sig])]

    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 7.5)
        c.setFillColor(GREY)
        c.drawString(2 * cm, 1.2 * cm, f"Autorización de pruebas de seguridad — {client['name']} · confidencial")
        c.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"página {d.page}")
        c.restoreState()

    SimpleDocTemplate(str(out_path), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm,
                      bottomMargin=1.8 * cm, title=f"Autorización de pruebas de seguridad — {client['name']}",
                      author=auditor_handle()).build(st, onFirstPage=footer, onLaterPages=footer)
    return out_path
