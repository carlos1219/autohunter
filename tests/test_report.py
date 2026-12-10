"""Informe PDF de cliente: estructura de la plantilla, sin descartados, cambios entre informes y token."""
import base64, datetime as dt, io, json
import pytest

PDF = "data:application/pdf;base64," + base64.b64encode(b"%PDF-1.4\n%prueba\n").decode()
HOY = dt.date.today()
SECCIONES = ["Auditoría de seguridad —", "Resumen ejecutivo", "Alcance y metodología", "Límites respetados deliberadamente",
             "Tabla resumen de hallazgos", "Detalle — hallazgos de severidad alta", "Detalle — hallazgos medios y bajos",
             "Lo que está bien protegido", "Recomendaciones priorizadas", "Anexo técnico — mapa de endpoints / activos"]


def _texto(path):
    from pypdf import PdfReader
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(path.read_bytes())).pages)


def _cliente(name):
    from ah import clients
    from ah.core import add_finding, db
    from ah.findings import migrate, set_status
    slug = clients.save({"name": name, "contact": "Ana Ruiz · gerente", "scope": "*.ruiz.es app.ruiz.es",
                         "valid_from": (HOY - dt.timedelta(days=1)).isoformat(),
                         "valid_to": (HOY + dt.timedelta(days=10)).isoformat(), "mode": "activo", "max_rps": 2,
                         "doc_b64": PDF, "doc_name": "firmado.pdf"})
    con = migrate(db())
    for host, server in (("www.ruiz.es", "cloudflare"), ("app.ruiz.es", "nginx")):
        con.execute("insert or replace into assets(slug,url,host,status,title,server,tech,first_seen,last_seen) values(?,?,?,?,?,?,?,?,?)",
                    (slug, f"https://{host}", host, 200, "Inicio", server, json.dumps(["Nginx:1.18"]), "x", "x"))
    con.commit()
    add_finding(con, slug, "nuclei", "git-config", "high", "https://app.ruiz.es/.git/config",
                json.dumps({"name": "Git Config Exposure", "curl": "curl -X GET https://app.ruiz.es/.git/config"}))
    add_finding(con, slug, "kev-match", "CVE-2099-0001", "high", "https://www.ruiz.es", "{}")
    add_finding(con, slug, "nuclei", "falso-positivo-xyz", "high", "https://www.ruiz.es", "{}")
    add_finding(con, slug, "apk-secret", "AKIAEXAMPLESECRET1234", "medium", "app.apk :: res/x.xml",
                json.dumps({"kind": "aws", "match": "AKIAEXAMPLESECRET1234"}))
    ids = {r["rule"]: r["id"] for r in con.execute("select id,rule from findings where slug=?", (slug,))}
    set_status([ids["git-config"]], "verificado", "Comprobado con un GET: devuelve el fichero.")
    set_status([ids["falso-positivo-xyz"]], "descartado")
    return slug, con, ids


def test_estructura_y_sin_descartados():
    from ah import report
    slug, _, _ = _cliente("Informe Uno")
    pdf = report.build(slug)
    t = _texto(pdf)
    for s in SECCIONES:
        assert s in t, s
    assert "Informe Uno" in t and "@tu_alias" in t
    assert "falso-positivo-xyz" not in t                     # descartado: fuera del informe
    assert "Confirmado" in t and "Pendiente" in t            # git-config verificado; kev-match sin verificar
    assert "AKIAEXAMPLESECRET1234" not in t                  # secretos nunca en claro
    assert "Cloudflare" in t                                 # protección con evidencia (huella HTTP)
    assert "Comprobado con un GET" in t                      # nota de verificación manual como PoC
    assert "Cambios desde el informe anterior" not in t      # primer informe: sin comparación
    assert list((pdf.parent).glob("informe_*.json"))


def test_cambios_con_dos_instantaneas():
    from ah import report
    from ah.core import add_finding
    from ah.findings import set_status
    slug, con, ids = _cliente("Informe Dos")
    report.build(slug)
    set_status([ids["CVE-2099-0001"]], "descartado")         # deja de aparecer → "ya no presente"
    add_finding(con, slug, "takeover-dns", "cname", "high", "old.ruiz.es", "{}")
    pdf = report.build(slug)
    snaps = sorted(pdf.parent.glob("informe_*.json"))
    assert len(snaps) == 2
    d = report.diff(json.loads(snaps[0].read_text(encoding="utf-8")), json.loads(snaps[1].read_text(encoding="utf-8")))
    assert [f["target"] for f in d["new"]] == ["old.ruiz.es"]
    assert any("CVE-2099-0001" in f["key"] for f in d["gone"])
    assert any("git-config" in f["key"] for f in d["kept"])
    t = _texto(pdf)
    assert "Cambios desde el informe anterior" in t and "Corregidos o ya no presentes" in t and "old.ruiz.es" in t


def test_plantillas_por_regla_y_reserva():
    from ah.report import template
    assert "CISA KEV" in template("kev-match", "CVE-2024-1")[0]
    assert "Exposición de información" in template("nuclei", "git-config", "Git Config")[0]
    assert "CDN" in template("cdn-bypass", "x")[0]
    t, d, r = template("fuente-rara", "regla-rara")
    assert t == "regla-rara" and "fuente-rara" in d and r


def test_no_cliente_falla():
    from ah import report
    with pytest.raises(ValueError):
        report.collect("ywh-algo")


def test_endpoint_exige_token():
    import threading, http.client
    import dashboard
    srv = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), dashboard.H)
    port = srv.server_address[1]
    dashboard.LOCAL_HOSTS.update({f"127.0.0.1:{port}"})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    slug, _, _ = _cliente("Informe Tres")

    def get(path):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        return r.status, r.getheader("Content-Disposition") or "", r.read()
    try:
        assert get(f"/api/client-report/{slug}")[0] == 403
        assert get(f"/api/client-report/{slug}?t=falso")[0] == 403
        assert get(f"/api/client-report/no-existe?t={dashboard.TOKEN}")[0] == 404
        st, cd, body = get(f"/api/client-report/{slug}?t={dashboard.TOKEN}")
        assert st == 200 and body.startswith(b"%PDF") and "Informe%20Tres.pdf" in cd
    finally:
        srv.shutdown()
