"""Carta de autorización y firma con DocuSeal (API simulada: nunca se habla con un DocuSeal real)."""
import datetime as dt
import pytest

HOY = dt.date.today()
PDF = b"%PDF-1.4\n%firmado\n"


def _cliente(name="Firma SL"):
    from ah import clients
    return clients.save({"name": name, "contact": "Ana Prueba · propietario", "scope": "*.firma.test",
                         "valid_from": HOY.isoformat(), "valid_to": (HOY + dt.timedelta(days=90)).isoformat(),
                         "mode": "activo", "max_rps": 2})


def test_carta_con_y_sin_etiquetas(tmp_path, monkeypatch):
    from reportlab import rl_config
    from ah import authdoc, clients
    monkeypatch.setattr(rl_config, "pageCompression", 0)      # texto legible en el PDF para comprobarlo
    c = clients.load(_cliente())
    con = (tmp_path / "con.pdf").read_bytes() if authdoc.build(c, tmp_path / "con.pdf", tags=True) else b""
    sin = (tmp_path / "sin.pdf").read_bytes() if authdoc.build(c, tmp_path / "sin.pdf", tags=False) else b""
    assert con.startswith(b"%PDF-") and sin.startswith(b"%PDF-")
    tc, ts = con, sin
    for tag in (b"type=signature;role=Propietario", b"type=checkbox;role=Propietario", b"type=datenow",
                b"role=Auditor"):
        assert tag in tc and tag not in ts


class FakeDS:
    def __init__(self):
        self.calls, self.sub = [], {"id": 77, "status": "pending", "submitters": [
            {"role": "Propietario", "email": "owner@firma.test", "values": []}, {"role": "Auditor", "email": "c@x.test"}]}

    uploaded = True            # simula que el operador subió la carta y colocó los campos en DocuSeal
    fields = (("Firma", "signature", "o"), ("Acepto", "checkbox", "o"), ("Fecha", "date", "o"),
              ("FirmaAuditor", "signature", "a"))
    roles = ("Propietario", "Auditor")

    def api(self, method, path, **kw):
        self.calls.append((method, path, kw))
        if path == "/templates":
            q = kw["params"]["q"]
            return {"data": [{"id": 5, "name": f"Autorizacion - X - {q}", "archived_at": None,
                              "fields": [{"name": n, "type": ty, "submitter_uuid": who} for n, ty, who in self.fields],
                              "submitters": [{"name": r, "uuid": "oa"[i]} for i, r in enumerate(self.roles)]}]
                    if self.uploaded else []}
        if path == "/submissions" and method == "POST":
            return [{"submission_id": 77, "role": "Propietario"}, {"submission_id": 77, "role": "Auditor"}]
        return self.sub


@pytest.fixture
def ds(monkeypatch):
    from ah import signing
    f = FakeDS()
    monkeypatch.setattr(signing, "conf", lambda: {"url": "http://127.0.0.1:3000", "api_key": "k" * 20,
                                                  "auditor_email": "c@x.test"})
    monkeypatch.setattr(signing, "_api", f.api)
    return f


def test_enviar_a_firmar(ds):
    from ah import signing, clients
    slug = _cliente("Envio SL")
    with pytest.raises(ValueError):
        signing.send(slug, "no-es-un-email")
    msg = signing.send(slug, "owner@firma.test")
    method, path, kw = ds.calls[-1]
    body = kw["json"]
    assert path == "/submissions" and body["template_id"] == 5 and body["send_email"] and body["order"] == "preserved"
    assert [s["role"] for s in body["submitters"]] == ["Propietario", "Auditor"]
    assert "{{submitter.link}}" in body["message"]["body"] and "owner@firma.test" in msg
    sg = clients.load(slug)["signing"]
    assert sg["submission_id"] == 77 and sg["ref"] == signing.ref(clients.load(slug))
    q = next(kw["params"]["q"] for m, p, kw in ds.calls if p == "/templates")
    assert q == "ref " + signing.ref(clients.load(slug))           # busca la plantilla de ESTAS condiciones


def test_sin_plantilla_o_sin_campos_no_envia(ds):
    from ah import signing
    slug = _cliente("Sin Plantilla SL")
    ds.uploaded = False
    with pytest.raises(ValueError, match="Carta DocuSeal"):
        signing.send(slug, "owner@firma.test")
    ds.uploaded, ds.fields = True, (("Email", "text", "o"),)     # subida sin colocar firma ni casilla
    with pytest.raises(ValueError, match="firma de Propietario.*casilla"):
        signing.send(slug, "owner@firma.test")
    ds.fields, ds.roles = FakeDS.fields, ("Primera Parte", "Segunda Parte")   # firmantes sin renombrar
    with pytest.raises(ValueError, match="Propietario"):
        signing.send(slug, "owner@firma.test")
    assert not any(p == "/submissions" and m == "POST" for m, p, kw in ds.calls)


def test_ref_cambia_con_las_condiciones():
    from ah import signing, clients
    slug = _cliente("Ref SL")
    c = clients.load(slug)
    r = signing.ref(c)
    assert signing.ref({**c, "notes": "otra nota"}) == r
    assert signing.ref({**c, "max_rps": 5}) != r and signing.ref({**c, "valid_to": "2099-01-01"}) != r
    fn = signing.letter_filename(c)
    assert fn.endswith(f"ref {r}.pdf") and fn.isascii()


def test_firma_completa_activa_la_autorizacion(ds, monkeypatch):
    from ah import signing, clients, policy as pol
    slug = _cliente("Completa SL")
    signing.send(slug, "owner@firma.test")
    assert not pol.active_allowed(pol.load(slug))
    assert signing.check(slug).startswith("Enviado")
    ds.sub = {"id": 77, "status": "completed", "completed_at": "x", "combined_document_url": "https://tunel.example/f/1",
              "audit_log_url": "https://tunel.example/f/2", "submitters": [
                  {"role": "Propietario", "email": "owner@firma.test", "completed_at": "2026-11-27T12:00:00Z",
                   "values": [{"field": "Acepto", "value": True}]},
                  {"role": "Auditor", "email": "c@x.test", "completed_at": "2026-11-27T12:05:00Z"}]}
    pedidas = []
    monkeypatch.setattr(signing.requests, "get", lambda url, **k: pedidas.append(url) or type("R", (), {"content": PDF})())
    assert signing.check(slug).startswith("Firmado")
    assert all(u.startswith("http://127.0.0.1:3000/") for u in pedidas)       # se descarga por la URL local
    c = clients.load(slug)
    assert c["doc"]["source"] == "docuseal" and c["doc"]["signer"] == "owner@firma.test"
    assert pol.active_allowed(pol.load(slug))


def test_firma_sin_aceptar_o_de_otro_email_no_vale(ds, monkeypatch):
    from ah import signing, policy as pol
    slug = _cliente("Dudosa SL")
    signing.send(slug, "owner@firma.test")
    monkeypatch.setattr(signing.requests, "get", lambda url, **k: type("R", (), {"content": PDF})())
    base = {"id": 77, "status": "completed", "combined_document_url": "http://h/f", "audit_log_url": None}
    ds.sub = {**base, "submitters": [{"role": "Propietario", "email": "otro@evil.test", "completed_at": "x",
                                      "values": [{"field": "Acepto", "value": True}]}]}
    with pytest.raises(ValueError):
        signing.check(slug)
    ds.sub = {**base, "submitters": [{"role": "Propietario", "email": "owner@firma.test", "completed_at": "x",
                                      "values": [{"field": "Acepto", "value": False}]}]}
    with pytest.raises(ValueError):
        signing.check(slug)
    assert not pol.active_allowed(pol.load(slug))


def test_rechazo(ds):
    from ah import signing, clients
    slug = _cliente("Rechaza SL")
    signing.send(slug, "owner@firma.test")
    ds.sub = {"id": 77, "status": "declined", "submitters": [{"role": "Propietario", "email": "owner@firma.test",
                                                               "declined_at": "x"}]}
    assert "rechazado" in signing.check(slug)
    assert clients.load(slug)["signing"]["status"] == "rechazado" and not clients.load(slug)["doc"]


def test_ajustes_validados():
    from ah import signing
    with pytest.raises(ValueError):
        signing.save_settings("javascript:alert(1)", "k" * 20, "c@x.test")
    with pytest.raises(ValueError):
        signing.save_settings("http://127.0.0.1:3000", "clave con espacios", "c@x.test")
    assert "guardado" in signing.save_settings("http://127.0.0.1:3000", "abcdefghijklmnop", "c@x.test")
    st = signing.status()
    assert st["configured"] and st["key_hint"] == "…mnop" and "abcdefghij" not in str(st)
