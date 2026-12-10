"""Clientes propios: el escaneo depende de una autorización firmada y vigente, nunca de un clic."""
import base64, datetime as dt
import pytest

PDF = "data:application/pdf;base64," + base64.b64encode(b"%PDF-1.4\n%prueba\n").decode()
HOY = dt.date.today()


def _alta(**kw):
    from ah import clients
    d = {"name": kw.pop("name", "Taller Ruiz SL"), "contact": "Ana Ruiz · gerente",
         "scope": "*.tallerruiz.es\napp.tallerruiz.es 10.0.0.5 android:com.tallerruiz.app",
         "oos": "pagos.tallerruiz.es", "valid_from": (HOY - dt.timedelta(days=1)).isoformat(),
         "valid_to": (HOY + dt.timedelta(days=10)).isoformat(), "mode": "activo", "max_rps": 3, **kw}
    return clients.save(d)


def test_parse_targets_tipos_y_errores():
    from ah.clients import parse_targets
    t = parse_targets("*.x.es, https://app.x.es/login 1.2.3.4\nandroid:com.x.app "
                      "https://play.google.com/store/apps/details?id=com.x.otra")
    assert [(e["scope"], e["scope_type"]) for e in t] == [
        ("*.x.es", "wildcard"), ("app.x.es", "web-application"), ("1.2.3.4", "ip-address"),
        ("com.x.app", "mobile-application-android"), ("com.x.otra", "mobile-application-android")]
    with pytest.raises(ValueError):
        parse_targets("x.es; rm -rf /")
    with pytest.raises(ValueError):
        parse_targets("999.1.1.1")


def test_scope_del_cliente_respeta_oos():
    from ah.scope import Scope
    from ah.stages import load_program
    slug = _alta(name="Scope Test")
    sc = Scope(load_program(slug))
    assert sc.allows("www.tallerruiz.es") and sc.allows("app.tallerruiz.es")
    assert not sc.allows("pagos.tallerruiz.es") and not sc.allows("evil.com")
    assert "com.tallerruiz.app" in sc.android


def test_sin_documento_solo_pasivo_aunque_pida_activo():
    from ah import policy as pol
    slug = _alta(name="Sin Doc")
    P = pol.load(slug)
    assert P["source"] == "client" and P["mode"] == "activo"
    assert not pol.active_allowed(P) and not pol.probe_allowed(P)


def test_con_documento_y_fechas_vigentes_permite_lo_marcado():
    from ah import policy as pol
    s_act = _alta(name="Con Doc", doc_b64=PDF, doc_name="firma.pdf")
    assert pol.active_allowed(pol.load(s_act)) and pol.probe_allowed(pol.load(s_act))
    s_lig = _alta(name="Ligero", mode="ligero", doc_b64=PDF)
    assert not pol.active_allowed(pol.load(s_lig)) and pol.probe_allowed(pol.load(s_lig))
    s_pas = _alta(name="Pasivo", mode="pasivo", doc_b64=PDF)
    assert not pol.active_allowed(pol.load(s_pas)) and not pol.probe_allowed(pol.load(s_pas))


def test_fechas_vencidas_o_futuras_bloquean():
    from ah import policy as pol, clients
    viejo = _alta(name="Vencida", doc_b64=PDF, valid_from="2020-01-01", valid_to="2020-02-01")
    futuro = _alta(name="Futura", doc_b64=PDF, valid_from=(HOY + dt.timedelta(days=5)).isoformat(),
                   valid_to=(HOY + dt.timedelta(days=9)).isoformat())
    assert not pol.active_allowed(pol.load(viejo)) and not pol.probe_allowed(pol.load(viejo))
    assert not pol.active_allowed(pol.load(futuro))
    assert clients.status(clients.load(viejo), viejo) == "vencida"
    assert clients.status(clients.load(futuro), futuro) == "aún no vigente"


def test_vence_solo_sin_tocar_nada():
    from ah import clients
    slug = _alta(name="Caduca", doc_b64=PDF)
    c = clients.load(slug)
    assert clients.authorized(c, slug)
    assert not clients.authorized(c, slug, today=HOY + dt.timedelta(days=11))


def test_pausa_y_documento_borrado_bloquean():
    from ah import policy as pol, clients
    from ah.core import pdir
    slug = _alta(name="Pausable", doc_b64=PDF)
    P = pol.load(slug)
    assert not pol.active_allowed({**P, "paused": True})
    (pdir(slug) / clients.DOC).unlink()
    assert not pol.active_allowed(P)


def test_documento_tiene_que_ser_pdf_y_validaciones():
    with pytest.raises(ValueError):
        _alta(name="No PDF", doc_b64=base64.b64encode(b"MZ\x90\x00exe").decode())
    with pytest.raises(ValueError):
        _alta(name="Fechas", valid_from="2026-12-10", valid_to="2026-12-01")
    with pytest.raises(ValueError):
        _alta(name="Fecha mala", valid_from="10/12/2026")
    with pytest.raises(ValueError):
        _alta(name="", )


def test_rps_acotado_y_edicion_conserva_documento():
    from ah import clients, policy as pol
    slug = _alta(name="Edicion", doc_b64=PDF, max_rps=50)
    assert clients.load(slug)["max_rps"] == 5
    _alta(name="Edicion", max_rps=5, notes="solo cambian las notas")   # editar sin tocar condiciones
    c = clients.load(slug)
    assert c["doc"] and pol.active_allowed(pol.load(slug))


def test_cambiar_condiciones_invalida_la_firma():
    """Lo firmado tiene que coincidir con lo que se prueba: cambiar alcance, fechas o modo exige firmar otra vez."""
    from ah import clients, policy as pol
    from ah.core import pdir
    slug = _alta(name="Cambia", doc_b64=PDF, max_rps=2)
    assert pol.active_allowed(pol.load(slug))
    _alta(name="Cambia", max_rps=2, scope="*.tallerruiz.es otro-dominio.es")
    c = clients.load(slug)
    assert c["doc"] is None and not (pdir(slug) / clients.DOC).exists()
    assert not pol.active_allowed(pol.load(slug)) and not pol.probe_allowed(pol.load(slug))


def test_un_programa_ywh_no_se_hace_pasar_por_cliente():
    from ah import policy as pol
    assert not pol.active_allowed({"source": "client", "slug": "medexample", "mode": "activo"})
    assert not pol.active_allowed({"source": "client", "mode": "activo"})


def test_alta_inscribe_y_lista():
    from ah import clients
    from ah.core import db
    slug = _alta(name="Listado SA", doc_b64=PDF)
    assert db().execute("select enrolled from programs where slug=?", (slug,)).fetchone()[0] == 1
    c = next(x for x in clients.all_clients() if x["slug"] == slug)
    assert c["status"] == "en curso" and c["active_ok"] and c["probe_ok"]


def test_editar_conserva_el_paquete_android():
    """El formulario de edición devuelve `scope` tal cual: el paquete tiene que seguir siendo Android."""
    from ah import clients
    from ah.scope import Scope
    from ah.stages import load_program
    slug = _alta(name="Ida Vuelta")
    c = clients.load(slug)
    assert "android:com.tallerruiz.app" in c["scope"]
    _alta(name="Ida Vuelta", scope="\n".join(c["scope"]))
    sc = Scope(load_program(slug))
    assert "com.tallerruiz.app" in sc.android and not sc.allows("com.tallerruiz.app")
