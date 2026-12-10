"""Análisis estático de APK: manifest y escaneo del código decompilado (sin jadx real)."""
from ah.mobile import manifest_issues, scan_tree

MANIFEST = """<manifest xmlns:android="x" package="com.acme.app">
 <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
  <activity android:name=".Main" android:exported="true"><intent-filter>
    <data android:scheme="acme" android:host="pay"/><data android:scheme="https" android:host="app.acme.com"/>
  </intent-filter></activity>
  <service android:name=".Sync" android:exported="true" android:permission="com.acme.PRIV"/>
  <receiver android:name=".Push" android:exported="true"/>
 </application></manifest>"""


def test_manifest():
    m = manifest_issues(MANIFEST)
    assert m["package"] == "com.acme.app" and m["debuggable"] and m["allowBackup"] and m["cleartext"]
    assert "activity:.Main" in m["exported_sin_permiso"] and "receiver:.Push" in m["exported_sin_permiso"]
    assert not any("Sync" in x for x in m["exported_sin_permiso"])        # protegido por permiso
    assert "acme://pay" in m["deeplinks"]


def test_scan_tree(tmp_path):
    app = tmp_path / "sources" / "com" / "acme"
    lib = tmp_path / "sources" / "okhttp3"
    app.mkdir(parents=True)
    lib.mkdir(parents=True)
    (app / "Api.java").write_text('String U="https://api.acme.com/v2/users"; String K="AKIAABCDEFGHIJKLMNOP";'
                                  'String fb="https://acme-prod.firebaseio.com"; String api_key = "abcdefghijklmnopqrstu";'
                                  'String t = "test_key_placeholder_000000";', encoding="utf-8")
    (lib / "Http.java").write_text('String X="https://square.github.io/okhttp/"; String K2="AKIAZZZZZZZZZZZZZZZZ";', encoding="utf-8")
    urls, secrets, fb, n = scan_tree(tmp_path)
    assert "https://api.acme.com/v2/users" in urls
    assert not any("square.github.io" in u for u in urls)                 # librería de terceros ignorada
    kinds = {s["kind"] for s in secrets}
    assert "aws-access-key" in kinds and "generic-secret" in kinds
    assert not any("ZZZZ" in s["match"] for s in secrets)
    assert fb == ["https://acme-prod.firebaseio.com"]


def test_code_scan(tmp_path):
    from ah.mobile import code_scan
    own = tmp_path / "sources" / "com" / "acme" / "app"
    lib = tmp_path / "sources" / "okhttp3"
    own.mkdir(parents=True)
    lib.mkdir(parents=True)
    (own / "Net.java").write_text(
        "class T implements X509TrustManager { public void checkServerTrusted(X509Certificate[] c, String a) {} }\n"
        "boolean verify(String h, SSLSession s) { return true; }\n"
        "web.addJavascriptInterface(new Bridge(), \"app\");\n"
        "db.rawQuery(\"SELECT * FROM u WHERE id=\" + id, null);\n"
        "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n", encoding="utf-8")
    (lib / "Ok.java").write_text("boolean verify(String h, SSLSession s) { return true; }", encoding="utf-8")
    hits = code_scan(tmp_path, "com.acme.app")
    rules = {h["rule"] for h in hits}
    assert {"tls-trust-all", "tls-hostname-any", "webview-js-interface", "sql-concat", "weak-cipher"} <= rules
    assert all(h["propio"] for h in hits) and not any("okhttp3" in h["file"] for h in hits)
    assert hits[0]["sev"] == "high"


def test_play_download_sin_credenciales_no_hace_nada(monkeypatch, tmp_path):
    from ah import mobile
    monkeypatch.setattr(mobile, "play_configured", lambda: False)
    assert mobile.play_download("x", ["com.acme.app"], tmp_path) == []


def test_play_download_valida_paquetes(monkeypatch, tmp_path):
    from ah import mobile, core
    llamadas = []
    monkeypatch.setattr(mobile, "play_configured", lambda: True)
    monkeypatch.setattr(mobile, "play_ini_path", lambda: "/home/u/.config/apkeep/apkeep.ini")
    monkeypatch.setattr(core, "wsl", lambda args, timeout=0: llamadas.append(args) or type("R", (), {"stdout": "", "stderr": ""})())
    mobile.play_download("x", ["com.acme.app", "bad pkg; rm -rf /", "../etc"], tmp_path, pause=0)
    assert len(llamadas) == 1 and "com.acme.app" in llamadas[0]
    # wsl() cita los argumentos: el ini tiene que ir con ruta absoluta, nunca con '~'
    ini = llamadas[0][llamadas[0].index("-i") + 1]
    assert ini == "/home/u/.config/apkeep/apkeep.ini" and "~" not in ini


def test_play_ini_path_resuelve_home(monkeypatch):
    from ah import mobile, core
    monkeypatch.setattr(mobile, "_play_ini_abs", None)
    monkeypatch.setattr(core, "wsl", lambda args, timeout=0: type("R", (), {"stdout": "/home/u\n", "stderr": ""})())
    assert mobile.play_ini_path() == "/home/u/.config/apkeep/apkeep.ini"


def test_play_download_fallo_reintenta_al_dia_siguiente(monkeypatch, tmp_path):
    import time
    from ah import mobile, core
    monkeypatch.setattr(mobile, "play_configured", lambda: True)
    monkeypatch.setattr(mobile, "play_ini_path", lambda: "/home/u/.config/apkeep/apkeep.ini")
    llamadas = []
    monkeypatch.setattr(core, "wsl", lambda args, timeout=0: llamadas.append(args) or type("R", (), {"stdout": "", "stderr": "err"})())
    assert mobile.play_download("x", ["com.acme.retry"], tmp_path, pause=0) == []
    last = core.kv_get(core.db(), "play_dl:x:com.acme.retry")
    assert time.time() - last >= 5 * 86400        # fallo: no bloquea una semana entera
    mobile.play_download("x", ["com.acme.retry"], tmp_path, pause=0)
    assert len(llamadas) == 1                      # pero tampoco reintenta en la misma ronda


def test_jadx_args_configurables_y_heap_valido(monkeypatch):
    from ah import mobile
    monkeypatch.setattr(mobile, "cfg", lambda: {"mobile": {"jadx_threads": 3, "jadx_heap": "2g"}})
    a = mobile.jadx_args("j.jar", "x.apk", "out", full=True)
    assert "-Xmx2g" in a and a[a.index("-j") + 1] == "3" and "--no-src" not in a
    monkeypatch.setattr(mobile, "cfg", lambda: {"mobile": {"jadx_heap": "3g; calc.exe"}})
    a = mobile.jadx_args("j.jar", "x.apk", "out", full=False)
    assert "-Xmx3g" in a and "--no-src" in a and not any("calc" in x for x in a)


def test_jadx_prioridad_baja():
    import subprocess
    from ah import mobile
    assert mobile.LOW_PRIORITY == getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)


def test_cola_movil_bounty_primero_tope_y_paralelo(monkeypatch, tmp_path):
    import threading, time
    from ah import mobile, stages
    progs = {"poco": {"bounty_reward_max": 100, "scopes": [{"scope": "com.poco.app", "scope_type": "mobile-application-android"}]},
             "mucho": {"bounty_reward_max": 5000, "scopes": [{"scope": "com.mucho.app", "scope_type": "mobile-application-android"}]},
             "web": {"bounty_reward_max": 9000, "scopes": [{"scope": "*.web.com", "scope_type": "wildcard"}]}}
    monkeypatch.setattr(stages, "load_program", lambda s: {"slug": s, "out_of_scope": [], **progs[s]})
    monkeypatch.setattr(mobile, "cfg", lambda: {"mobile": {}})
    monkeypatch.setattr(mobile, "play_download", lambda *a, **k: [])
    monkeypatch.setattr(mobile, "pending", lambda s: [tmp_path / f"{s}{i}.apk" for i in range(3)])
    monkeypatch.setattr(mobile, "wait_for_ram", lambda need, **k: True)   # sin depender de la RAM real
    activos, pico, orden = [0], [0], []
    lock = threading.Lock()

    def fake(slug, files):
        with lock:
            activos[0] += 1
            pico[0] = max(pico[0], activos[0])
            orden.append(files[0].name)
        time.sleep(0.05)
        with lock:
            activos[0] -= 1
    monkeypatch.setattr(mobile, "analyze", fake)
    hechos = mobile.queue(["poco", "mucho", "web"])
    assert len(hechos) == 4                                  # tope por defecto: 4 apps por ronda
    assert pico[0] <= 2                                      # 2 en paralelo por defecto
    assert sorted(orden)[:3] == ["mucho0.apk", "mucho1.apk", "mucho2.apk"] and "poco0.apk" in orden
    assert mobile.queue(["poco"], max_apps=0) == []


def test_wait_for_ram_espera_y_se_rinde(monkeypatch):
    from ah import mobile
    libres = iter([1.0, 2.0, 5.0])
    monkeypatch.setattr(mobile, "free_ram_gb", lambda: next(libres))
    esperas = []
    assert mobile.wait_for_ram(4, step=30, sleep=esperas.append) is True and esperas == [30, 30]
    monkeypatch.setattr(mobile, "free_ram_gb", lambda: 1.0)
    assert mobile.wait_for_ram(4, max_wait=60, step=30, sleep=lambda s: None) is False
    monkeypatch.setattr(mobile, "free_ram_gb", lambda: None)      # sin dato: no bloquea
    assert mobile.wait_for_ram(4, sleep=lambda s: None) is True


def test_cola_movil_reserva_ram_del_jadx_en_marcha(monkeypatch, tmp_path):
    import threading
    from ah import mobile, stages
    monkeypatch.setattr(stages, "load_program", lambda s: {"slug": s, "out_of_scope": [], "bounty_reward_max": 1,
                        "scopes": [{"scope": "com.a.app", "scope_type": "mobile-application-android"}]})
    monkeypatch.setattr(mobile, "cfg", lambda: {"mobile": {"jadx_heap": "3g"}})
    monkeypatch.setattr(mobile, "play_download", lambda *a, **k: [])
    monkeypatch.setattr(mobile, "pending", lambda s: [tmp_path / "a.apk", tmp_path / "b.apk"])
    pedidos, dentro = [], threading.Event()

    def fake_wait(need, **k):
        pedidos.append(need)
        return len(pedidos) == 1            # el 2º no tiene RAM: se aplaza
    monkeypatch.setattr(mobile, "wait_for_ram", fake_wait)
    monkeypatch.setattr(mobile, "analyze", lambda slug, files: dentro.wait(1))
    hechos = mobile.queue(["p"])
    dentro.set()
    assert pedidos[0] == 4 and len(hechos) == 1
    assert pedidos[1] in (4, 7)             # 7 si el 1º seguía en marcha (3 GB reservados + 3 + 1)


def test_worth_reporting_quita_ruido_de_librerias():
    from ah.mobile import worth_reporting
    hits = [{"rule": "log-secret", "sev": "low", "propio": False},      # ruido (Postal Demo: 17 así)
            {"rule": "weak-hash", "sev": "low", "propio": False},       # ruido
            {"rule": "weak-hash", "sev": "low", "propio": True},        # propio: se queda
            {"rule": "tls-trust-all", "sev": "high", "propio": False},  # grave aunque sea ofuscado: se queda
            {"rule": "sql-concat", "sev": "medium", "propio": False}]
    assert [h["rule"] for h in worth_reporting(hits)] == ["weak-hash", "tls-trust-all", "sql-concat"]
