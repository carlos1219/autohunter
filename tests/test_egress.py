"""Egress guard: arranca en puerto efímero, deja pasar lo que está en scope, bloquea lo de fuera y lo registra."""
import http.server, socket, threading
import requests


class _Scope:
    def allows(self, host):
        return host in ("127.0.0.1", "en-scope.test")


def _upstream():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def test_proxy_permite_bloquea_y_registra():
    from ah import egress
    up = _upstream()
    g = egress.Guard("cliente-egr", scope_for=lambda s: _Scope(), includes=lambda s: s == "cliente-egr")
    g.block_local = False                       # el servidor de prueba vive en 127.0.0.1
    g.start()
    try:
        assert g.port > 0
        px = {"http": g.url("cliente-egr", "httpx")}
        r = requests.get(f"http://127.0.0.1:{up.server_address[1]}/", proxies=px, timeout=10)
        assert r.status_code == 200 and r.text == "ok"
        r = requests.get("http://fuera.example/", proxies=px, timeout=10)
        assert r.status_code == 403 and "fuera de scope" in r.text
        r = requests.get("http://127.0.0.1:1/", proxies={"http": g.url("otro-prog", "nuclei")}, timeout=10)
        assert r.status_code == 403                                 # programa que no es de esta ronda
        with socket.create_connection(("127.0.0.1", g.port)) as c:  # sin credenciales: 407
            c.sendall(b"CONNECT en-scope.test:443 HTTP/1.1\r\n\r\n")
            assert b"407" in c.recv(200)
    finally:
        g.stop()
        up.shutdown()
    s = egress.summary("cliente-egr")
    assert s["connections"] == 2 and s["blocked"] == 1 and s["blocked_hosts"][0]["host"] == "fuera.example"
    assert s["recent"][-1]["tool"] == "httpx" and s["recent"][-1]["bytes_down"] > 0


def test_destino_local_siempre_bloqueado():
    from ah import egress
    g = egress.Guard("cliente-egr", scope_for=lambda s: _Scope(), includes=lambda s: True)
    why, _ = g.decide("cliente-egr", "127.0.0.1", 8765)
    assert why and "local" in why


def test_desactivado_por_defecto():
    from ah import egress
    assert egress.maybe_start("auto") is None and egress.args("x", "httpx") == []
