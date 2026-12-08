"""Tests del proxy local que fija la IP de las descargas de wget (SEC-05, DNS rebinding)."""
import http.server
import socket
import threading
import urllib.request

import pytest

from categories.utilidades import logic
from categories.utilidades.proxy_ip_fijada import ProxyIpFijada

HOST_PERMITIDO = "ejemplo.invalid"


class _ManejadorEco(http.server.BaseHTTPRequestHandler):
    """Responde con la ruta y la cabecera Host recibidas."""

    def do_GET(self):
        cuerpo = f"{self.path}|{self.headers.get('Host')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def log_message(self, *argumentos):
        pass


@pytest.fixture
def servidorLocal():
    """Servidor HTTP en 127.0.0.1 en un puerto libre; devuelve el puerto."""
    servidor = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ManejadorEco)
    hilo = threading.Thread(target=servidor.serve_forever, daemon=True)
    hilo.start()
    yield servidor.server_address[1]
    servidor.shutdown()
    servidor.server_close()


def _abrirConProxy(proxyUrl: str, url: str) -> bytes:
    abridor = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxyUrl}))
    with abridor.open(url, timeout=5) as respuesta:
        return respuesta.read()


def _conectarAlProxy(proxy: ProxyIpFijada, linea: str) -> bytes:
    _, _, puerto = proxy.url.rpartition(":")
    with socket.create_connection(("127.0.0.1", int(puerto)), timeout=5) as conexion:
        conexion.sendall(f"{linea}\r\nHost: x\r\n\r\n".encode())
        return conexion.recv(4096)


def test_getHttpVaALaIpFijadaConElHostOriginal(servidorLocal):
    with ProxyIpFijada(HOST_PERMITIDO, servidorLocal, "127.0.0.1", timeout=5) as proxy:
        cuerpo = _abrirConProxy(proxy.url, f"http://{HOST_PERMITIDO}:{servidorLocal}/pagina?a=1")
    assert cuerpo.decode() == f"/pagina?a=1|{HOST_PERMITIDO}:{servidorLocal}"


def test_connectAbreUnTunelHastaLaIpFijada(servidorLocal):
    with ProxyIpFijada(HOST_PERMITIDO, servidorLocal, "127.0.0.1", timeout=5) as proxy:
        _, _, puerto = proxy.url.rpartition(":")
        with socket.create_connection(("127.0.0.1", int(puerto)), timeout=5) as conexion:
            conexion.sendall(f"CONNECT {HOST_PERMITIDO}:{servidorLocal} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert conexion.recv(4096).startswith(b"HTTP/1.1 200")
            conexion.sendall(f"GET /tunel HTTP/1.1\r\nHost: {HOST_PERMITIDO}\r\nConnection: close\r\n\r\n".encode())
            respuesta = b""
            while bloque := conexion.recv(4096):
                respuesta += bloque
    assert respuesta.endswith(f"/tunel|{HOST_PERMITIDO}".encode())


@pytest.mark.parametrize("linea", [
    "CONNECT otro.invalid:443 HTTP/1.1",
    f"CONNECT {HOST_PERMITIDO}:22 HTTP/1.1",
    "GET http://otro.invalid/ HTTP/1.1",
    f"GET https://{HOST_PERMITIDO}/ HTTP/1.1",
    "basura",
])
def test_destinosNoPermitidosReciben403(linea):
    with ProxyIpFijada(HOST_PERMITIDO, 443, "127.0.0.1", timeout=5) as proxy:
        assert _conectarAlProxy(proxy, linea).startswith(b"HTTP/1.1 403")


def test_descargarPaginaWebPasaWgetPorElProxy(monkeypatch):
    monkeypatch.setattr(logic, "_resolverIpSegura", lambda host: __import__("ipaddress").ip_address("93.184.216.34"))
    monkeypatch.setattr(logic.shutil, "which", lambda nombre: "/usr/bin/wget")
    monkeypatch.setenv("no_proxy", "*")
    capturado = {}

    def wgetFalso(comando, **claves):
        capturado["comando"] = comando
        capturado["entorno"] = claves.get("env", {})
        raise OSError("sin wget")

    monkeypatch.setattr(logic.subprocess, "run", wgetFalso)
    with pytest.raises(ValueError):
        logic.descargarPaginaWeb("https://ejemplo.com", "pagina")

    comando = capturado["comando"]
    assert any(opcion.startswith("https_proxy=http://127.0.0.1:") for opcion in comando)
    assert "--no-http-keep-alive" in comando
    assert "no_proxy" not in {clave.lower() for clave in capturado["entorno"]}
