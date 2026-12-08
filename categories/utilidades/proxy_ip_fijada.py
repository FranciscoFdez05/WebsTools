"""Proxy HTTP local que obliga a wget a conectar a una IP ya validada (proteccion SSRF).

wget resuelve el DNS por su cuenta y no permite indicarle la IP. Validar el host antes de
lanzarlo deja una ventana de DNS rebinding: un dominio con TTL 0 puede dar una IP publica al
validar y una de la red interna cuando wget conecta. Pasando wget por este proxy, la conexion
real la abre WebsTools hacia la IP validada, y solo para el host y puerto de la descarga.

Entiende las dos formas en que wget usa un proxy:

* ``CONNECT host:443`` para HTTPS: el TLS va de extremo a extremo entre wget y el servidor,
  asi que wget sigue verificando el certificado con el nombre real.
* ``GET http://host/ruta`` para HTTP: se reescribe a ``GET /ruta`` y se reenvia.

Es de un solo uso (un proxy por descarga) y escucha solo en 127.0.0.1 en un puerto libre.

Example:
    >>> with ProxyIpFijada("ejemplo.com", 443, "93.184.216.34") as proxy:
    ...     subprocess.run(["wget", "-e", f"https_proxy={proxy.url}", "https://ejemplo.com/"])
"""

import logging
import selectors
import socket
import socketserver
import threading
import urllib.parse

logger = logging.getLogger(__name__)

MAX_BYTES_CABECERA = 64 * 1024
TAMANO_BLOQUE_BYTES = 64 * 1024
RESPUESTA_PROHIBIDO = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
RESPUESTA_FALLO_CONEXION = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
RESPUESTA_TUNEL_ABIERTO = b"HTTP/1.1 200 Connection established\r\n\r\n"
# cabeceras de salto (hop-by-hop) que no deben llegar al servidor de destino
CABECERAS_DE_PROXY = (b"proxy-connection:", b"proxy-authorization:", b"connection:", b"keep-alive:")


class _ServidorProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, hostPermitido: str, puertoPermitido: int, ipFijada: str, timeout: float) -> None:
        self.hostPermitido = hostPermitido.lower().rstrip(".")
        self.puertoPermitido = puertoPermitido
        self.ipFijada = ipFijada
        self.timeoutSegundos = timeout
        super().__init__(("127.0.0.1", 0), _ManejadorProxy)


class _ManejadorProxy(socketserver.BaseRequestHandler):
    """Atiende una conexion de wget: valida el destino y hace de tunel hasta la IP fijada."""

    server: _ServidorProxy

    def handle(self) -> None:
        self.request.settimeout(self.server.timeoutSegundos)
        try:
            cabecera, resto = self._leerCabecera()
        except (OSError, ValueError):
            return
        lineas = cabecera.split(b"\r\n")
        partes = lineas[0].split(b" ")
        if len(partes) != 3:
            self._responder(RESPUESTA_PROHIBIDO)
            return
        metodo, destino, version = partes

        if metodo == b"CONNECT":
            host, _, puerto = destino.decode("latin-1").rpartition(":")
            if not self._destinoPermitido(host, puerto):
                self._responder(RESPUESTA_PROHIBIDO)
                return
            remoto = self._conectar()
            if remoto is None:
                return
            self._responder(RESPUESTA_TUNEL_ABIERTO)
            inicial = resto
        else:
            url = urllib.parse.urlsplit(destino.decode("latin-1"))
            puerto = str(url.port or 80)
            if url.scheme != "http" or not self._destinoPermitido(url.hostname or "", puerto):
                self._responder(RESPUESTA_PROHIBIDO)
                return
            remoto = self._conectar()
            if remoto is None:
                return
            ruta = (url.path or "/") + (f"?{url.query}" if url.query else "")
            inicial = _cabeceraDeOrigen(metodo, ruta.encode("latin-1"), version, lineas[1:]) + resto

        with remoto:
            if inicial:
                remoto.sendall(inicial)
            _hacerTunel(self.request, remoto, self.server.timeoutSegundos)

    def _leerCabecera(self) -> tuple[bytes, bytes]:
        datos = b""
        while b"\r\n\r\n" not in datos:
            bloque = self.request.recv(TAMANO_BLOQUE_BYTES)
            if not bloque:
                raise ValueError("conexion cerrada antes de la cabecera")
            datos += bloque
            if len(datos) > MAX_BYTES_CABECERA:
                raise ValueError("cabecera demasiado grande")
        cabecera, _, resto = datos.partition(b"\r\n\r\n")
        return cabecera, resto

    def _destinoPermitido(self, host: str, puerto: str) -> bool:
        permitido = host.lower().strip("[]").rstrip(".") == self.server.hostPermitido and puerto == str(self.server.puertoPermitido)
        if not permitido:
            logger.warning("Proxy de descarga: destino rechazado %s:%s", host, puerto)
        return permitido

    def _conectar(self) -> socket.socket | None:
        try:
            return socket.create_connection((self.server.ipFijada, self.server.puertoPermitido), timeout=self.server.timeoutSegundos)
        except OSError as error:
            logger.info("Proxy de descarga: no se pudo conectar a %s: %s", self.server.ipFijada, error)
            self._responder(RESPUESTA_FALLO_CONEXION)
            return None

    def _responder(self, respuesta: bytes) -> None:
        try:
            self.request.sendall(respuesta)
        except OSError:
            pass


def _cabeceraDeOrigen(metodo: bytes, ruta: bytes, version: bytes, cabeceras: list[bytes]) -> bytes:
    """Reescribe una peticion de proxy a forma de origen, sin cabeceras de salto.

    Args:
        metodo: Metodo HTTP.
        ruta: Ruta con consulta, ya sin esquema ni host.
        version: Version HTTP de la linea de peticion.
        cabeceras: Lineas de cabecera originales.

    Returns:
        Cabecera lista para enviar al servidor, con Connection: close.
    """
    limpias = [linea for linea in cabeceras if linea and not linea.lower().startswith(CABECERAS_DE_PROXY)]
    return b"\r\n".join([metodo + b" " + ruta + b" " + version, *limpias, b"Connection: close"]) + b"\r\n\r\n"


def _hacerTunel(cliente: socket.socket, remoto: socket.socket, timeout: float) -> None:
    """Copia bytes en ambos sentidos hasta que uno cierra o pasa el timeout sin actividad.

    Args:
        cliente: Conexion de wget.
        remoto: Conexion al servidor de destino.
        timeout: Segundos sin trafico tras los que se corta.
    """
    pares = {cliente: remoto, remoto: cliente}
    with selectors.DefaultSelector() as selector:
        for extremo in pares:
            selector.register(extremo, selectors.EVENT_READ)
        while True:
            eventos = selector.select(timeout)
            if not eventos:
                return
            for clave, _ in eventos:
                try:
                    datos = clave.fileobj.recv(TAMANO_BLOQUE_BYTES)
                    if not datos:
                        return
                    pares[clave.fileobj].sendall(datos)
                except OSError:
                    return


class ProxyIpFijada:
    """Proxy local de un solo uso que solo deja conectar a un host y puerto, y a una IP fija.

    Args:
        hostPermitido: Nombre del host de la descarga.
        puertoPermitido: Puerto de la URL (80/443 por defecto).
        ipFijada: IP ya validada a la que se conecta de verdad.
        timeout: Segundos maximos sin actividad en una conexion.
    """

    def __init__(self, hostPermitido: str, puertoPermitido: int, ipFijada: str, timeout: float = 15) -> None:
        self._servidor = _ServidorProxy(hostPermitido, puertoPermitido, ipFijada, timeout)
        self._hilo = threading.Thread(target=self._servidor.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        """URL del proxy para pasar a wget (http_proxy y https_proxy)."""
        host, puerto = self._servidor.server_address[:2]
        return f"http://{host}:{puerto}"

    def __enter__(self) -> "ProxyIpFijada":
        self._hilo.start()
        return self

    def __exit__(self, *excepcion) -> None:
        self._servidor.shutdown()
        self._servidor.server_close()
