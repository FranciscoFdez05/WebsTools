"""Analisis de capturas de red (pcap y pcapng) sin tshark ni bibliotecas externas.

Resume lo que se suele buscar al abrir una captura: quien habla con quien, que nombres se han
resuelto, a que servidores TLS se ha ido (SNI), que se ha pedido por HTTP y que credenciales han
viajado sin cifrar. Avisa ademas de barridos de puertos y de IPs anunciadas por varias MAC.

Corre en el proceso aislado de ``sandbox.py``: una captura la puede haber preparado cualquiera.
Los paquetes truncados o mal formados se cuentan y se saltan.
"""

import base64
import binascii
import collections
import datetime
import ipaddress
import re
import struct
from collections.abc import Iterator
from typing import NamedTuple

MAX_PAQUETES = 1_000_000
# lo que se guarda del principio de cada sentido de una conexion para buscar peticiones
MAX_BYTES_FLUJO = 16 * 1024
MAX_FLUJOS = 20_000
MAX_FILAS = 50
MAX_FILAS_CREDENCIALES = 100
# puertos distintos con SYN de un origen a un destino a partir de los que se avisa de un barrido
PUERTOS_PARA_BARRIDO = 100
# ningun paquete real se acerca: un tamano mayor es una cabecera corrupta
MAX_BYTES_PAQUETE = 1024 * 1024

ENLACE_NULL, ENLACE_ETHERNET, ENLACE_LOOP, ENLACE_SLL, ENLACE_SLL2 = 0, 1, 108, 113, 276
ENLACES_IP = frozenset({12, 14, 101, 228, 229})
ETHER_IPV4, ETHER_ARP, ETHER_IPV6 = 0x0800, 0x0806, 0x86DD
ETHER_VLAN = frozenset({0x8100, 0x88A8, 0x9100})
PROTOCOLOS_IP = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
CABECERAS_IPV6 = frozenset({0, 43, 60})
PUERTOS_DNS = frozenset({53, 5353, 5355})
PUERTOS_SIN_CIFRAR = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 512: "rexec", 513: "rlogin", 514: "rsh"}
TIPOS_DNS = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

_MAGIAS_PCAP = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_MAGIA_PCAPNG = b"\x0a\x0d\x0d\x0a"
_PETICION_HTTP = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S{1,2000}) HTTP/1\.[01]\r\n")
_CAMPO_CONTRASENA = re.compile(rb"(?:^|[&?])((?:pass|passwd|password|pwd|contrasena|clave)[a-z_]{0,20})=([^&\s]{1,200})", re.IGNORECASE)
_CAMPO_USUARIO = re.compile(rb"(?:^|[&?])((?:user|usuario|login|email|log|uname)[a-z_]{0,20})=([^&\s]{1,200})", re.IGNORECASE)
_LOGIN_IMAP = re.compile(rb'^\S{1,40} LOGIN "?([^"\s]{1,200})"? "?([^"\r\n]{1,200}?)"?\r?$', re.IGNORECASE | re.MULTILINE)
_ORDEN_USUARIO = re.compile(rb"^USER ([^\r\n]{1,200})", re.IGNORECASE | re.MULTILINE)
_ORDEN_CONTRASENA = re.compile(rb"^PASS ([^\r\n]{1,200})", re.IGNORECASE | re.MULTILINE)
_AUTENTICACION_PLAIN = re.compile(rb"^AUTH PLAIN ([A-Za-z0-9+/=]{4,400})\r?$", re.IGNORECASE | re.MULTILINE)


class Paquete(NamedTuple):
    """Un paquete de la captura, con su tipo de enlace."""

    segundos: float
    enlace: int
    longitud: int
    datos: bytes


class _Flujo:
    """Principio de un sentido de una conexion TCP, reensamblado en orden de llegada."""

    __slots__ = ("datos", "siguiente")

    def __init__(self, secuencia: int) -> None:
        self.datos = bytearray()
        self.siguiente = secuencia

    def anadir(self, secuencia: int, contenido: bytes) -> None:
        # solo lo que continua: retransmisiones y huecos se ignoran
        if secuencia == self.siguiente and len(self.datos) < MAX_BYTES_FLUJO:
            self.datos += contenido[:MAX_BYTES_FLUJO - len(self.datos)]
            self.siguiente = (secuencia + len(contenido)) & 0xFFFFFFFF


# --- Lectura del contenedor ----------------------------------------------------------------------


def _leerPcap(datos: bytes) -> Iterator[Paquete]:
    orden, divisor = _MAGIAS_PCAP[datos[:4]]
    if len(datos) < 24:
        raise ValueError("La captura esta truncada: falta la cabecera")
    # los 4 bits altos del tipo de enlace llevan informacion del FCS
    enlace = struct.unpack_from(orden + "I", datos, 20)[0] & 0x0FFFFFFF
    cabecera = struct.Struct(orden + "IIII")
    posicion = 24
    while posicion + 16 <= len(datos):
        segundos, fraccion, capturados, longitud = cabecera.unpack_from(datos, posicion)
        posicion += 16
        if capturados > MAX_BYTES_PAQUETE:
            return
        yield Paquete(segundos + fraccion / divisor, enlace, longitud, datos[posicion:posicion + capturados])
        posicion += capturados


def _resolucionPcapng(opciones: bytes, orden: str) -> float:
    """Segundos por unidad de tiempo de una interfaz (opcion if_tsresol; microsegundos si falta)."""
    posicion = 0
    while posicion + 4 <= len(opciones):
        codigo, longitud = struct.unpack_from(orden + "HH", opciones, posicion)
        if codigo == 0:
            break
        if codigo == 9 and longitud >= 1 and posicion + 4 < len(opciones):
            valor = opciones[posicion + 4]
            return 2.0 ** -(valor & 0x7F) if valor & 0x80 else 10.0 ** -valor
        posicion += 4 + (longitud + 3) // 4 * 4
    return 1e-6


def _leerPcapng(datos: bytes) -> Iterator[Paquete]:
    orden = "<"
    interfaces: list[tuple[int, float]] = []
    posicion = 0
    while posicion + 12 <= len(datos):
        if datos[posicion:posicion + 4] == _MAGIA_PCAPNG:
            # cada seccion declara su orden de bytes y empieza con su propia lista de interfaces
            orden = "<" if datos[posicion + 8:posicion + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        tipo, longitud = struct.unpack_from(orden + "II", datos, posicion)
        if longitud < 12 or longitud % 4 or posicion + longitud > len(datos):
            return
        cuerpo = datos[posicion + 8:posicion + longitud - 4]
        posicion += longitud
        if tipo == 1 and len(cuerpo) >= 8:
            interfaces.append((struct.unpack_from(orden + "H", cuerpo)[0], _resolucionPcapng(cuerpo[8:], orden)))
        elif tipo == 6 and len(cuerpo) >= 20:
            interfaz, alto, bajo, capturados, original = struct.unpack_from(orden + "IIIII", cuerpo)
            if interfaz < len(interfaces):
                enlace, resolucion = interfaces[interfaz]
                yield Paquete(((alto << 32) | bajo) * resolucion, enlace, original, cuerpo[20:20 + capturados])
        elif tipo == 3 and len(cuerpo) >= 4 and interfaces:
            original = struct.unpack_from(orden + "I", cuerpo)[0]
            yield Paquete(0.0, interfaces[0][0], original, cuerpo[4:4 + original])


# --- Decodificacion ------------------------------------------------------------------------------


def _capaRed(paquete: Paquete) -> tuple[int, bytes]:
    """Tipo EtherType y contenido de la capa de red, o (0, b"") si no se reconoce."""
    datos, enlace = paquete.datos, paquete.enlace
    if enlace == ENLACE_ETHERNET:
        tipo, posicion = int.from_bytes(datos[12:14], "big"), 14
        while tipo in ETHER_VLAN and posicion + 4 <= len(datos):
            tipo, posicion = int.from_bytes(datos[posicion + 2:posicion + 4], "big"), posicion + 4
        return tipo, datos[posicion:]
    if enlace == ENLACE_SLL:
        return int.from_bytes(datos[14:16], "big"), datos[16:]
    if enlace == ENLACE_SLL2:
        return int.from_bytes(datos[:2], "big"), datos[20:]
    if enlace in (ENLACE_NULL, ENLACE_LOOP):
        datos = datos[4:]
    elif enlace not in ENLACES_IP:
        return 0, b""
    version = datos[0] >> 4 if datos else 0
    return {4: ETHER_IPV4, 6: ETHER_IPV6}.get(version, 0), datos


def _capaTransporte(tipo: int, datos: bytes) -> tuple[bytes, bytes, int, bytes] | None:
    """Origen, destino, protocolo y contenido de un paquete IP; None si esta truncado.

    De un paquete fragmentado solo el primer trozo lleva los puertos: los demas salen vacios.
    """
    if tipo == ETHER_IPV4:
        cabecera = (datos[0] & 0x0F) * 4 if datos else 0
        if cabecera < 20 or len(datos) < cabecera:
            return None
        fragmento = int.from_bytes(datos[6:8], "big") & 0x1FFF
        # el relleno de Ethernet no forma parte del paquete. Total 0: segmentacion en la tarjeta
        total = int.from_bytes(datos[2:4], "big") or len(datos)
        return datos[12:16], datos[16:20], datos[9], b"" if fragmento else datos[cabecera:total]
    if len(datos) < 40:
        return None
    protocolo, posicion = datos[6], 40
    final = 40 + (int.from_bytes(datos[4:6], "big") or len(datos))
    while protocolo in CABECERAS_IPV6 and posicion + 8 <= len(datos):
        protocolo, posicion = datos[posicion], posicion + (datos[posicion + 1] + 1) * 8
    if protocolo == 44 and posicion + 8 <= len(datos):
        fragmento = int.from_bytes(datos[posicion + 2:posicion + 4], "big") >> 3
        protocolo, posicion = datos[posicion], len(datos) if fragmento else posicion + 8
    return datos[8:24], datos[24:40], protocolo, datos[posicion:final]


def _texto(valor: bytes) -> str:
    return "".join(caracter if caracter.isprintable() else "." for caracter in valor.decode("utf-8", errors="replace"))


def _nombreDns(datos: bytes, posicion: int) -> tuple[str, int]:
    """Nombre de una pregunta DNS. Las preguntas no llevan punteros de compresion."""
    etiquetas = []
    while posicion < len(datos) and datos[posicion]:
        longitud = datos[posicion]
        if longitud > 63 or len(etiquetas) > 127:
            raise ValueError("nombre DNS no valido")
        etiquetas.append(_texto(datos[posicion + 1:posicion + 1 + longitud]))
        posicion += 1 + longitud
    return ".".join(etiquetas), posicion + 1


def _preguntaDns(datos: bytes) -> tuple[str, str] | None:
    """Nombre y tipo de una consulta DNS, o None si es una respuesta u otra cosa."""
    if len(datos) < 17 or datos[2] & 0xF8 or int.from_bytes(datos[4:6], "big") == 0:
        return None
    try:
        nombre, posicion = _nombreDns(datos, 12)
    except ValueError:
        return None
    if not nombre or posicion + 2 > len(datos):
        return None
    tipo = int.from_bytes(datos[posicion:posicion + 2], "big")
    return nombre.lower(), TIPOS_DNS.get(tipo, str(tipo))


def extraerSni(datos: bytes) -> str | None:
    """Nombre de servidor (SNI) de un ClientHello de TLS.

    Args:
        datos: Principio de lo que envia el cliente, desde la cabecera del registro TLS.

    Returns:
        El nombre, o None si no es un ClientHello o no lo lleva.
    """
    if len(datos) < 44 or datos[0] != 22 or datos[1] != 3 or datos[5] != 1:
        return None
    posicion = 43
    posicion += 1 + datos[posicion]
    posicion += 2 + int.from_bytes(datos[posicion:posicion + 2], "big")
    if posicion >= len(datos):
        return None
    posicion += 1 + datos[posicion]
    final = min(posicion + 2 + int.from_bytes(datos[posicion:posicion + 2], "big"), len(datos))
    posicion += 2
    while posicion + 4 <= final:
        tipo, longitud = int.from_bytes(datos[posicion:posicion + 2], "big"), int.from_bytes(datos[posicion + 2:posicion + 4], "big")
        if tipo == 0 and posicion + 9 <= final:
            nombre = datos[posicion + 9:posicion + 9 + int.from_bytes(datos[posicion + 7:posicion + 9], "big")]
            return _texto(bytes(nombre)) or None
        posicion += 4 + longitud
    return None


def _basico(cabeceras: bytes) -> tuple[str, str] | None:
    coincidencia = re.search(rb"\r\nAuthorization: Basic ([A-Za-z0-9+/=]{1,1000})\r\n", cabeceras, re.IGNORECASE)
    if not coincidencia:
        return None
    try:
        usuario, separador, contrasena = base64.b64decode(coincidencia[1], validate=True).partition(b":")
    except binascii.Error:
        return None
    return (_texto(usuario), _texto(contrasena)) if separador else None


def _credencialesFormulario(contenido: bytes) -> tuple[str, str] | None:
    contrasena = _CAMPO_CONTRASENA.search(contenido)
    if not contrasena:
        return None
    usuario = _CAMPO_USUARIO.search(contenido)
    return _texto(usuario[2]) if usuario else "", _texto(contrasena[2])


def _analizarHttp(datos: bytes) -> tuple[list[dict], list[tuple[str, str, str]]]:
    """Peticiones HTTP de un flujo y las credenciales que llevan."""
    peticiones, credenciales = [], []
    inicios = list(_PETICION_HTTP.finditer(datos))
    for indice, coincidencia in enumerate(inicios):
        final = inicios[indice + 1].start() if indice + 1 < len(inicios) else len(datos)
        # desde el \r\n de la primera linea, para que todas las cabeceras vayan precedidas de uno
        cabeceras, _, cuerpo = datos[coincidencia.end() - 2:final].partition(b"\r\n\r\n")
        cabeceras += b"\r\n"
        host = re.search(rb"\r\nHost: *([^\r\n]{1,255})", cabeceras, re.IGNORECASE)
        agente = re.search(rb"\r\nUser-Agent: *([^\r\n]{1,300})", cabeceras, re.IGNORECASE)
        peticiones.append({
            "metodo": coincidencia[1].decode("ascii"),
            "host": _texto(host[1]) if host else None,
            "ruta": _texto(coincidencia[2])[:200],
            "agente": _texto(agente[1])[:120] if agente else None,
        })
        if basica := _basico(cabeceras):
            credenciales.append(("HTTP Basic", *basica))
        if formulario := _credencialesFormulario(cuerpo) or _credencialesFormulario(coincidencia[2]):
            credenciales.append(("Formulario HTTP", *formulario))
    return peticiones, credenciales


def _credencialesTexto(datos: bytes, puerto: int) -> list[tuple[str, str, str]]:
    """Credenciales de FTP, POP3, IMAP y SMTP en lo que envia el cliente."""
    encontradas = []
    if contrasena := _ORDEN_CONTRASENA.search(datos):
        usuario = _ORDEN_USUARIO.search(datos)
        encontradas.append(("POP3" if puerto == 110 else "FTP", _texto(usuario[1]) if usuario else "", _texto(contrasena[1])))
    if puerto == 143 and (login := _LOGIN_IMAP.search(datos)):
        encontradas.append(("IMAP", _texto(login[1]), _texto(login[2])))
    if plain := _AUTENTICACION_PLAIN.search(datos):
        try:
            partes = base64.b64decode(plain[1], validate=True).split(b"\0")
        except binascii.Error:
            partes = []
        if len(partes) == 3:
            encontradas.append(("SMTP", _texto(partes[1]), _texto(partes[2])))
    return encontradas


# --- Resumen -------------------------------------------------------------------------------------


def _ip(direccion: bytes) -> str:
    return str(ipaddress.ip_address(direccion))


def _momento(segundos: float) -> str | None:
    try:
        return datetime.datetime.fromtimestamp(segundos, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if segundos else None
    except (OverflowError, OSError, ValueError):
        return None


class _Resumen:
    """Acumula lo que se va viendo paquete a paquete."""

    def __init__(self) -> None:
        self.paquetes = self.bytes = self.noInterpretados = 0
        self.primero = self.ultimo = 0.0
        self.protocolos: collections.Counter = collections.Counter()
        self.conversaciones: dict[tuple, list] = {}
        self.dns: collections.Counter = collections.Counter()
        self.clientesDns: dict[tuple, set] = collections.defaultdict(set)
        self.flujos: dict[tuple, _Flujo] = {}
        self.flujosDescartados = False
        self.puertosSyn: dict[tuple, set] = collections.defaultdict(set)
        self.macsPorIp: dict[bytes, set] = collections.defaultdict(set)

    def anadir(self, paquete: Paquete) -> None:
        self.paquetes += 1
        self.bytes += paquete.longitud
        if paquete.segundos:
            self.primero = min(self.primero or paquete.segundos, paquete.segundos)
            self.ultimo = max(self.ultimo, paquete.segundos)
        tipo, datos = _capaRed(paquete)
        if tipo == ETHER_ARP:
            self.protocolos["ARP"] += 1
            # respuesta ARP de IPv4 sobre Ethernet: quien dice tener cada IP
            if len(datos) >= 28 and datos[4:6] == b"\x06\x04" and datos[7] == 2:
                self.macsPorIp[datos[14:18]].add(datos[8:14])
            return
        transporte = _capaTransporte(tipo, datos) if tipo in (ETHER_IPV4, ETHER_IPV6) else None
        if transporte is None:
            self.protocolos["Otros"] += 1
            self.noInterpretados += 1
            return
        origen, destino, protocolo, contenido = transporte
        self.protocolos[PROTOCOLOS_IP.get(protocolo, f"IP {protocolo}")] += 1
        puertoOrigen = puertoDestino = 0
        if protocolo in (6, 17) and len(contenido) >= 8:
            puertoOrigen, puertoDestino = struct.unpack_from(">HH", contenido)
        self._anotarConversacion(paquete, (origen, puertoOrigen), (destino, puertoDestino), protocolo)
        if protocolo == 17 and (puertoOrigen in PUERTOS_DNS or puertoDestino in PUERTOS_DNS):
            self._anotarDns(origen, contenido[8:])
        elif protocolo == 6 and len(contenido) >= 20:
            self._anotarTcp(origen, puertoOrigen, destino, puertoDestino, contenido)

    def _anotarConversacion(self, paquete: Paquete, origen: tuple, destino: tuple, protocolo: int) -> None:
        clave = (protocolo, origen, destino)
        conversacion = self.conversaciones.get(clave)
        if conversacion is None:
            conversacion = self.conversaciones.get((protocolo, destino, origen))
        if conversacion is None:
            # el primero que habla queda como cliente: [paquetes, bytes, inicio, fin]
            conversacion = self.conversaciones[clave] = [0, 0, paquete.segundos, paquete.segundos]
        conversacion[0] += 1
        conversacion[1] += paquete.longitud
        conversacion[3] = paquete.segundos

    def _anotarDns(self, origen: bytes, contenido: bytes) -> None:
        if pregunta := _preguntaDns(contenido):
            self.dns[pregunta] += 1
            self.clientesDns[pregunta].add(origen)

    def _anotarTcp(self, origen: bytes, puertoOrigen: int, destino: bytes, puertoDestino: int, contenido: bytes) -> None:
        secuencia = int.from_bytes(contenido[4:8], "big")
        banderas = contenido[13]
        clave = (origen, puertoOrigen, destino, puertoDestino)
        if banderas & 0x02:
            if not banderas & 0x10:
                self.puertosSyn[(origen, destino)].add(puertoDestino)
            # el SYN ocupa un numero de secuencia
            secuencia = (secuencia + 1) & 0xFFFFFFFF
        datos = contenido[(contenido[12] >> 4) * 4:]
        if not datos:
            return
        flujo = self.flujos.get(clave)
        if flujo is None:
            if len(self.flujos) >= MAX_FLUJOS:
                self.flujosDescartados = True
                return
            flujo = self.flujos[clave] = _Flujo(secuencia)
        flujo.anadir(secuencia, datos)

    def aplicacion(self) -> tuple[collections.Counter, list[dict], list[dict]]:
        """Servidores TLS, peticiones HTTP y credenciales de los flujos guardados."""
        sni: collections.Counter = collections.Counter()
        http, credenciales = [], []
        for (origen, _, destino, puerto), flujo in self.flujos.items():
            datos = bytes(flujo.datos)
            servidor = f"{_ip(destino)}:{puerto}"
            if nombre := extraerSni(datos):
                sni[(nombre, servidor)] += 1
                continue
            peticiones, halladas = _analizarHttp(datos)
            http += [{"cliente": _ip(origen), **peticion, "servidor": servidor} for peticion in peticiones]
            halladas += _credencialesTexto(datos, puerto) if not peticiones else []
            credenciales += [
                {"protocolo": protocolo, "cliente": _ip(origen), "servidor": servidor, "usuario": usuario, "contrasena": contrasena}
                for protocolo, usuario, contrasena in halladas
            ]
        return sni, http, credenciales

    def avisos(self, credenciales: list[dict]) -> list[str]:
        """Lo que conviene mirar primero."""
        avisos = []
        if credenciales:
            avisos.append(f"Credenciales que han viajado sin cifrar: {len(credenciales)}. Cambia esas contrasenas")
        for (origen, destino), puertos in self.puertosSyn.items():
            if len(puertos) >= PUERTOS_PARA_BARRIDO:
                avisos.append(f"Posible barrido de puertos: {_ip(origen)} probo {len(puertos)} puertos de {_ip(destino)}")
        for ip, macs in self.macsPorIp.items():
            if len(macs) > 1:
                nombres = ", ".join(mac.hex(":") for mac in sorted(macs))
                avisos.append(f"Posible suplantacion ARP: varias MAC dicen ser {_ip(ip)} ({nombres})")
        sinCifrar = sorted({PUERTOS_SIN_CIFRAR[puerto] for _, _, _, puerto in self.flujos if puerto in PUERTOS_SIN_CIFRAR})
        if sinCifrar:
            avisos.append(f"Protocolos sin cifrar en uso: {', '.join(sinCifrar)}")
        return avisos[:MAX_FILAS]


def _filaConversacion(clave: tuple, datos: list) -> dict:
    protocolo, (origen, puertoOrigen), (destino, puertoDestino) = clave
    return {
        "protocolo": PROTOCOLOS_IP.get(protocolo, f"IP {protocolo}"),
        "origen": _ip(origen),
        "puertoOrigen": puertoOrigen or None,
        "destino": _ip(destino),
        "puertoDestino": puertoDestino or None,
        "paquetes": datos[0],
        "bytes": datos[1],
        "segundos": round(max(datos[3] - datos[2], 0), 2),
    }


def analizarPcap(fileBytes: bytes) -> dict:
    """Resume una captura de red.

    Args:
        fileBytes: Contenido de un archivo pcap o pcapng.

    Returns:
        Totales, avisos, credenciales en claro, protocolos, conversaciones con mas trafico,
        consultas DNS, servidores TLS y peticiones HTTP.

    Raises:
        ValueError: Si no es una captura o no contiene ningun paquete.
    """
    if fileBytes[:4] in _MAGIAS_PCAP:
        formato, paquetes = "pcap", _leerPcap(fileBytes)
    elif fileBytes[:4] == _MAGIA_PCAPNG:
        formato, paquetes = "pcapng", _leerPcapng(fileBytes)
    else:
        raise ValueError("No es una captura pcap ni pcapng")
    resumen = _Resumen()
    completa = True
    for paquete in paquetes:
        if resumen.paquetes >= MAX_PAQUETES:
            completa = False
            break
        resumen.anadir(paquete)
    if not resumen.paquetes:
        raise ValueError("La captura no contiene ningun paquete")

    sni, http, credenciales = resumen.aplicacion()
    avisos = resumen.avisos(credenciales)
    if not completa:
        avisos.append(f"La captura es muy larga: solo se han analizado los primeros {MAX_PAQUETES} paquetes")
    if resumen.flujosDescartados:
        avisos.append(f"Hay demasiadas conexiones: HTTP, TLS y credenciales solo salen de las primeras {MAX_FLUJOS}")
    conversaciones = sorted(resumen.conversaciones.items(), key=lambda par: par[1][1], reverse=True)
    return {
        "formato": formato,
        "paquetes": resumen.paquetes,
        "bytes": resumen.bytes,
        "inicio": _momento(resumen.primero),
        "fin": _momento(resumen.ultimo),
        "duracionSegundos": round(resumen.ultimo - resumen.primero, 2),
        "paquetesNoInterpretados": resumen.noInterpretados,
        "avisos": avisos,
        "credencialesEnClaro": credenciales[:MAX_FILAS_CREDENCIALES],
        "protocolos": [{"protocolo": nombre, "paquetes": total} for nombre, total in resumen.protocolos.most_common()],
        "totalConversaciones": len(conversaciones),
        "conversaciones": [_filaConversacion(clave, datos) for clave, datos in conversaciones[:MAX_FILAS]],
        "consultasDns": [
            {"nombre": nombre, "tipo": tipo, "consultas": total, "clientes": sorted(_ip(ip) for ip in resumen.clientesDns[(nombre, tipo)])[:5]}
            for (nombre, tipo), total in resumen.dns.most_common(MAX_FILAS)
        ],
        "servidoresTls": [
            {"nombre": nombre, "servidor": servidor, "conexiones": total} for (nombre, servidor), total in sni.most_common(MAX_FILAS)
        ],
        "peticionesHttp": http[:MAX_FILAS],
    }
