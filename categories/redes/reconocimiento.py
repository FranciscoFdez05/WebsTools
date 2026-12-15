"""Reconocimiento de red desde el servidor: banners, servicios de la LAN, NetBIOS, TTL y nmap.

Complementa a diagnostico.py (ping, traceroute y barrido) con las mismas reglas:

1. Sin shell: ``nmap`` y ``ping`` reciben una lista fija de argumentos en la que lo unico que
   viene del usuario es la IP ya resuelta y validada y numeros de puerto ya convertidos a int.
2. Destinos: las IPs publicas se pueden sondear; las internas solo con la sesion de Ajustes
   (``diagnostico.validarDestino``). Lo que solo tiene sentido en la LAN (SSDP, mDNS y
   NetBIOS) exige la sesion siempre.
3. Plazos y volumen acotados: pocos puertos por banner, como mucho una /24 en NetBIOS, unos
   segundos de escucha en la LAN y un plazo fijo para nmap.

SSDP, mDNS y NetBIOS se hablan directamente por UDP con la biblioteca estandar y dnspython (ya
dependencia del proyecto), sin programas externos.
"""

import concurrent.futures
import ipaddress
import logging
import re
import secrets
import selectors
import shutil
import socket
import struct
import time
import xml.etree.ElementTree as ElementTree

import dns.exception
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype

from categories.osint import recon

from . import diagnostico, logic

logger = logging.getLogger(__name__)

# --- banners --------------------------------------------------------------
MAX_PUERTOS_BANNER = 20
TIMEOUT_CONEXION_BANNER_SEGUNDOS = 4.0
ESPERA_BANNER_SEGUNDOS = 3.0
MAX_BYTES_BANNER = 2048
# los servicios que esperan a que hable el cliente (HTTP y casi todo lo que va sobre el)
# suelen contestar a esta peticion; los que saludan primero ya han hablado antes de enviarla
SONDA_HTTP = b"HEAD / HTTP/1.0\r\n\r\n"
_FIRMAS_BANNER = (
    ("SSH", re.compile(r"^SSH-[\d.]+-(\S+)")),
    ("HTTP", re.compile(r"^HTTP/[\d.]+ \d{3}.*?^server:\s*([^\r\n]+)", re.IGNORECASE | re.MULTILINE | re.DOTALL)),
    ("HTTP", re.compile(r"^(HTTP/[\d.]+ \d{3}[^\r\n]*)")),
    ("SMTP", re.compile(r"^220[ -](\S+\s+E?SMTP[^\r\n]*)", re.IGNORECASE)),
    ("FTP", re.compile(r"^220[ -]([^\r\n]*FTP[^\r\n]*)", re.IGNORECASE)),
    ("POP3", re.compile(r"^\+OK([^\r\n]*)")),
    ("IMAP", re.compile(r"^\* (?:OK|PREAUTH)([^\r\n]*)", re.IGNORECASE)),
    ("Redis", re.compile(r"^-(?:NOAUTH|ERR|DENIED)([^\r\n]*)")),
    ("VNC", re.compile(r"^(RFB \d{3}\.\d{3})")),
    ("FTP/SMTP", re.compile(r"^220[ -]([^\r\n]*)")),
)
# el saludo de MySQL/MariaDB es binario: longitud (3 bytes), secuencia, protocolo 10 y la version
_SALUDO_MYSQL = re.compile(rb"^.{3}\x00\x0a([0-9][\x20-\x7e]{2,60}?)\x00", re.DOTALL)

# --- SSDP y mDNS ----------------------------------------------------------
GRUPO_SSDP = ("239.255.255.250", 1900)
GRUPO_MDNS = ("224.0.0.251", 5353)
ESPERA_DESCUBRIMIENTO_POR_DEFECTO = 3
MAX_ESPERA_DESCUBRIMIENTO = 10
# TTL 2 es el que recomienda UPnP; mDNS es de enlace local, asi que tampoco necesita mas
TTL_MULTICAST = 2
TAMANO_DATAGRAMA = 9000
# direccion de documentacion (RFC 5737): solo sirve para preguntar al sistema por la ruta
DESTINO_RUTA_POR_DEFECTO = ("192.0.2.1", 9)
MENSAJE_M_SEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode("ascii")
# ademas de la enumeracion general se preguntan los tipos mas habituales en casa y oficina:
# hay dispositivos que no contestan a _services._dns-sd._udp pero si a su propio tipo
TIPOS_MDNS = (
    "_services._dns-sd._udp.local.",
    "_http._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_hap._tcp.local.",
    "_spotify-connect._tcp.local.",
)
# bit alto de la clase en mDNS (RFC 6762, 10.2): "descarta lo que tuvieras en cache"
BIT_CACHE_FLUSH = 0x8000
CABECERAS_SSDP = ("server", "location", "st", "usn")
MAX_SERVICIOS_POR_EQUIPO = 50

# --- NetBIOS --------------------------------------------------------------
PUERTO_NETBIOS = 137
ESPERA_NETBIOS_POR_DEFECTO = 2
MAX_ESPERA_NETBIOS = 5
PREFIJO_MINIMO_NETBIOS = 24
TIPO_NBSTAT = 0x21
CLASE_IN = 0x01
BANDERA_GRUPO = 0x8000
SUFIJO_ESTACION = 0x00
SUFIJO_USUARIO = 0x03
SUFIJO_SERVIDOR = 0x20
MAC_VACIA = "00:00:00:00:00:00"

# --- TTL ------------------------------------------------------------------
PAQUETES_TTL = 3
_TTL_EN_PING = re.compile(r"\bttl[=:]\s*(\d+)", re.IGNORECASE)
# TTL con el que salen los paquetes de cada familia de sistemas; el observado es este menos
# los saltos. Es orientativo: el valor se puede cambiar y un cortafuegos intermedio lo reescribe
SISTEMAS_POR_TTL_INICIAL = (
    (32, "Windows muy antiguo (95/98/NT) o equipo embebido"),
    (64, "Linux, Android, macOS, iOS, BSD o la mayoria de equipos embebidos"),
    (128, "Windows"),
    (255, "Equipo de red (router, switch, Cisco IOS) o Solaris/AIX"),
)

# --- nmap -----------------------------------------------------------------
# -sT (connect) y no -sS: el SYN scan y la deteccion de SO (-O) necesitan root, y la app corre
# sin el. -Pn porque el usuario ya ha elegido el destino: sin el, nmap sin root solo lo da por
# vivo si contesta en 80 o 443. -n porque se le pasa una IP y no hace falta DNS inverso
ARGUMENTOS_BASE_NMAP = ("-sT", "-Pn", "-n", "-T4", "--max-retries", "2", "--host-timeout", "120s", "-oX", "-")
PERFILES_NMAP = {
    "rapido": ("--top-ports", "100"),
    "servicios": ("-sV", "--version-light", "--top-ports", "100"),
    "servicios-completo": ("-sV", "--top-ports", "1000"),
}
PERFIL_PUERTOS = "puertos-indicados"
PERFILES_NMAP_DISPONIBLES = (*PERFILES_NMAP, PERFIL_PUERTOS)
MAX_PUERTOS_NMAP = 1024
# por debajo del --timeout 180 de gunicorn, con margen sobre el --host-timeout de nmap
PLAZO_NMAP_SEGUNDOS = 150


# ==========================================================================
# Banner grabbing
# ==========================================================================


def _textoImprimible(datos: bytes) -> str:
    """Bytes recibidos como texto legible: lo que no es ASCII imprimible se escapa como \\xNN."""
    return "".join(
        chr(byte) if 32 <= byte < 127 or byte in (9, 10, 13) else f"\\x{byte:02x}"
        for byte in datos
    ).strip()


def identificarServicio(datos: bytes) -> dict:
    """Servicio y software que anuncia un banner.

    Args:
        datos: Bytes recibidos al conectar (y, si no habia saludo, tras la sonda HTTP).

    Returns:
        ``{"servicio": str | None, "software": str | None}``; ambos ``None`` si no se reconoce.

    Example:
        >>> identificarServicio(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\\r\\n")
        {'servicio': 'SSH', 'software': 'OpenSSH_9.6p1'}
    """
    mysql = _SALUDO_MYSQL.match(datos)
    if mysql:
        return {"servicio": "MySQL/MariaDB", "software": mysql.group(1).decode("ascii")}
    texto = datos.decode("latin-1")
    for servicio, patron in _FIRMAS_BANNER:
        coincidencia = patron.search(texto)
        if coincidencia:
            return {"servicio": servicio, "software": coincidencia.group(1).strip() or None}
    return {"servicio": None, "software": None}


def _recibir(conexion: socket.socket, plazo: float) -> bytes:
    """Lee lo que llegue hasta el plazo, el cierre de la conexion o MAX_BYTES_BANNER."""
    recibido = b""
    limite = time.monotonic() + plazo
    while len(recibido) < MAX_BYTES_BANNER:
        restante = limite - time.monotonic()
        if restante <= 0:
            break
        conexion.settimeout(restante)
        try:
            trozo = conexion.recv(MAX_BYTES_BANNER - len(recibido))
        except socket.timeout:
            break
        if not trozo:
            break
        recibido += trozo
        # los saludos son de una linea: en cuanto termina una no merece la pena seguir esperando
        if b"\n" in recibido and not recibido.startswith(b"HTTP/"):
            break
    return recibido


def _leerBannerPuerto(ip: str, puerto: int) -> dict:
    """Conecta a un puerto, escucha su saludo y, si calla, le envia la sonda HTTP."""
    resultado = {"puerto": puerto, "abierto": False, "sonda": None, "servicio": None, "software": None, "banner": None}
    try:
        with socket.create_connection((ip, puerto), timeout=TIMEOUT_CONEXION_BANNER_SEGUNDOS) as conexion:
            resultado["abierto"] = True
            datos = _recibir(conexion, ESPERA_BANNER_SEGUNDOS)
            if not datos:
                resultado["sonda"] = "HTTP HEAD"
                conexion.sendall(SONDA_HTTP)
                datos = _recibir(conexion, ESPERA_BANNER_SEGUNDOS)
    except OSError as error:
        if resultado["abierto"]:
            resultado["error"] = str(error)
        return resultado
    resultado.update(identificarServicio(datos))
    resultado["banner"] = _textoImprimible(datos) or None
    return resultado


def leerBanners(destino: str, puertos: str, conSesion: bool = False) -> dict:
    """Lee el banner de uno o varios puertos TCP para identificar el servicio y su version.

    Args:
        destino: Host o IP.
        puertos: Puertos separados por comas o rangos (``22,25,8000-8002``), hasta 20.
        conSesion: Si la peticion trae la sesion de Ajustes (necesaria para IPs internas).

    Returns:
        IP sondeada y, por puerto, si esta abierto, el servicio y software reconocidos y el
        banner como texto.

    Raises:
        ValueError: Si faltan los puertos, son demasiados o el destino no es valido.
        diagnostico.SinSesionAjustes: Si el destino es interno y no hay sesion.
    """
    if not (puertos or "").strip():
        raise ValueError("Indica al menos un puerto (ej. 22,25,80)")
    lista = recon.parsearPuertos(puertos)
    if len(lista) > MAX_PUERTOS_BANNER:
        raise ValueError(f"Demasiados puertos: como mucho {MAX_PUERTOS_BANNER} por consulta")
    ip = str(diagnostico.validarDestino(destino, conSesion))
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(lista)) as ejecutor:
        resultados = list(ejecutor.map(lambda puerto: _leerBannerPuerto(ip, puerto), lista))
    return {
        "destino": destino.strip(),
        "ip": ip,
        "abiertos": sum(1 for fila in resultados if fila["abierto"]),
        "puertos": resultados,
    }


# ==========================================================================
# Descubrimiento SSDP / mDNS
# ==========================================================================


def interpretarRespuestaSsdp(datos: bytes) -> dict:
    """Cabeceras utiles de una respuesta SSDP (servidor, descripcion, tipo y USN).

    Example:
        >>> interpretarRespuestaSsdp(b"HTTP/1.1 200 OK\\r\\nSERVER: Linux UPnP/1.0\\r\\nST: upnp:rootdevice\\r\\n\\r\\n")
        {'server': 'Linux UPnP/1.0', 'st': 'upnp:rootdevice'}
    """
    cabeceras = {}
    for linea in datos.decode("latin-1").split("\r\n")[1:]:
        nombre, separador, valor = linea.partition(":")
        nombre = nombre.strip().lower()
        if separador and nombre in CABECERAS_SSDP and nombre not in cabeceras:
            cabeceras[nombre] = valor.strip()
    return cabeceras


def consultaMdns() -> bytes:
    """Consulta mDNS de tipo PTR con todos los TIPOS_MDNS en un solo mensaje.

    Se envia desde un puerto que no es el 5353, asi que segun la RFC 6762 (6.7) los equipos
    contestan por unicast a ese puerto y no hace falta unirse al grupo multicast.
    """
    mensaje = dns.message.make_query(TIPOS_MDNS[0], dns.rdatatype.PTR)
    mensaje.id = 0
    for tipo in TIPOS_MDNS[1:]:
        mensaje.find_rrset(mensaje.question, dns.name.from_text(tipo), dns.rdataclass.IN, dns.rdatatype.PTR, create=True)
    return mensaje.to_wire()


def _nombreLegible(nombre: dns.name.Name) -> str:
    """Nombre DNS tal como lo anuncia el equipo: to_text() escaparia los espacios como \\032,
    y en mDNS los nombres de instancia ("Impresora del salon") los llevan casi siempre."""
    return ".".join(etiqueta.decode("utf-8", errors="replace") for etiqueta in nombre.labels if etiqueta)


def _quitarCacheFlush(datos: bytes) -> bytes:
    """Deja en IN la clase de los registros que llegan con el bit cache-flush.

    dnspython no conoce ese bit: toma 0x8001 por una clase desconocida y entrega los SRV sin
    interpretar. Se corrige en el datagrama y no despues porque los nombres pueden ir comprimidos
    y solo se resuelven con el mensaje completo.

    Raises:
        ValueError: Si el datagrama esta truncado.
    """
    corregido = bytearray(datos)
    try:
        preguntas, *registros = struct.unpack_from(">HHHH", datos, 4)
        posicion = 12
        for _ in range(preguntas):
            posicion = _saltarNombre(datos, posicion) + 4
        for _ in range(sum(registros)):
            posicion = _saltarNombre(datos, posicion)
            tipo, clase, _, longitud = struct.unpack_from(">HHIH", datos, posicion)
            # en OPT ese campo no es una clase sino el tamano de datagrama
            if tipo != dns.rdatatype.OPT:
                struct.pack_into(">H", corregido, posicion + 2, clase & ~BIT_CACHE_FLUSH)
            posicion += 10 + longitud
    except struct.error as error:
        raise ValueError(f"datagrama truncado: {error}")
    return bytes(corregido)


def interpretarRespuestaMdns(datos: bytes) -> dict:
    """Nombres de equipo y servicios anunciados en una respuesta mDNS.

    Returns:
        ``{"nombres": set[str], "servicios": set[str]}``: los nombres salen de los registros A,
        AAAA y SRV; los servicios, de los PTR (tipos e instancias) y de los SRV (con su puerto).

    Raises:
        ValueError: Si el datagrama no es un mensaje DNS valido.
    """
    try:
        mensaje = dns.message.from_wire(_quitarCacheFlush(datos))
    except (dns.exception.DNSException, ValueError) as error:
        raise ValueError(f"Respuesta mDNS no valida: {error}")
    nombres, servicios = set(), set()
    for registro in (*mensaje.answer, *mensaje.additional):
        propietario = _nombreLegible(registro.name)
        for dato in registro:
            if registro.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                nombres.add(propietario)
            elif registro.rdtype == dns.rdatatype.PTR:
                servicios.add(_nombreLegible(dato.target))
            elif registro.rdtype == dns.rdatatype.SRV:
                nombres.add(_nombreLegible(dato.target))
                servicios.add(f"{propietario} (puerto {dato.port})")
    return {"nombres": nombres, "servicios": servicios}


def _ipLocalRutaPorDefecto() -> str | None:
    """IP local de la interfaz por la que sale la ruta por defecto, o None si no hay ruta.

    Un connect UDP no envia nada: solo hace que el sistema elija la direccion de origen.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sonda:
            sonda.connect(DESTINO_RUTA_POR_DEFECTO)
            return sonda.getsockname()[0]
    except OSError:
        return None


def _socketMulticast() -> socket.socket:
    conexion = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    conexion.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, TTL_MULTICAST)
    # sin esto el multicast sale por la interfaz que elija el sistema, que con Docker o
    # Hyper-V suele ser un puente virtual (docker0, vEthernet) y no la LAN
    ipLocal = _ipLocalRutaPorDefecto()
    if ipLocal:
        conexion.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ipLocal))
    conexion.setblocking(False)
    conexion.bind(("", 0))
    return conexion


def _anotar(equipos: dict, ip: str, protocolo: str, nombres: set, servicios: set, detalle: dict | None = None) -> None:
    equipo = equipos.setdefault(ip, {"ip": ip, "protocolos": set(), "nombres": set(), "servicios": set(), "ssdp": []})
    equipo["protocolos"].add(protocolo)
    equipo["nombres"].update(nombres)
    if len(equipo["servicios"]) < MAX_SERVICIOS_POR_EQUIPO:
        equipo["servicios"].update(servicios)
    if detalle and detalle not in equipo["ssdp"]:
        equipo["ssdp"].append(detalle)


def _escuchar(sockets: dict[socket.socket, str], espera: float) -> dict:
    """Recoge respuestas de los sockets hasta agotar la espera y las agrupa por IP."""
    equipos: dict[str, dict] = {}
    with selectors.DefaultSelector() as selector:
        for conexion, protocolo in sockets.items():
            selector.register(conexion, selectors.EVENT_READ, protocolo)
        limite = time.monotonic() + espera
        while (restante := limite - time.monotonic()) > 0:
            for clave, _ in selector.select(restante):
                try:
                    datos, (ip, _) = clave.fileobj.recvfrom(TAMANO_DATAGRAMA)
                except OSError:
                    continue
                if clave.data == "SSDP":
                    cabeceras = interpretarRespuestaSsdp(datos)
                    _anotar(equipos, ip, "SSDP", set(), {cabeceras["st"]} if "st" in cabeceras else set(), cabeceras)
                else:
                    try:
                        anuncio = interpretarRespuestaMdns(datos)
                    except ValueError:
                        continue
                    _anotar(equipos, ip, "mDNS", anuncio["nombres"], anuncio["servicios"])
    return equipos


def descubrirServicios(espera: object = ESPERA_DESCUBRIMIENTO_POR_DEFECTO, conSesion: bool = False) -> dict:
    """Descubre dispositivos de la LAN que se anuncian por SSDP (UPnP) y mDNS (Bonjour).

    Args:
        espera: Segundos escuchando respuestas (1-10).
        conSesion: Si la peticion trae la sesion de Ajustes; es obligatoria siempre.

    Returns:
        Equipos que han contestado, con sus nombres, servicios anunciados y, de SSDP, el
        servidor y la URL de su descripcion.

    Raises:
        ValueError: Si la espera no es valida o no se pueden abrir los sockets.
        diagnostico.SinSesionAjustes: Si no hay sesion de Ajustes.
    """
    if not conSesion:
        raise diagnostico.SinSesionAjustes("El descubrimiento de servicios de la LAN solo esta disponible con la sesion de Ajustes iniciada")
    segundos = diagnostico._entero(espera, ESPERA_DESCUBRIMIENTO_POR_DEFECTO, 1, MAX_ESPERA_DESCUBRIMIENTO, "La espera")
    try:
        socketSsdp, socketMdns = _socketMulticast(), _socketMulticast()
    except OSError as error:
        raise ValueError(f"No se pudo abrir el socket UDP: {error}")
    with socketSsdp, socketMdns:
        try:
            socketSsdp.sendto(MENSAJE_M_SEARCH, GRUPO_SSDP)
            socketMdns.sendto(consultaMdns(), GRUPO_MDNS)
        except OSError as error:
            raise ValueError(f"No se pudo enviar la consulta multicast: {error}")
        equipos = _escuchar({socketSsdp: "SSDP", socketMdns: "mDNS"}, segundos)

    lista = [
        {**equipo, "protocolos": sorted(equipo["protocolos"]), "nombres": sorted(equipo["nombres"]), "servicios": sorted(equipo["servicios"])}
        for equipo in equipos.values()
    ]
    lista.sort(key=lambda equipo: ipaddress.ip_address(equipo["ip"]))
    resultado = {"esperaSegundos": segundos, "equipos": len(lista), "dispositivos": lista}
    if not lista:
        resultado["nota"] = "Nadie ha contestado. En Docker el multicast se queda en la red del contenedor: solo funciona con WebsTools instalado con install.sh en la propia LAN"
    return resultado


# ==========================================================================
# NetBIOS (NBSTAT)
# ==========================================================================


def consultaNbstat(idTransaccion: int) -> bytes:
    """Peticion NBSTAT al nombre comodin ``*``, que todo equipo NetBIOS contesta (RFC 1002).

    Example:
        >>> len(consultaNbstat(1))
        50
    """
    # codificacion de primer nivel: cada medio byte del nombre de 16 bytes pasa a una letra A-P
    nombre = b"*" + b"\x00" * 15
    codificado = bytes(letra for byte in nombre for letra in (ord("A") + (byte >> 4), ord("A") + (byte & 0x0F)))
    cabecera = struct.pack(">HHHHHH", idTransaccion, 0, 1, 0, 0, 0)
    return cabecera + bytes([len(codificado)]) + codificado + b"\x00" + struct.pack(">HH", TIPO_NBSTAT, CLASE_IN)


def _saltarNombre(datos: bytes, posicion: int) -> int:
    while posicion < len(datos):
        longitud = datos[posicion]
        if longitud == 0:
            return posicion + 1
        if longitud & 0xC0 == 0xC0:
            return posicion + 2
        posicion += longitud + 1
    raise ValueError("Respuesta truncada")


def interpretarNbstat(datos: bytes) -> dict:
    """Tabla de nombres y MAC de una respuesta NBSTAT.

    Returns:
        Nombre del equipo, grupo de trabajo o dominio, usuario si lo anuncia, si comparte
        archivos, la MAC (``None`` si el equipo la oculta, como Samba) y todos los nombres.

    Raises:
        ValueError: Si la respuesta esta truncada o no es NBSTAT.
    """
    try:
        posicion = _saltarNombre(datos, 12)
        tipo, _, _, _ = struct.unpack_from(">HHIH", datos, posicion)
        if tipo != TIPO_NBSTAT:
            raise ValueError("La respuesta no es NBSTAT")
        posicion += 10
        cantidad = datos[posicion]
        posicion += 1
        nombres = []
        for _ in range(cantidad):
            crudo, sufijo, banderas = struct.unpack_from(">15sBH", datos, posicion)
            posicion += 18
            nombres.append({
                "nombre": crudo.decode("latin-1").rstrip(" \x00"),
                "sufijo": f"<{sufijo:02X}>",
                "grupo": bool(banderas & BANDERA_GRUPO),
                "codigo": sufijo,
            })
        mac = ":".join(f"{byte:02X}" for byte in datos[posicion:posicion + 6]) if len(datos) >= posicion + 6 else None
    except (struct.error, IndexError) as error:
        raise ValueError(f"Respuesta NetBIOS truncada: {error}")

    def buscar(codigo: int, grupo: bool) -> str | None:
        return next((n["nombre"] for n in nombres if n["codigo"] == codigo and n["grupo"] == grupo), None)

    equipo = buscar(SUFIJO_ESTACION, False)
    usuario = next((n["nombre"] for n in nombres if n["codigo"] == SUFIJO_USUARIO and not n["grupo"] and n["nombre"] != equipo), None)
    return {
        "equipo": equipo,
        "grupo": buscar(SUFIJO_ESTACION, True),
        "usuario": usuario,
        "comparteArchivos": any(n["codigo"] == SUFIJO_SERVIDOR and not n["grupo"] for n in nombres),
        "mac": None if mac in (None, MAC_VACIA) else mac,
        "nombres": [{clave: valor for clave, valor in n.items() if clave != "codigo"} for n in nombres],
    }


def _objetivosNetbios(objetivo: str) -> list[ipaddress.IPv4Address]:
    texto = (objetivo or "").strip()
    if not texto:
        raise ValueError("Indica una IP o una red (ej. 192.168.1.20 o 192.168.1.0/24)")
    try:
        red = ipaddress.IPv4Network(texto, strict=False)
    except ValueError as error:
        raise ValueError(f"IP o red IPv4 no valida: {error}")
    if not red.is_private or red.is_loopback:
        raise ValueError("NetBIOS solo se consulta en redes privadas (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)")
    if red.prefixlen < PREFIJO_MINIMO_NETBIOS:
        raise ValueError(f"La red es demasiado grande: como mucho una /{PREFIJO_MINIMO_NETBIOS} (254 equipos)")
    return list(red.hosts()) or [red.network_address]


def _fabricante(mac: str | None, base: dict[str, str] | None) -> str | None:
    if not mac or base is None:
        return None
    try:
        return logic.describirMac(mac, base)["fabricante"]
    except ValueError:
        return None


def consultarNetbios(objetivo: str, espera: object = ESPERA_NETBIOS_POR_DEFECTO, conSesion: bool = False) -> dict:
    """Nombre NetBIOS, grupo de trabajo y MAC de los equipos Windows/Samba de una red privada.

    Envia una sola peticion NBSTAT por direccion desde un unico socket y recoge las
    respuestas durante la espera, asi que una /24 tarda lo mismo que una IP.

    Args:
        objetivo: IP privada o red privada en CIDR (hasta una /24).
        espera: Segundos esperando respuestas (1-5).
        conSesion: Si la peticion trae la sesion de Ajustes; es obligatoria siempre.

    Returns:
        Equipos que han contestado con su tabla de nombres, MAC y fabricante.

    Raises:
        ValueError: Si el objetivo o la espera no son validos o falla el socket.
        diagnostico.SinSesionAjustes: Si no hay sesion de Ajustes.
    """
    if not conSesion:
        raise diagnostico.SinSesionAjustes("La consulta NetBIOS solo esta disponible con la sesion de Ajustes iniciada")
    segundos = diagnostico._entero(espera, ESPERA_NETBIOS_POR_DEFECTO, 1, MAX_ESPERA_NETBIOS, "La espera")
    objetivos = _objetivosNetbios(objetivo)
    idTransaccion = secrets.randbelow(0xFFFF)
    consulta = consultaNbstat(idTransaccion)
    permitidas = {str(ip) for ip in objetivos}
    respuestas: dict[str, dict] = {}

    try:
        conexion = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as error:
        raise ValueError(f"No se pudo abrir el socket UDP: {error}")
    with conexion:
        for ip in objetivos:
            try:
                conexion.sendto(consulta, (str(ip), PUERTO_NETBIOS))
            except OSError as error:
                # un destino inalcanzable no debe impedir preguntar al resto
                logger.debug("NetBIOS: no se pudo enviar a %s: %s", ip, error)
        limite = time.monotonic() + segundos
        while (restante := limite - time.monotonic()) > 0:
            conexion.settimeout(restante)
            try:
                datos, (ip, _) = conexion.recvfrom(TAMANO_DATAGRAMA)
            except socket.timeout:
                break
            except OSError:
                # Windows entrega aqui el ICMP "puerto inalcanzable" de otro destino
                continue
            # solo se aceptan respuestas a esta consulta y de las IPs preguntadas
            if ip not in permitidas or len(datos) < 2 or struct.unpack_from(">H", datos)[0] != idTransaccion:
                continue
            try:
                respuestas[ip] = {"ip": ip, **interpretarNbstat(datos)}
            except ValueError as error:
                logger.debug("NetBIOS: respuesta de %s descartada: %s", ip, error)

    base = None
    if any(equipo["mac"] for equipo in respuestas.values()):
        try:
            base = logic._cargarBaseOui()
        except logic.SinBaseOui:
            base = None
    equipos = sorted(respuestas.values(), key=lambda equipo: ipaddress.ip_address(equipo["ip"]))
    for equipo in equipos:
        equipo["fabricante"] = _fabricante(equipo["mac"], base)
    return {"objetivo": objetivo.strip(), "direccionesConsultadas": len(objetivos), "encontrados": len(equipos), "equipos": equipos}


# ==========================================================================
# Huella del sistema operativo por TTL
# ==========================================================================


def estimarSistemaPorTtl(ttl: int) -> dict:
    """TTL inicial mas probable, saltos recorridos y familia de sistema que suele usarlo.

    Example:
        >>> estimarSistemaPorTtl(117)["sistema"]
        'Windows'
    """
    if not 1 <= ttl <= 255:
        raise ValueError(f"TTL fuera de rango: {ttl}")
    inicial, sistema = next((valor, nombre) for valor, nombre in SISTEMAS_POR_TTL_INICIAL if ttl <= valor)
    return {"ttlObservado": ttl, "ttlInicial": inicial, "saltos": inicial - ttl, "sistema": sistema}


def huellaPorTtl(destino: str, conSesion: bool = False) -> dict:
    """Estima el sistema operativo de un host a partir del TTL de sus respuestas al ping.

    Args:
        destino: Host o IP.
        conSesion: Si la peticion trae la sesion de Ajustes (necesaria para IPs internas).

    Returns:
        TTL observado e inicial, saltos, familia de sistema probable y la salida de ping.

    Raises:
        ValueError: Si el destino no es valido, no responde o ping falla.
        diagnostico.SinSesionAjustes: Si el destino es interno y no hay sesion.
    """
    ip = diagnostico.validarDestino(destino, conSesion)
    plazo = PAQUETES_TTL * (diagnostico.ESPERA_RESPUESTA_SEGUNDOS + 1) + 5
    proceso = diagnostico._ejecutar(diagnostico.comandoPing(ip, PAQUETES_TTL), plazo)
    ttls = [int(valor) for valor in _TTL_EN_PING.findall(proceso.stdout)]
    if not ttls:
        raise ValueError(f"{ip} no ha respondido al ping: sin respuestas no hay TTL que analizar")
    # el mayor es el del camino mas corto; los demas solo difieren si la ruta cambia entre pings
    estimacion = estimarSistemaPorTtl(max(ttls))
    return {
        "destino": destino.strip(),
        "ip": str(ip),
        **estimacion,
        "respuestas": len(ttls),
        "nota": "Orientativo: el TTL inicial se puede cambiar en el sistema y algunos cortafuegos y balanceadores lo reescriben",
        "salida": proceso.stdout.strip(),
    }


# ==========================================================================
# nmap
# ==========================================================================


def comandoNmap(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, perfil: str, puertos: list[int] | None = None) -> list[str]:
    """Argumentos de nmap para un perfil; la IP y los puertos ya estan validados.

    Raises:
        ValueError: Si el perfil no existe o nmap no esta instalado.
    """
    if perfil == PERFIL_PUERTOS:
        if not puertos:
            raise ValueError("El perfil de puertos indicados necesita la lista de puertos")
        especificos = ("-sV", "-p", ",".join(str(puerto) for puerto in puertos))
    elif perfil in PERFILES_NMAP:
        especificos = PERFILES_NMAP[perfil]
    else:
        raise ValueError(f"Perfil no valido. Usa uno de: {', '.join(PERFILES_NMAP_DISPONIBLES)}")
    ejecutable = shutil.which("nmap")
    if not ejecutable:
        raise ValueError("El servidor no tiene instalado nmap (en Debian/Ubuntu: paquete nmap)")
    familia = ("-6",) if ip.version == 6 else ()
    return [ejecutable, *ARGUMENTOS_BASE_NMAP, *especificos, *familia, str(ip)]


def _servicioNmap(puerto: ElementTree.Element) -> dict:
    servicio = puerto.find("service")
    estado = puerto.find("state")
    datos = servicio.attrib if servicio is not None else {}
    version = " ".join(filter(None, (datos.get("product"), datos.get("version"), datos.get("extrainfo")))) or None
    return {
        "puerto": int(puerto.get("portid")),
        "protocolo": puerto.get("protocol"),
        "estado": estado.get("state") if estado is not None else None,
        "servicio": datos.get("name"),
        "version": version,
        "sistema": datos.get("ostype"),
    }


def interpretarNmapXml(xml: str) -> dict:
    """Puertos, servicios y pistas de sistema de la salida XML de nmap (``-oX -``).

    Raises:
        ValueError: Si la salida no es XML de nmap.
    """
    try:
        raiz = ElementTree.fromstring(xml)
    except ElementTree.ParseError as error:
        raise ValueError(f"nmap no devolvio un XML valido: {error}")
    if raiz.tag != "nmaprun":
        raise ValueError("La salida no es un informe de nmap")
    host = raiz.find("host")
    estado = host.find("status") if host is not None else None
    puertos = [_servicioNmap(puerto) for puerto in host.iter("port")] if host is not None else []
    abiertos = [puerto for puerto in puertos if puerto["estado"] == "open"]
    # nmap no lista uno a uno los puertos cerrados o filtrados cuando son muchos: los resume aqui
    resumidos = sum(int(grupo.get("count", 0)) for grupo in host.iter("extraports")) if host is not None else 0
    resumen = raiz.find("runstats/finished")
    return {
        "estadoHost": estado.get("state") if estado is not None else "desconocido",
        "abiertos": len(abiertos),
        "sistemasDetectados": sorted({puerto["sistema"] for puerto in abiertos if puerto["sistema"]}),
        "puertos": abiertos,
        "filtradosOCerrados": len(puertos) - len(abiertos) + resumidos,
        "versionNmap": raiz.get("version"),
        "duracionSegundos": float(resumen.get("elapsed")) if resumen is not None and resumen.get("elapsed") else None,
        "resumen": resumen.get("summary") if resumen is not None else None,
    }


def escanearConNmap(destino: str, perfil: str = "servicios", puertos: str = "", conSesion: bool = False) -> dict:
    """Escanea un host con nmap usando un perfil fijo (TCP connect, sin root).

    Args:
        destino: Host o IP.
        perfil: ``rapido`` (100 puertos), ``servicios`` (100 puertos con version),
            ``servicios-completo`` (1000 puertos con version) o ``puertos-indicados``.
        puertos: Lista o rangos de puertos, solo con ``puertos-indicados`` (hasta 1024).
        conSesion: Si la peticion trae la sesion de Ajustes (necesaria para IPs internas).

    Returns:
        Puertos abiertos con servicio y version, pistas de sistema operativo, el comando
        ejecutado y el resumen de nmap.

    Raises:
        ValueError: Si los datos no son validos, nmap no esta instalado o falla.
        diagnostico.SinSesionAjustes: Si el destino es interno y no hay sesion.
    """
    perfil = (perfil or "servicios").strip()
    if perfil not in PERFILES_NMAP_DISPONIBLES:
        raise ValueError(f"Perfil no valido. Usa uno de: {', '.join(PERFILES_NMAP_DISPONIBLES)}")
    lista = None
    if perfil == PERFIL_PUERTOS:
        if not (puertos or "").strip():
            raise ValueError("Indica los puertos a escanear (ej. 22,80,8000-8100)")
        lista = recon.parsearPuertos(puertos)
        if len(lista) > MAX_PUERTOS_NMAP:
            raise ValueError(f"Demasiados puertos: como mucho {MAX_PUERTOS_NMAP}")
    ip = diagnostico.validarDestino(destino, conSesion)
    comando = comandoNmap(ip, perfil, lista)
    proceso = diagnostico._ejecutar(comando, PLAZO_NMAP_SEGUNDOS)
    if proceso.returncode != 0 or not proceso.stdout.strip():
        raise ValueError(f"nmap termino con error: {(proceso.stderr or proceso.stdout).strip()[:500] or proceso.returncode}")
    resultado = interpretarNmapXml(proceso.stdout)
    return {
        "destino": destino.strip(),
        "ip": str(ip),
        "perfil": perfil,
        **resultado,
        "comando": " ".join(["nmap", *comando[1:]]),
    }
