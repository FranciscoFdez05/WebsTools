"""Ping, traceroute y barrido de la LAN desde el servidor.

Son las unicas herramientas que ejecutan programas del sistema, asi que se aplican tres
reglas:

1. Nunca hay shell: el comando es una lista fija de argumentos construida aqui, y lo unico que
   viene del usuario es la IP ya validada y numeros acotados. Un nombre de host se resuelve
   antes y a ``ping`` se le pasa la IP, de modo que tampoco puede colarse una opcion ("-f").
2. Destinos: las IPs publicas se pueden sondear como en el escaner de puertos. Las internas
   (privadas, loopback, enlace local) solo con la sesion de Ajustes iniciada, para que
   cualquiera que llegue a la web no pueda usar el servidor para explorar la red.
3. Plazos: cada proceso tiene un tiempo maximo y el barrido se limita a un /24.
"""

import concurrent.futures
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess

import registro_procesos
from config import Config

from . import logic

ES_WINDOWS = platform.system() == "Windows"
MAX_PAQUETES_PING = 10
MAX_SALTOS_TRACEROUTE = 30
SALTOS_TRACEROUTE_POR_DEFECTO = 20
ESPERA_RESPUESTA_SEGUNDOS = 2
# traceroute con 30 saltos sin respuesta y 2 s por salto rondaria el minuto
PLAZO_TRACEROUTE_SEGUNDOS = 75
# el barrido abarca como mucho una /24: 254 equipos, lo que tiene una LAN domestica o de oficina
PREFIJO_MINIMO_BARRIDO = 24
HILOS_BARRIDO = 32
PUERTOS_BARRIDO_TCP = (22, 80, 443, 445, 3389, 8080)
TIMEOUT_TCP_BARRIDO_SEGUNDOS = 0.5
MODOS_BARRIDO = ("icmp", "icmp+tcp")
RUTA_TABLA_ARP = "/proc/net/arp"
# Windows en castellano escribe "tiempo<1m": se acepta "m" ademas de "ms"
_LATENCIA = re.compile(r"(?:time|tiempo)[=<]\s*([\d.,]+)\s*ms?\b", re.IGNORECASE)
# cada respuesta lleva su TTL en cualquier sistema e idioma; mas fiable que buscar la latencia
_RESPUESTA = re.compile(r"\bttl=\d+", re.IGNORECASE)
_PERDIDA = re.compile(r"(\d+(?:[.,]\d+)?)%\s*(?:packet loss|perdidos|loss)", re.IGNORECASE)
_PERDIDA_WINDOWS = re.compile(r"\((\d+)%")
_SALTO = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP_EN_TEXTO = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F:]*:[0-9a-fA-F:]+\b")


class SinSesionAjustes(PermissionError):
    """El destino es de la red interna y la peticion no trae sesion de Ajustes (se responde 403)."""


def _resolverDestino(destino: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    destino = (destino or "").strip()
    if not destino:
        raise ValueError("Indica un host o una IP")
    if len(destino) > 253 or destino.startswith("-"):
        raise ValueError("Host no valido")
    try:
        return ipaddress.ip_address(destino)
    except ValueError:
        pass
    try:
        informacion = socket.getaddrinfo(destino, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as error:
        raise ValueError(f"No se pudo resolver {destino}: {error}")
    return ipaddress.ip_address(informacion[0][4][0].split("%")[0])


def validarDestino(destino: str, conSesion: bool) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Resuelve el destino y comprueba que se pueda sondear.

    Args:
        destino: Host o IP.
        conSesion: Si la peticion trae la sesion de Ajustes.

    Returns:
        La IP a la que hay que dirigir el comando (se usa la IP, no el nombre, para que un DNS
        que cambie de respuesta no lleve el sondeo a otro sitio).

    Raises:
        ValueError: Si no resuelve o es una direccion que nunca tiene sentido sondear.
        SinSesionAjustes: Si es interna y no hay sesion de Ajustes.
    """
    ip = _resolverDestino(destino)
    if ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError(f"No se puede sondear {ip}")
    if not ip.is_global and not (conSesion or Config.osintPermitirRedesInternas):
        raise SinSesionAjustes(
            f"{ip} es una direccion de la red interna: inicia sesion en Ajustes para sondearla "
            "(si aun no tiene contrasena, creala alli)"
        )
    return ip


def _ejecutable(nombres: tuple[str, ...]) -> str:
    for nombre in nombres:
        ruta = shutil.which(nombre)
        if ruta:
            return ruta
    raise ValueError(f"El servidor no tiene instalado {nombres[0]} (en Debian/Ubuntu: paquete {'iputils-ping' if nombres[0] == 'ping' else 'traceroute'})")


def _entero(valor: object, defecto: int, minimo: int, maximo: int, nombre: str) -> int:
    try:
        numero = int(str(valor).strip() or defecto)
    except ValueError:
        raise ValueError(f"{nombre} debe ser un numero")
    if not minimo <= numero <= maximo:
        raise ValueError(f"{nombre} debe estar entre {minimo} y {maximo}")
    return numero


def comandoPing(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, cantidad: int, espera: int = ESPERA_RESPUESTA_SEGUNDOS) -> list[str]:
    """Argumentos de ping para el sistema actual; la IP ya esta validada."""
    ejecutable = _ejecutable(("ping",))
    if ES_WINDOWS:
        return [ejecutable, "-n", str(cantidad), "-w", str(espera * 1000), f"-{ip.version}", str(ip)]
    return [ejecutable, f"-{ip.version}", "-n", "-c", str(cantidad), "-W", str(espera), str(ip)]


def comandoTraceroute(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, saltos: int) -> list[str]:
    """Argumentos de traceroute (tracert en Windows) sin resolucion inversa, un sondeo por salto."""
    if ES_WINDOWS:
        return [_ejecutable(("tracert",)), "-d", "-h", str(saltos), "-w", str(ESPERA_RESPUESTA_SEGUNDOS * 1000), f"-{ip.version}", str(ip)]
    return [_ejecutable(("traceroute",)), f"-{ip.version}", "-n", "-q", "1", "-w", str(ESPERA_RESPUESTA_SEGUNDOS), "-m", str(saltos), str(ip)]


def _ejecutar(comando: list[str], plazo: float) -> subprocess.CompletedProcess:
    try:
        # lista de argumentos y sin shell: nada de lo que escribe el usuario se interpreta.
        # Se ve en el panel Dev pero sin boton de matar: ya lo corta su propio plazo
        with registro_procesos.registro.seguimiento(os.path.basename(comando[0])):
            return subprocess.run(comando, capture_output=True, text=True, timeout=plazo, check=False, errors="replace")
    except subprocess.TimeoutExpired:
        raise ValueError(f"El comando supero el plazo de {int(plazo)} s")
    except OSError as error:
        raise ValueError(f"No se pudo ejecutar {os.path.basename(comando[0])}: {error}")


def interpretarPing(salida: str) -> dict:
    """Latencias y perdida a partir de la salida de ping (Linux o Windows, ingles o castellano)."""
    latencias = [float(valor.replace(",", ".")) for valor in _LATENCIA.findall(salida)]
    perdida = _PERDIDA.search(salida) or _PERDIDA_WINDOWS.search(salida)
    return {
        "respuestas": len(_RESPUESTA.findall(salida)),
        "perdidaPorcentaje": float(perdida.group(1).replace(",", ".")) if perdida else None,
        "latenciaMinimaMs": min(latencias) if latencias else None,
        "latenciaMediaMs": round(sum(latencias) / len(latencias), 3) if latencias else None,
        "latenciaMaximaMs": max(latencias) if latencias else None,
    }


def hacerPing(destino: str, cantidad: object = 4, conSesion: bool = False) -> dict:
    """Envia pings ICMP desde el servidor.

    Args:
        destino: Host o IP.
        cantidad: Paquetes a enviar (1-10).
        conSesion: Si la peticion trae la sesion de Ajustes (necesaria para IPs internas).

    Returns:
        IP sondeada, si responde, perdida, latencias y la salida del comando.

    Raises:
        ValueError: Si los datos no son validos o el comando falla.
        SinSesionAjustes: Si el destino es interno y no hay sesion.
    """
    paquetes = _entero(cantidad, 4, 1, MAX_PAQUETES_PING, "El numero de paquetes")
    ip = validarDestino(destino, conSesion)
    proceso = _ejecutar(comandoPing(ip, paquetes), paquetes * (ESPERA_RESPUESTA_SEGUNDOS + 1) + 5)
    resumen = interpretarPing(proceso.stdout)
    return {"destino": destino.strip(), "ip": str(ip), "responde": resumen["respuestas"] > 0, **resumen, "salida": proceso.stdout.strip() or proceso.stderr.strip()}


def interpretarTraceroute(salida: str) -> list[dict]:
    """Saltos de traceroute o tracert: numero, IP (None si no contesta) y latencia."""
    saltos = []
    for linea in salida.splitlines():
        coincidencia = _SALTO.match(linea)
        if not coincidencia:
            continue
        resto = coincidencia.group(2)
        ips = [candidata for candidata in _IP_EN_TEXTO.findall(resto) if _esIp(candidata)]
        latencias = re.findall(r"([\d.]+|<1)\s*ms", resto)
        saltos.append({
            "salto": int(coincidencia.group(1)),
            "ip": ips[-1] if ips else None,
            "latenciaMs": (0.5 if latencias[0] == "<1" else float(latencias[0])) if latencias else None,
        })
    return saltos


def _esIp(texto: str) -> bool:
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False


def hacerTraceroute(destino: str, saltos: object = SALTOS_TRACEROUTE_POR_DEFECTO, conSesion: bool = False) -> dict:
    """Ruta de red desde el servidor hasta un destino.

    Args:
        destino: Host o IP.
        saltos: Numero maximo de saltos (1-30).
        conSesion: Si la peticion trae la sesion de Ajustes (necesaria para IPs internas).

    Returns:
        Lista de saltos con su IP y latencia, si se alcanzo el destino y la salida del comando.

    Raises:
        ValueError: Si los datos no son validos o el comando falla.
        SinSesionAjustes: Si el destino es interno y no hay sesion.
    """
    maximo = _entero(saltos, SALTOS_TRACEROUTE_POR_DEFECTO, 1, MAX_SALTOS_TRACEROUTE, "El numero de saltos")
    ip = validarDestino(destino, conSesion)
    proceso = _ejecutar(comandoTraceroute(ip, maximo), PLAZO_TRACEROUTE_SEGUNDOS)
    lista = interpretarTraceroute(proceso.stdout)
    return {
        "destino": destino.strip(),
        "ip": str(ip),
        "alcanzado": any(salto["ip"] == str(ip) for salto in lista),
        "saltos": lista,
        "salida": proceso.stdout.strip() or proceso.stderr.strip(),
    }


def _tablaArp() -> dict[str, str]:
    """IP -> MAC de la cache ARP de Linux, que se rellena al hacer ping a la LAN.

    Solo existe con el servidor en la red real: dentro de Docker se ve la red del contenedor.
    """
    try:
        with open(RUTA_TABLA_ARP, encoding="ascii", errors="replace") as tabla:
            filas = [linea.split() for linea in tabla.readlines()[1:]]
    except OSError:
        return {}
    return {fila[0]: fila[3].upper() for fila in filas if len(fila) >= 4 and fila[3] != "00:00:00:00:00:00"}


def _puertosAbiertos(ip: str) -> list[int]:
    abiertos = []
    for puerto in PUERTOS_BARRIDO_TCP:
        try:
            with socket.create_connection((ip, puerto), timeout=TIMEOUT_TCP_BARRIDO_SEGUNDOS):
                abiertos.append(puerto)
        except OSError:
            continue
    return abiertos


def _sondearEquipo(ip: str, modo: str) -> dict | None:
    proceso = _ejecutar(comandoPing(ipaddress.ip_address(ip), 1, 1), 5)
    resumen = interpretarPing(proceso.stdout)
    puertos = _puertosAbiertos(ip) if modo == "icmp+tcp" else []
    if not resumen["respuestas"] and not puertos:
        return None
    try:
        nombre = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        nombre = None
    return {"ip": ip, "nombre": nombre, "respondePing": resumen["respuestas"] > 0, "latenciaMs": resumen["latenciaMediaMs"], "puertosAbiertos": puertos}


def barrerRed(red: str, modo: str = "icmp", conSesion: bool = False) -> dict:
    """Descubre los equipos activos de una red local (como mucho una /24).

    Args:
        red: Red privada en CIDR (ej. 192.168.1.0/24).
        modo: ``icmp`` (solo ping) o ``icmp+tcp`` (ademas prueba puertos habituales, para
            encontrar equipos que no contestan al ping, como Windows con el firewall activo).
        conSesion: Si la peticion trae la sesion de Ajustes; es obligatoria siempre.

    Returns:
        Equipos activos con nombre, latencia, puertos abiertos y, si el servidor esta en la
        misma red fisica, su MAC y fabricante.

    Raises:
        ValueError: Si la red o el modo no son validos.
        SinSesionAjustes: Si no hay sesion de Ajustes.
    """
    if not conSesion:
        raise SinSesionAjustes("El barrido de la LAN solo esta disponible con la sesion de Ajustes iniciada")
    if modo not in MODOS_BARRIDO:
        raise ValueError(f"Modo no valido. Usa uno de: {', '.join(MODOS_BARRIDO)}")
    try:
        objetivo = ipaddress.IPv4Network((red or "").strip(), strict=False)
    except ValueError as error:
        raise ValueError(f"Red no valida (IPv4 en CIDR, ej. 192.168.1.0/24): {error}")
    if not objetivo.is_private or objetivo.is_loopback:
        raise ValueError("Solo se pueden barrer redes privadas (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)")
    if objetivo.prefixlen < PREFIJO_MINIMO_BARRIDO:
        raise ValueError(f"La red es demasiado grande: como mucho una /{PREFIJO_MINIMO_BARRIDO} (254 equipos)")
    # falla antes de lanzar 254 hilos si el servidor no tiene ping
    _ejecutable(("ping",))

    equipos = list(objetivo.hosts()) or [objetivo.network_address]
    with concurrent.futures.ThreadPoolExecutor(max_workers=HILOS_BARRIDO) as ejecutor:
        activos = [resultado for resultado in ejecutor.map(lambda ip: _sondearEquipo(str(ip), modo), equipos) if resultado]

    arp = _tablaArp()
    base = None
    for equipo in activos:
        mac = arp.get(equipo["ip"])
        equipo["mac"] = mac
        equipo["fabricante"] = None
        if mac:
            try:
                base = base or logic._cargarBaseOui()
                equipo["fabricante"] = logic.describirMac(mac, base)["fabricante"]
            except (ValueError, logic.SinBaseOui):
                pass
    activos.sort(key=lambda equipo: ipaddress.ip_address(equipo["ip"]))
    resultado = {"red": str(objetivo), "modo": modo, "equiposProbados": len(equipos), "activos": len(activos), "equipos": activos}
    if not arp:
        resultado["nota"] = "Sin MAC ni fabricante: solo se ven con WebsTools instalado con systemd en la propia LAN (no en Docker ni en Windows)"
    return resultado
