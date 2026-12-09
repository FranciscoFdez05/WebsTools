import functools
import ipaddress
import os
import random
import re
import socket


def ipADecimal(ip):
    try:
        return {"ip": ip, "decimal": int(ipaddress.IPv4Address(ip))}
    except ipaddress.AddressValueError as error:
        raise ValueError(f"IP invalida: {error}")


def decimalAIp(decimal):
    try:
        decimal = int(decimal)
        return {"decimal": decimal, "ip": str(ipaddress.IPv4Address(decimal))}
    except (ValueError, ipaddress.AddressValueError):
        raise ValueError("Valor decimal invalido para una IPv4")


def _rangoDeHosts(red):
    """Primer host, ultimo host y numero de hosts utilizables de una red, sin recorrerla.

    list(red.hosts()) con un /8 o un IPv6 /64 agotaba CPU y memoria, asi que se calcula con
    aritmetica sobre las direcciones. Los /31 y /32 de IPv4 (RFC 3021) y los /127 y /128 de
    IPv6 (RFC 6164) no reservan direcciones de red ni de broadcast: todas son utilizables.

    Args:
        red: Red IPv4 o IPv6 ya validada.

    Returns:
        Tupla (primerHost, ultimoHost, cantidad) con None en los extremos si no hay hosts.
    """
    inicio = int(red.network_address)
    fin = int(red.broadcast_address)
    direccionMaxima = red.max_prefixlen
    if red.prefixlen >= direccionMaxima - 1:
        primero, ultimo = inicio, fin
    elif red.version == 4:
        primero, ultimo = inicio + 1, fin - 1
    else:
        # IPv6 no tiene broadcast: solo se reserva la direccion de red (anycast del router)
        primero, ultimo = inicio + 1, fin

    if ultimo < primero:
        return None, None, 0
    return type(red.network_address)(primero), type(red.network_address)(ultimo), ultimo - primero + 1


def calcularSubred(cidr):
    try:
        red = ipaddress.ip_network(cidr, strict=False)
    except ValueError as error:
        raise ValueError(f"CIDR invalido: {error}")

    primerHost, ultimoHost, numHosts = _rangoDeHosts(red)
    return {
        "direccionRed": str(red.network_address),
        "mascara": str(red.netmask),
        "broadcast": str(red.broadcast_address),
        "prefijo": red.prefixlen,
        "numHostsUtilizables": numHosts,
        "primerHost": str(primerHost) if primerHost is not None else None,
        "ultimoHost": str(ultimoHost) if ultimoHost is not None else None,
        "version": red.version,
    }


def validarIp(ip):
    try:
        direccion = ipaddress.ip_address(ip)
        return {"ip": ip, "valida": True, "version": direccion.version, "privada": direccion.is_private}
    except ValueError:
        return {"ip": ip, "valida": False, "version": None, "privada": None}


def calcularWildcard(cidr):
    try:
        red = ipaddress.ip_network(cidr, strict=False)
    except ValueError as error:
        raise ValueError(f"CIDR invalido: {error}")
    wildcard = type(red.network_address)(int(red.hostmask))
    return {"cidr": str(red), "mascara": str(red.netmask), "wildcard": str(wildcard)}


def generarMacAleatoria():
    octetos = [0x02, random.randint(0, 255), random.randint(0, 255), random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)]
    mac = ":".join(f"{octeto:02x}" for octeto in octetos)
    return {"mac": mac}


def ipv4AIpv6(ipv4):
    try:
        direccion = ipaddress.IPv4Address(ipv4)
    except ipaddress.AddressValueError as error:
        raise ValueError(f"IPv4 invalida: {error}")
    mapeada = ipaddress.IPv6Address(f"::ffff:{direccion}")
    return {"ipv4": str(direccion), "ipv6": str(mapeada)}


def ipv6AIpv4(ipv6):
    try:
        direccion = ipaddress.IPv6Address(ipv6)
    except ipaddress.AddressValueError as error:
        raise ValueError(f"IPv6 invalida: {error}")
    if direccion.ipv4_mapped is None:
        raise ValueError("La direccion IPv6 no es una direccion mapeada IPv4 (::ffff:a.b.c.d)")
    return {"ipv6": str(direccion), "ipv4": str(direccion.ipv4_mapped)}


# --- Wake-on-LAN, fabricante por MAC y planificacion de direccionamiento ---------------------

PUERTO_WOL_POR_DEFECTO = 9
BROADCAST_WOL_POR_DEFECTO = "255.255.255.255"
RUTA_BASE_OUI = os.path.join(os.path.dirname(__file__), "oui.txt")
# longitudes de los prefijos del IEEE en digitos hexadecimales: MA-S, MA-M y MA-L. Se prueba
# del mas largo al mas corto porque los bloques MA-M y MA-S viven dentro de un MA-L generico
LONGITUDES_OUI = (9, 7, 6)
MAX_MACS_POR_CONSULTA = 500
MAX_SUBREDES_VLSM = 256
MAX_ENTRADAS_CIDR = 10_000
MAX_IPS_A_COMPROBAR = 1_000
MAX_RANGOS_A_COMPROBAR = 5_000
_SEPARADORES_MAC = re.compile(r"[\s:.\-]")
_LINEA_VLSM = re.compile(r"^\s*(?:(?P<nombre>[^:=,]+?)\s*[:=,]\s*)?(?P<hosts>\d+)\s*$")


class SinBaseOui(RuntimeError):
    """La base de fabricantes no esta en el servidor (se regenera con tools/generar_oui.py)."""


def _normalizarMac(texto: str) -> str:
    """Pasa una MAC en cualquier notacion habitual a 12 digitos hexadecimales en mayusculas.

    Acepta separadores ``:``, ``-``, ``.`` o ninguno (AA:BB:CC:DD:EE:FF, aabb.ccdd.eeff...).

    Args:
        texto: MAC tal como la escribe el usuario.

    Returns:
        La MAC sin separadores, en mayusculas.

    Raises:
        ValueError: Si no son exactamente 12 digitos hexadecimales.
    """
    limpia = _SEPARADORES_MAC.sub("", texto or "").upper()
    if len(limpia) != 12 or any(caracter not in "0123456789ABCDEF" for caracter in limpia):
        raise ValueError(f"MAC invalida: {texto!r} (ej. AA:BB:CC:DD:EE:FF)")
    return limpia


def _formatearMac(mac: str) -> str:
    return ":".join(mac[posicion:posicion + 2] for posicion in range(0, 12, 2))


def _esDestinoWolPermitido(direccion: ipaddress.IPv4Address) -> bool:
    """El paquete magico solo tiene sentido dentro de la red local.

    Sin esta restriccion la herramienta serviria para lanzar datagramas UDP desde el servidor
    hacia cualquier IP publica.
    """
    return direccion == ipaddress.IPv4Address(BROADCAST_WOL_POR_DEFECTO) or direccion.is_private


def _seEjecutaEnDocker() -> bool:
    # Docker crea este fichero en la raiz de todo contenedor
    return os.path.exists("/.dockerenv")


def construirPaqueteMagico(mac: str) -> bytes:
    """Paquete magico de Wake-on-LAN: 6 bytes 0xFF seguidos de 16 repeticiones de la MAC.

    Args:
        mac: MAC del equipo a despertar, en cualquier notacion habitual.

    Returns:
        Los 102 bytes del paquete.

    Raises:
        ValueError: Si la MAC no es valida.
    """
    return b"\xff" * 6 + bytes.fromhex(_normalizarMac(mac)) * 16


def enviarWakeOnLan(mac: str, broadcast: str = "", puerto: object = "") -> dict:
    """Envia un paquete magico por UDP para encender un equipo de la LAN.

    Args:
        mac: MAC de la tarjeta de red del equipo a despertar.
        broadcast: Direccion de destino; por defecto 255.255.255.255. Suele funcionar mejor
            la de broadcast de la subred (ej. 192.168.1.255).
        puerto: Puerto UDP, normalmente 9 (o 7).

    Returns:
        Datos del envio y, si el servidor corre en Docker, un aviso de que el paquete no sale
        de la red del contenedor.

    Raises:
        ValueError: Si la MAC, la direccion o el puerto no son validos, o si el envio falla.
    """
    paquete = construirPaqueteMagico(mac)
    try:
        destino = ipaddress.IPv4Address((broadcast or BROADCAST_WOL_POR_DEFECTO).strip())
    except ipaddress.AddressValueError:
        raise ValueError("La direccion de broadcast debe ser una IPv4 (ej. 192.168.1.255)")
    if not _esDestinoWolPermitido(destino):
        raise ValueError("El destino debe ser 255.255.255.255 o una direccion de la red local")
    try:
        numeroPuerto = int(str(puerto).strip() or PUERTO_WOL_POR_DEFECTO)
    except ValueError:
        raise ValueError("El puerto debe ser un numero")
    if not 1 <= numeroPuerto <= 65535:
        raise ValueError("El puerto debe estar entre 1 y 65535")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conexion:
            conexion.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            conexion.sendto(paquete, (str(destino), numeroPuerto))
    except OSError as error:
        raise ValueError(f"No se pudo enviar el paquete: {error}")

    resultado = {
        "mac": _formatearMac(_normalizarMac(mac)),
        "destino": str(destino),
        "puerto": numeroPuerto,
        "bytesEnviados": len(paquete),
        "enviado": True,
        "nota": "UDP no confirma la entrega: si el equipo no arranca, revisa que tenga WoL activado en la BIOS y en la tarjeta de red.",
    }
    if _seEjecutaEnDocker():
        resultado["aviso"] = (
            "WebsTools corre en Docker con red bridge: el broadcast se queda en la red del contenedor "
            "y no llega a la LAN. Wake-on-LAN solo funciona instalado con systemd (install.sh)."
        )
    return resultado


@functools.lru_cache(maxsize=1)
def _cargarBaseOui() -> dict[str, str]:
    """Lee la base de fabricantes una sola vez por proceso.

    Raises:
        SinBaseOui: Si el fichero no existe.
    """
    try:
        with open(RUTA_BASE_OUI, encoding="utf-8") as fichero:
            return dict(linea.rstrip("\n").split("\t", 1) for linea in fichero if "\t" in linea)
    except FileNotFoundError:
        raise SinBaseOui("Falta la base de fabricantes (categories/redes/oui.txt); generala con tools/generar_oui.py")


def _buscarFabricante(mac: str, base: dict[str, str]) -> tuple[str | None, str | None]:
    for longitud in LONGITUDES_OUI:
        fabricante = base.get(mac[:longitud])
        if fabricante:
            return mac[:longitud], fabricante
    return None, None


def describirMac(texto: str, base: dict[str, str]) -> dict:
    """Fabricante y tipo de una MAC.

    Args:
        texto: MAC en cualquier notacion habitual.
        base: Base OUI (prefijo -> fabricante).

    Returns:
        MAC normalizada, prefijo y fabricante (None si no consta) y los bits de tipo.

    Raises:
        ValueError: Si la MAC no es valida.
    """
    mac = _normalizarMac(texto)
    primerOcteto = int(mac[:2], 16)
    administradaLocalmente = bool(primerOcteto & 0b10)
    prefijo, fabricante = _buscarFabricante(mac, base)
    resultado = {
        "mac": _formatearMac(mac),
        "prefijo": prefijo,
        "fabricante": fabricante,
        "multicast": bool(primerOcteto & 0b1),
        "administradaLocalmente": administradaLocalmente,
    }
    if fabricante is None and administradaLocalmente:
        # moviles y portatiles usan MAC aleatorias por red para no ser rastreados
        resultado["nota"] = "MAC administrada localmente: suele ser aleatoria (privacidad del movil o del SO) o de una maquina virtual"
    return resultado


def buscarFabricantesMac(texto: str) -> dict:
    """Fabricante de una o varias MAC, una por linea.

    Args:
        texto: Una MAC por linea (o separadas por comas).

    Returns:
        Lista de resultados por MAC; las invalidas llevan su error.

    Raises:
        ValueError: Si no hay ninguna MAC o hay demasiadas.
        SinBaseOui: Si falta la base de fabricantes.
    """
    entradas = [linea.strip() for linea in re.split(r"[\n,;]", texto or "") if linea.strip()]
    if not entradas:
        raise ValueError("Indica al menos una MAC")
    if len(entradas) > MAX_MACS_POR_CONSULTA:
        raise ValueError(f"Maximo {MAX_MACS_POR_CONSULTA} MAC por consulta")
    base = _cargarBaseOui()
    resultados = []
    for entrada in entradas:
        try:
            resultados.append(describirMac(entrada, base))
        except ValueError as error:
            resultados.append({"mac": entrada, "error": str(error)})
    return {"total": len(resultados), "resultados": resultados}


def _parsearRequisitosVlsm(texto: str) -> list[tuple[str, int]]:
    """Lee las subredes pedidas: una por linea, ``nombre: hosts`` o solo ``hosts``.

    Raises:
        ValueError: Si una linea no se entiende, pide cero hosts o hay demasiadas.
    """
    requisitos = []
    for numeroLinea, linea in enumerate((texto or "").splitlines(), start=1):
        if not linea.strip():
            continue
        coincidencia = _LINEA_VLSM.match(linea)
        if not coincidencia:
            raise ValueError(f"Linea {numeroLinea} no valida: {linea.strip()!r} (formato: nombre: hosts)")
        hosts = int(coincidencia.group("hosts"))
        if hosts < 1:
            raise ValueError(f"Linea {numeroLinea}: cada subred necesita al menos 1 host")
        nombre = (coincidencia.group("nombre") or f"Subred {len(requisitos) + 1}").strip()
        requisitos.append((nombre, hosts))
    if not requisitos:
        raise ValueError("Indica al menos una subred con el numero de hosts")
    if len(requisitos) > MAX_SUBREDES_VLSM:
        raise ValueError(f"Maximo {MAX_SUBREDES_VLSM} subredes")
    return requisitos


def _prefijoParaHosts(hosts: int) -> int:
    """Prefijo IPv4 mas largo que da cabida a ``hosts`` equipos (mas red y broadcast)."""
    if hosts == 1:
        return 32
    if hosts == 2:
        # RFC 3021: un /31 sirve para un enlace punto a punto sin direcciones reservadas
        return 31
    return 32 - (hosts + 1).bit_length()


def calcularVlsm(redBase: str, requisitos: str) -> dict:
    """Reparte una red IPv4 en subredes de tamano variable (VLSM).

    Se asignan de mayor a menor, que es como se evita la fragmentacion: cada bloque queda
    alineado a su propio tamano y los pequenos rellenan los huecos al final.

    Args:
        redBase: Red a repartir en CIDR (ej. 192.168.1.0/24).
        requisitos: Una subred por linea, ``nombre: hosts``.

    Returns:
        Las subredes asignadas, las direcciones usadas y las que quedan libres.

    Raises:
        ValueError: Si la red no es IPv4 valida o las subredes no caben.
    """
    try:
        red = ipaddress.IPv4Network((redBase or "").strip(), strict=False)
    except ValueError as error:
        raise ValueError(f"Red base invalida (solo IPv4): {error}")
    pedidas = _parsearRequisitosVlsm(requisitos)
    if any(hosts > red.num_addresses for _, hosts in pedidas):
        raise ValueError(f"Alguna subred pide mas hosts de los que caben en {red}")

    asignadas = []
    siguiente = int(red.network_address)
    fin = int(red.broadcast_address)
    for nombre, hosts in sorted(pedidas, key=lambda par: par[1], reverse=True):
        prefijo = _prefijoParaHosts(hosts)
        subred = ipaddress.IPv4Network((siguiente, prefijo))
        if int(subred.broadcast_address) > fin:
            raise ValueError(f"No cabe '{nombre}' ({hosts} hosts): la red {red} se queda sin espacio")
        primerHost, ultimoHost, utilizables = _rangoDeHosts(subred)
        asignadas.append({
            "nombre": nombre,
            "hostsPedidos": hosts,
            "subred": str(subred),
            "mascara": str(subred.netmask),
            "primerHost": str(primerHost),
            "ultimoHost": str(ultimoHost),
            "broadcast": str(subred.broadcast_address) if prefijo < 31 else None,
            "hostsUtilizables": utilizables,
            "desperdicio": utilizables - hosts,
        })
        siguiente = int(subred.broadcast_address) + 1

    usadas = siguiente - int(red.network_address)
    return {
        "redBase": str(red),
        "subredes": asignadas,
        "direccionesUsadas": usadas,
        "direccionesLibres": red.num_addresses - usadas,
        "siguienteLibre": str(ipaddress.IPv4Address(siguiente)) if siguiente <= fin else None,
    }


def _parsearEntradaRed(entrada: str) -> list:
    """Convierte una IP, un CIDR o un rango ``inicio-fin`` en una lista de redes.

    Raises:
        ValueError: Si la entrada no es ninguna de las tres cosas.
    """
    if "-" in entrada:
        inicio, _, fin = entrada.partition("-")
        try:
            primera = ipaddress.ip_address(inicio.strip())
            ultima = ipaddress.ip_address(fin.strip())
            return list(ipaddress.summarize_address_range(primera, ultima))
        except (ValueError, TypeError) as error:
            raise ValueError(f"Rango invalido {entrada!r}: {error}")
    try:
        return [ipaddress.ip_network(entrada, strict=False)]
    except ValueError:
        raise ValueError(f"Entrada invalida {entrada!r}: usa una IP, un CIDR o un rango inicio-fin")


def _leerEntradasRed(texto: str, maximo: int) -> list[str]:
    entradas = [parte.strip() for parte in re.split(r"[\n,;]", texto or "") if parte.strip() and not parte.strip().startswith("#")]
    if not entradas:
        raise ValueError("No hay ninguna entrada")
    if len(entradas) > maximo:
        raise ValueError(f"Maximo {maximo} entradas")
    return entradas


def agregarCidrs(texto: str) -> dict:
    """Une una lista de IPs, CIDRs y rangos en el menor numero de bloques CIDR.

    Quita los duplicados, los bloques contenidos en otros y junta los contiguos; util para
    simplificar listas de firewall o de bloqueo.

    Args:
        texto: Una entrada por linea (o separadas por comas). Las lineas con # se ignoran.

    Returns:
        Los bloques resultantes por version de IP y el total de direcciones cubiertas.

    Raises:
        ValueError: Si alguna entrada no es valida o hay demasiadas.
    """
    redes = {4: [], 6: []}
    for entrada in _leerEntradasRed(texto, MAX_ENTRADAS_CIDR):
        for red in _parsearEntradaRed(entrada):
            redes[red.version].append(red)
    totalEntrada = len(redes[4]) + len(redes[6])
    agregadas = {version: list(ipaddress.collapse_addresses(lista)) for version, lista in redes.items()}
    return {
        "bloquesEntrada": totalEntrada,
        "bloquesResultado": len(agregadas[4]) + len(agregadas[6]),
        "ipv4": [str(red) for red in agregadas[4]],
        "ipv6": [str(red) for red in agregadas[6]],
        "direccionesIpv4": sum(red.num_addresses for red in agregadas[4]),
        "resultado": "\n".join(str(red) for red in agregadas[4] + agregadas[6]),
    }


def comprobarIpsEnRangos(ips: str, rangos: str) -> dict:
    """Indica, para cada IP, en que rangos de una lista esta incluida.

    Args:
        ips: Una IP por linea (o separadas por comas).
        rangos: Una IP, CIDR o rango ``inicio-fin`` por linea; las lineas con # se ignoran.

    Returns:
        Por cada IP, si esta dentro de algun rango y en cuales.

    Raises:
        ValueError: Si alguna IP o rango no es valido o hay demasiados.
    """
    # cada rango se reduce a (version, primera, ultima) en enteros: comparar enteros es mucho
    # mas barato que "ip in red" para miles de combinaciones
    intervalos = []
    for entrada in _leerEntradasRed(rangos, MAX_RANGOS_A_COMPROBAR):
        for red in _parsearEntradaRed(entrada):
            intervalos.append((red.version, int(red.network_address), int(red.broadcast_address), entrada))

    resultados = []
    for texto in _leerEntradasRed(ips, MAX_IPS_A_COMPROBAR):
        try:
            direccion = ipaddress.ip_address(texto)
        except ValueError:
            resultados.append({"ip": texto, "error": "IP invalida"})
            continue
        valor = int(direccion)
        coincidencias = list(dict.fromkeys(
            origen for version, primera, ultima, origen in intervalos
            if version == direccion.version and primera <= valor <= ultima
        ))
        resultados.append({"ip": texto, "incluida": bool(coincidencias), "rangos": coincidencias})

    return {
        "totalIps": len(resultados),
        "incluidas": sum(1 for resultado in resultados if resultado.get("incluida")),
        "resultados": resultados,
    }
