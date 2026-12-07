import ipaddress
import random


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
