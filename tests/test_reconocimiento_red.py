"""Tests del reconocimiento de red (categories/redes/reconocimiento.py).

Los parsers se prueban con mensajes con el formato real de cada protocolo. La parte de red
usa servidores TCP y UDP en 127.0.0.1 levantados por el propio test, asi que se ejercitan los
sockets de verdad sin enviar nada fuera de la maquina. nmap y ping se sustituyen por un doble.
"""

import ipaddress
import socket
import struct
import subprocess
import threading

import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import pytest

import acceso_ajustes
from app import app, limiter
from categories.redes import diagnostico, reconocimiento

SALIDA_PING_WINDOWS = """\
Haciendo ping a 192.168.1.10 con 32 bytes de datos:
Respuesta desde 192.168.1.10: bytes=32 tiempo<1m TTL=128
Respuesta desde 192.168.1.10: bytes=32 tiempo<1m TTL=128
"""
SALIDA_PING_LINUX = """\
64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.2 ms
64 bytes from 8.8.8.8: icmp_seq=2 ttl=116 time=15.8 ms
"""
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
<host><status state="up" reason="user-set"/>
<address addr="45.33.32.156" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="6.6.1p1" extrainfo="Ubuntu 2ubuntu2.13" ostype="Linux"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.7"/></port>
<port protocol="tcp" portid="443"><state state="filtered"/><service name="https"/></port>
</ports></host>
<runstats><finished elapsed="7.21" summary="Nmap done: 1 IP address (1 host up) scanned in 7.21 seconds"/></runstats>
</nmaprun>
"""


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def comandosFalsos(monkeypatch):
    """Simula Linux con ping y nmap instalados; las salidas se fijan en cada test."""
    ejecutados = []
    salidas = {"ping": SALIDA_PING_LINUX, "nmap": NMAP_XML}

    def ejecutar(comando, **opciones):
        ejecutados.append((comando, opciones))
        return subprocess.CompletedProcess(comando, 0, stdout=salidas[comando[0].rsplit("/", 1)[-1]], stderr="")

    monkeypatch.setattr(diagnostico, "ES_WINDOWS", False)
    monkeypatch.setattr(diagnostico.shutil, "which", lambda nombre: f"/usr/bin/{nombre}")
    monkeypatch.setattr(diagnostico.subprocess, "run", ejecutar)
    return {"ejecutados": ejecutados, "salidas": salidas}


def _servidorTcp(respuesta, esperarPeticion: bool) -> tuple[int, threading.Thread]:
    """Servidor de una conexion que saluda nada mas aceptar o contesta tras recibir algo."""
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.bind(("127.0.0.1", 0))
    servidor.listen(1)

    def atender():
        with servidor:
            conexion, _ = servidor.accept()
            with conexion:
                if esperarPeticion:
                    conexion.recv(1024)
                conexion.sendall(respuesta)

    hilo = threading.Thread(target=atender, daemon=True)
    hilo.start()
    return servidor.getsockname()[1], hilo


def _respuestaNbstat(idTransaccion: int, nombres: list[tuple[str, int, bool]], mac: bytes) -> bytes:
    nombre = reconocimiento.consultaNbstat(idTransaccion)[12:-4]
    cabecera = struct.pack(">HHHHHH", idTransaccion, 0x8400, 0, 1, 0, 0)
    tabla = b"".join(
        texto.ljust(15).encode("ascii") + bytes([sufijo]) + struct.pack(">H", 0x8400 if grupo else 0x0400)
        for texto, sufijo, grupo in nombres
    )
    datos = bytes([len(nombres)]) + tabla + mac + b"\x00" * 40
    return cabecera + nombre + struct.pack(">HHIH", 0x21, 1, 0, len(datos)) + datos


# --- banners --------------------------------------------------------------


@pytest.mark.parametrize("datos, servicio, software", [
    (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "SSH", "OpenSSH_9.6p1"),
    (b"HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.24.0\r\n\r\n", "HTTP", "nginx/1.24.0"),
    (b"HTTP/1.0 404 Not Found\r\n\r\n", "HTTP", "HTTP/1.0 404 Not Found"),
    (b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", "SMTP", "mail.example.com ESMTP Postfix (Ubuntu)"),
    (b"220 (vsFTPd 3.0.5)\r\n", "FTP", "(vsFTPd 3.0.5)"),
    (b"+OK Dovecot ready.\r\n", "POP3", "Dovecot ready."),
    (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "IMAP", "[CAPABILITY IMAP4rev1] Dovecot ready."),
    (b"-NOAUTH Authentication required.\r\n", "Redis", "Authentication required."),
    (b"RFB 003.008\n", "VNC", "RFB 003.008"),
    (b"J\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00\x08\x00\x00\x00", "MySQL/MariaDB", "8.0.36-0ubuntu0.22.04.1"),
    (b"\x00\x01\x02basura", None, None),
])
def test_identificarServicio(datos, servicio, software):
    assert reconocimiento.identificarServicio(datos) == {"servicio": servicio, "software": software}


def test_leerBanners_saludoYSondaHttp(monkeypatch):
    monkeypatch.setattr(reconocimiento, "ESPERA_BANNER_SEGUNDOS", 0.5)
    puertoSsh, hiloSsh = _servidorTcp(b"SSH-2.0-OpenSSH_9.6\r\n", esperarPeticion=False)
    puertoHttp, hiloHttp = _servidorTcp(b"HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n", esperarPeticion=True)

    resultado = reconocimiento.leerBanners("127.0.0.1", f"{puertoSsh},{puertoHttp}", conSesion=True)
    hiloSsh.join(2)
    hiloHttp.join(2)

    porPuerto = {fila["puerto"]: fila for fila in resultado["puertos"]}
    assert resultado["abiertos"] == 2
    assert porPuerto[puertoSsh]["servicio"] == "SSH"
    assert porPuerto[puertoSsh]["sonda"] is None
    assert porPuerto[puertoHttp]["sonda"] == "HTTP HEAD"
    assert porPuerto[puertoHttp]["software"] == "Caddy"


def test_leerBanners_puertoCerrado():
    with socket.socket() as libre:
        libre.bind(("127.0.0.1", 0))
        puerto = libre.getsockname()[1]

    resultado = reconocimiento.leerBanners("127.0.0.1", str(puerto), conSesion=True)

    assert resultado["abiertos"] == 0
    assert resultado["puertos"][0]["abierto"] is False


@pytest.mark.parametrize("puertos", ["", "abc", "1-21", "0"])
def test_leerBanners_puertosInvalidos(puertos):
    with pytest.raises(ValueError):
        reconocimiento.leerBanners("8.8.8.8", puertos)


def test_leerBanners_redInternaPideSesion():
    with pytest.raises(diagnostico.SinSesionAjustes):
        reconocimiento.leerBanners("192.168.1.1", "22")


# --- SSDP y mDNS ----------------------------------------------------------


def test_interpretarRespuestaSsdp():
    datos = (
        b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n"
        b"SERVER: Linux/5.4 UPnP/1.1 MiniUPnPd/2.3\r\nST: upnp:rootdevice\r\nUSN: uuid:abc::upnp:rootdevice\r\n\r\n"
    )

    assert reconocimiento.interpretarRespuestaSsdp(datos) == {
        "location": "http://192.168.1.1:5000/rootDesc.xml",
        "server": "Linux/5.4 UPnP/1.1 MiniUPnPd/2.3",
        "st": "upnp:rootdevice",
        "usn": "uuid:abc::upnp:rootdevice",
    }


def _respuestaMdns() -> bytes:
    mensaje = dns.message.Message(id=0)
    mensaje.flags = 0x8400
    mensaje.answer.append(dns.rrset.from_text("_ipp._tcp.local.", 120, "IN", "PTR", "Impresora\\032Salon._ipp._tcp.local."))
    mensaje.additional.append(dns.rrset.from_text("Impresora\\032Salon._ipp._tcp.local.", 120, "IN", "SRV", "0 0 631 impresora.local."))
    mensaje.additional.append(dns.rrset.from_text("impresora.local.", 120, "IN", "A", "192.168.1.50"))
    return mensaje.to_wire()


def test_consultaMdnsPreguntaTodosLosTipos():
    mensaje = dns.message.from_wire(reconocimiento.consultaMdns())

    assert [pregunta.name.to_text() for pregunta in mensaje.question] == list(reconocimiento.TIPOS_MDNS)
    assert all(pregunta.rdtype == dns.rdatatype.PTR for pregunta in mensaje.question)


def test_interpretarRespuestaMdns():
    anuncio = reconocimiento.interpretarRespuestaMdns(_respuestaMdns())

    assert anuncio["nombres"] == {"impresora.local"}
    assert anuncio["servicios"] == {"Impresora Salon._ipp._tcp.local", "Impresora Salon._ipp._tcp.local (puerto 631)"}


def test_interpretarRespuestaMdns_basura():
    with pytest.raises(ValueError):
        reconocimiento.interpretarRespuestaMdns(b"\x01\x02")


def _respondedorUdp(respuesta: bytes) -> tuple[tuple[str, int], threading.Thread]:
    servidor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    servidor.bind(("127.0.0.1", 0))
    servidor.settimeout(3)

    def atender():
        with servidor:
            try:
                _, origen = servidor.recvfrom(9000)
            except socket.timeout:
                return
            servidor.sendto(respuesta, origen)

    hilo = threading.Thread(target=atender, daemon=True)
    hilo.start()
    return servidor.getsockname(), hilo


def test_descubrirServicios_agrupaSsdpYMdnsPorIp(monkeypatch):
    ssdp = b"HTTP/1.1 200 OK\r\nSERVER: MiniUPnPd/2.3\r\nST: upnp:rootdevice\r\n\r\n"
    grupoSsdp, hiloSsdp = _respondedorUdp(ssdp)
    grupoMdns, hiloMdns = _respondedorUdp(_respuestaMdns())
    monkeypatch.setattr(reconocimiento, "GRUPO_SSDP", grupoSsdp)
    monkeypatch.setattr(reconocimiento, "GRUPO_MDNS", grupoMdns)

    resultado = reconocimiento.descubrirServicios(1, conSesion=True)
    hiloSsdp.join(2)
    hiloMdns.join(2)

    assert resultado["equipos"] == 1
    equipo = resultado["dispositivos"][0]
    assert equipo["ip"] == "127.0.0.1"
    assert equipo["protocolos"] == ["SSDP", "mDNS"]
    assert equipo["nombres"] == ["impresora.local"]
    assert "upnp:rootdevice" in equipo["servicios"]
    assert equipo["ssdp"] == [{"server": "MiniUPnPd/2.3", "st": "upnp:rootdevice"}]


def test_descubrirServicios_sinRespuestasAvisa(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as mudo:
        mudo.bind(("127.0.0.1", 0))
        monkeypatch.setattr(reconocimiento, "GRUPO_SSDP", mudo.getsockname())
        monkeypatch.setattr(reconocimiento, "GRUPO_MDNS", mudo.getsockname())
        resultado = reconocimiento.descubrirServicios(1, conSesion=True)

    assert resultado["equipos"] == 0
    assert "Docker" in resultado["nota"]


def test_descubrirServicios_sinSesion():
    with pytest.raises(diagnostico.SinSesionAjustes):
        reconocimiento.descubrirServicios(1)


@pytest.mark.parametrize("espera", ["0", "11", "x"])
def test_descubrirServicios_esperaInvalida(espera):
    with pytest.raises(ValueError):
        reconocimiento.descubrirServicios(espera, conSesion=True)


# --- NetBIOS --------------------------------------------------------------


def test_consultaNbstatCodificaElComodin():
    consulta = reconocimiento.consultaNbstat(0x1234)

    assert consulta[:2] == b"\x12\x34"
    assert consulta[12:14] == b"\x20C"
    assert consulta[13:45] == b"CK" + b"AA" * 15
    assert consulta[-4:] == b"\x00\x21\x00\x01"


def test_interpretarNbstat():
    datos = _respuestaNbstat(7, [("PC-OFICINA", 0x00, False), ("WORKGROUP", 0x00, True), ("PC-OFICINA", 0x20, False), ("ANA", 0x03, False)], bytes.fromhex("B827EB112233"))

    resultado = reconocimiento.interpretarNbstat(datos)

    assert resultado["equipo"] == "PC-OFICINA"
    assert resultado["grupo"] == "WORKGROUP"
    assert resultado["usuario"] == "ANA"
    assert resultado["comparteArchivos"] is True
    assert resultado["mac"] == "B8:27:EB:11:22:33"
    assert resultado["nombres"][1] == {"nombre": "WORKGROUP", "sufijo": "<00>", "grupo": True}


def test_interpretarNbstat_sambaOcultaLaMac():
    datos = _respuestaNbstat(7, [("NAS", 0x00, False)], b"\x00" * 6)

    assert reconocimiento.interpretarNbstat(datos)["mac"] is None


def test_interpretarNbstat_truncada():
    with pytest.raises(ValueError):
        reconocimiento.interpretarNbstat(_respuestaNbstat(7, [("NAS", 0x00, False)], b"\x00" * 6)[:60])


def test_consultarNetbios_respondedorLocal(monkeypatch):
    servidor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    servidor.bind(("127.0.0.1", 0))
    servidor.settimeout(3)

    def atender():
        with servidor:
            consulta, origen = servidor.recvfrom(1024)
            idTransaccion = struct.unpack_from(">H", consulta)[0]
            # una respuesta con otro id (de otra consulta) se tiene que ignorar
            servidor.sendto(_respuestaNbstat(idTransaccion ^ 1, [("INTRUSO", 0x00, False)], b"\x00" * 6), origen)
            servidor.sendto(_respuestaNbstat(idTransaccion, [("NAS", 0x00, False), ("CASA", 0x00, True)], bytes.fromhex("B827EB112233")), origen)

    hilo = threading.Thread(target=atender, daemon=True)
    hilo.start()
    monkeypatch.setattr(reconocimiento, "PUERTO_NETBIOS", servidor.getsockname()[1])
    monkeypatch.setattr(reconocimiento, "_objetivosNetbios", lambda objetivo: [ipaddress.IPv4Address("127.0.0.1")])
    monkeypatch.setattr(reconocimiento.logic, "_cargarBaseOui", lambda: {"B827EB": "Raspberry Pi Foundation"})

    resultado = reconocimiento.consultarNetbios("192.168.1.0/24", 1, conSesion=True)
    hilo.join(2)

    assert resultado["encontrados"] == 1
    equipo = resultado["equipos"][0]
    assert (equipo["equipo"], equipo["grupo"], equipo["mac"]) == ("NAS", "CASA", "B8:27:EB:11:22:33")
    assert equipo["fabricante"] == "Raspberry Pi Foundation"


@pytest.mark.parametrize("objetivo", ["", "8.8.8.8", "192.168.0.0/16", "127.0.0.1", "no-es-ip"])
def test_consultarNetbios_objetivosInvalidos(objetivo):
    with pytest.raises(ValueError):
        reconocimiento.consultarNetbios(objetivo, 1, conSesion=True)


def test_objetivosNetbios_unaIpYUnaRed():
    assert reconocimiento._objetivosNetbios("192.168.1.20") == [ipaddress.IPv4Address("192.168.1.20")]
    assert len(reconocimiento._objetivosNetbios("10.0.0.0/24")) == 254


def test_consultarNetbios_sinSesion():
    with pytest.raises(diagnostico.SinSesionAjustes):
        reconocimiento.consultarNetbios("192.168.1.20")


# --- TTL ------------------------------------------------------------------


@pytest.mark.parametrize("ttl, inicial, saltos, sistema", [
    (64, 64, 0, "Linux"),
    (57, 64, 7, "Linux"),
    (128, 128, 0, "Windows"),
    (117, 128, 11, "Windows"),
    (250, 255, 5, "router"),
    (30, 32, 2, "Windows muy antiguo"),
])
def test_estimarSistemaPorTtl(ttl, inicial, saltos, sistema):
    resultado = reconocimiento.estimarSistemaPorTtl(ttl)

    assert (resultado["ttlInicial"], resultado["saltos"]) == (inicial, saltos)
    assert sistema in resultado["sistema"]


@pytest.mark.parametrize("ttl", [0, 256])
def test_estimarSistemaPorTtl_fueraDeRango(ttl):
    with pytest.raises(ValueError):
        reconocimiento.estimarSistemaPorTtl(ttl)


def test_huellaPorTtl_usaElMayorTtl(comandosFalsos):
    resultado = reconocimiento.huellaPorTtl("8.8.8.8")

    comando, opciones = comandosFalsos["ejecutados"][0]
    assert comando[0] == "/usr/bin/ping" and comando[-1] == "8.8.8.8"
    assert "shell" not in opciones
    assert (resultado["ttlObservado"], resultado["ttlInicial"], resultado["saltos"]) == (117, 128, 11)
    assert resultado["sistema"] == "Windows"


def test_huellaPorTtl_salidaWindowsEnCastellano(comandosFalsos):
    comandosFalsos["salidas"]["ping"] = SALIDA_PING_WINDOWS

    resultado = reconocimiento.huellaPorTtl("192.168.1.10", conSesion=True)

    assert resultado["ttlObservado"] == 128 and resultado["respuestas"] == 2


def test_huellaPorTtl_sinRespuesta(comandosFalsos):
    comandosFalsos["salidas"]["ping"] = "1 packets transmitted, 0 received, 100% packet loss"

    with pytest.raises(ValueError, match="no ha respondido"):
        reconocimiento.huellaPorTtl("8.8.8.8")


# --- nmap -----------------------------------------------------------------


def test_interpretarNmapXml():
    resultado = reconocimiento.interpretarNmapXml(NMAP_XML)

    assert resultado["estadoHost"] == "up"
    assert resultado["abiertos"] == 2
    assert resultado["filtradosOCerrados"] == 1
    assert resultado["sistemasDetectados"] == ["Linux"]
    assert resultado["puertos"][0] == {
        "puerto": 22, "protocolo": "tcp", "estado": "open", "servicio": "ssh",
        "version": "OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13", "sistema": "Linux",
    }
    assert resultado["duracionSegundos"] == 7.21


@pytest.mark.parametrize("xml", ["no es xml", "<otro/>"])
def test_interpretarNmapXml_invalido(xml):
    with pytest.raises(ValueError):
        reconocimiento.interpretarNmapXml(xml)


def test_escanearConNmap_perfilServicios(comandosFalsos):
    resultado = reconocimiento.escanearConNmap("45.33.32.156", "servicios")

    comando, opciones = comandosFalsos["ejecutados"][0]
    assert comando == ["/usr/bin/nmap", *reconocimiento.ARGUMENTOS_BASE_NMAP, *reconocimiento.PERFILES_NMAP["servicios"], "45.33.32.156"]
    assert "shell" not in opciones
    assert resultado["abiertos"] == 2
    assert resultado["comando"].startswith("nmap -sT")


def test_escanearConNmap_puertosIndicadosEIpv6(comandosFalsos):
    reconocimiento.escanearConNmap("2001:4860:4860::8888", "puertos-indicados", "443, 22,80-81")

    comando, _ = comandosFalsos["ejecutados"][0]
    assert comando[-4:] == ["-p", "22,80,81,443", "-6", "2001:4860:4860::8888"]


def test_escanearConNmap_usaLaIpResueltaNoElNombre(comandosFalsos, monkeypatch):
    monkeypatch.setattr(diagnostico.socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("45.33.32.156", 0))])

    reconocimiento.escanearConNmap("scanme.nmap.org", "rapido")

    comando, _ = comandosFalsos["ejecutados"][0]
    assert comando[-1] == "45.33.32.156"
    assert "scanme.nmap.org" not in comando


@pytest.mark.parametrize("perfil, puertos", [("-sS", ""), ("puertos-indicados", ""), ("puertos-indicados", "1-2000"), ("puertos-indicados", "--script=x")])
def test_escanearConNmap_entradasInvalidas(comandosFalsos, perfil, puertos):
    with pytest.raises(ValueError):
        reconocimiento.escanearConNmap("45.33.32.156", perfil, puertos)
    assert comandosFalsos["ejecutados"] == []


def test_escanearConNmap_destinoQueEsUnaOpcion(comandosFalsos):
    with pytest.raises(ValueError):
        reconocimiento.escanearConNmap("-iL/etc/passwd", "rapido")


def test_escanearConNmap_redInternaPideSesion(comandosFalsos):
    with pytest.raises(diagnostico.SinSesionAjustes):
        reconocimiento.escanearConNmap("10.0.0.5", "rapido")


def test_escanearConNmap_sinNmapInstalado(monkeypatch):
    monkeypatch.setattr(reconocimiento.shutil, "which", lambda nombre: None)

    with pytest.raises(ValueError, match="paquete nmap"):
        reconocimiento.escanearConNmap("45.33.32.156", "rapido")


def test_escanearConNmap_errorDeNmap(comandosFalsos, monkeypatch):
    monkeypatch.setattr(
        diagnostico.subprocess, "run",
        lambda comando, **opciones: subprocess.CompletedProcess(comando, 1, stdout="", stderr="Failed to resolve"),
    )

    with pytest.raises(ValueError, match="Failed to resolve"):
        reconocimiento.escanearConNmap("45.33.32.156", "rapido")


# --- rutas ----------------------------------------------------------------


@pytest.mark.parametrize("ruta, datos", [
    ("/redes/api/descubrir-servicios", {"espera": "1"}),
    ("/redes/api/nombre-netbios", {"objetivo": "192.168.1.0/24"}),
    ("/redes/api/nmap", {"host": "192.168.1.1", "perfil": "rapido"}),
    ("/redes/api/banner-servicios", {"host": "10.0.0.1", "puertos": "22"}),
    ("/redes/api/huella-ttl", {"host": "192.168.1.1"}),
])
def test_rutasSinSesionResponden403(cliente, comandosFalsos, ruta, datos):
    respuesta = cliente.post(ruta, json=datos)

    assert respuesta.status_code == 403
    assert "Ajustes" in respuesta.get_json()["error"]


def test_apiNmap_conSesionFunciona(cliente, comandosFalsos, monkeypatch):
    monkeypatch.setattr(acceso_ajustes, "peticionAutenticada", lambda: True)

    respuesta = cliente.post("/redes/api/nmap", json={"host": "192.168.1.1", "perfil": "servicios"})

    assert respuesta.status_code == 200
    assert respuesta.get_json()["abiertos"] == 2


def test_apiNmap_perfilInvalidoResponde400(cliente, comandosFalsos):
    respuesta = cliente.post("/redes/api/nmap", json={"host": "45.33.32.156", "perfil": "-O"})

    assert respuesta.status_code == 400


@pytest.mark.parametrize("slug", ["banner-servicios", "huella-ttl", "nmap", "descubrir-servicios", "nombre-netbios"])
def test_paginasDeLasHerramientas(cliente, slug):
    assert cliente.get(f"/redes/{slug}").status_code == 200


# --- formatos reales que no traian los ejemplos ----------------------------------------------


def _nombreDns(nombre: str) -> bytes:
    return b"".join(bytes([len(etiqueta)]) + etiqueta.encode("ascii") for etiqueta in nombre.split(".")) + b"\x00"


def _respuestaMdnsConCacheFlush() -> bytes:
    """SRV y A con clase 0x8001; el registro A apunta por compresion al destino del SRV."""
    propietario, destino = _nombreDns("tele._http._tcp.local"), _nombreDns("tele.local")
    srv = propietario + struct.pack(">HHIHHHH", dns.rdatatype.SRV, 0x8001, 120, 6 + len(destino), 0, 0, 8080) + destino
    puntero = struct.pack(">H", 0xC000 | (12 + len(srv) - len(destino)))
    direccion = puntero + struct.pack(">HHIH", dns.rdatatype.A, 0x8001, 120, 4) + bytes([192, 168, 1, 5])
    return struct.pack(">HHHHHH", 0, 0x8400, 0, 2, 0, 0) + srv + direccion


def test_interpretarRespuestaMdns_conCacheFlush():
    assert reconocimiento.interpretarRespuestaMdns(_respuestaMdnsConCacheFlush()) == {
        "nombres": {"tele.local"},
        "servicios": {"tele._http._tcp.local (puerto 8080)"},
    }


def test_interpretarRespuestaMdns_truncadaEsValueError():
    completa = _respuestaMdnsConCacheFlush()
    for corte in range(len(completa)):
        with pytest.raises(ValueError):
            reconocimiento.interpretarRespuestaMdns(completa[:corte])


def test_interpretarNmapXml_cuentaLosPuertosResumidos():
    xml = NMAP_XML.replace("<ports>", '<ports><extraports state="closed" count="97"></extraports>')

    resultado = reconocimiento.interpretarNmapXml(xml)

    assert resultado["abiertos"] == 2
    assert resultado["filtradosOCerrados"] == 98
