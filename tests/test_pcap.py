"""Tests del analizador de capturas de red, con capturas construidas a mano."""

import base64
import io
import random
import struct
import time

import pytest

from app import app, limiter
from categories.archivos import pcap

CLIENTE, SERVIDOR = "192.168.1.10", "203.0.113.5"
MAC_A, MAC_B = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02"


def _ip(texto: str) -> bytes:
    return bytes(int(parte) for parte in texto.split("."))


def _ethernet(tipo: int, contenido: bytes) -> bytes:
    return MAC_B + MAC_A + struct.pack(">H", tipo) + contenido


def _ipv4(protocolo: int, contenido: bytes, origen: str = CLIENTE, destino: str = SERVIDOR) -> bytes:
    cabecera = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(contenido), 1, 0, 64, protocolo, 0, _ip(origen), _ip(destino))
    return _ethernet(0x0800, cabecera + contenido)


def _tcp(puerto: int, datos: bytes, secuencia: int = 1, banderas: int = 0x18, puertoOrigen: int = 50000) -> bytes:
    return struct.pack(">HHIIBBHHH", puertoOrigen, puerto, secuencia, 0, 0x50, banderas, 1024, 0, 0) + datos


def _dns(nombre: str, tipo: int = 1) -> bytes:
    pregunta = b"".join(bytes([len(parte)]) + parte.encode() for parte in nombre.split(".")) + b"\0" + struct.pack(">HH", tipo, 1)
    mensaje = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + pregunta
    return struct.pack(">HHHH", 40000, 53, 8 + len(mensaje), 0) + mensaje


def _clientHello(nombre: str, relleno: int = 0) -> bytes:
    sni = struct.pack(">HBH", len(nombre) + 3, 0, len(nombre)) + nombre.encode()
    extensiones = struct.pack(">HH", 51, relleno) + b"\0" * relleno + struct.pack(">HH", 0, len(sni)) + sni
    cuerpo = b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack(">HH", 2, 0x1301) + b"\x01\0" + struct.pack(">H", len(extensiones)) + extensiones
    saludo = b"\x01" + len(cuerpo).to_bytes(3, "big") + cuerpo
    return b"\x16\x03\x01" + struct.pack(">H", len(saludo)) + saludo


def _pcap(*paquetes: bytes, orden: str = "<", enlace: int = 1) -> bytes:
    salida = struct.pack(orden + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, enlace)
    for indice, paquete in enumerate(paquetes):
        salida += struct.pack(orden + "IIII", 1_700_000_000 + indice, 0, len(paquete), len(paquete)) + paquete
    return salida


def _pcapng(*paquetes: bytes) -> bytes:
    def bloque(tipo: int, cuerpo: bytes) -> bytes:
        cuerpo += b"\0" * (-len(cuerpo) % 4)
        longitud = struct.pack("<I", len(cuerpo) + 12)
        return struct.pack("<I", tipo) + longitud + cuerpo + longitud

    salida = bloque(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + bloque(1, struct.pack("<HHI", 1, 0, 65535))
    for indice, paquete in enumerate(paquetes):
        momento = (1_700_000_000 + indice) * 1_000_000
        salida += bloque(6, struct.pack("<IIIII", 0, momento >> 32, momento & 0xFFFFFFFF, len(paquete), len(paquete)) + paquete)
    return salida


@pytest.mark.parametrize("contenedor", [_pcap, lambda *p: _pcap(*p, orden=">"), _pcapng], ids=["pcap", "pcapBigEndian", "pcapng"])
def test_resumenIgualEnTodosLosFormatos(contenedor):
    resultado = pcap.analizarPcap(contenedor(_ipv4(17, _dns("ejemplo.com")), _ipv4(17, _dns("ejemplo.com")), _ipv4(1, b"\x08\0" + b"\0" * 6)))

    assert resultado["paquetes"] == 3
    assert resultado["inicio"] == "2023-11-14 22:13:20 UTC"
    assert resultado["duracionSegundos"] == 2
    assert resultado["consultasDns"] == [{"nombre": "ejemplo.com", "tipo": "A", "consultas": 2, "clientes": [CLIENTE]}]
    assert {fila["protocolo"]: fila["paquetes"] for fila in resultado["protocolos"]} == {"UDP": 2, "ICMP": 1}


def test_conversacionUneLosDosSentidos():
    ida = _ipv4(6, _tcp(443, b"", banderas=0x02))
    vuelta = _ipv4(6, _tcp(50000, b"", banderas=0x12, puertoOrigen=443), SERVIDOR, CLIENTE)
    conversaciones = pcap.analizarPcap(_pcap(ida, vuelta))["conversaciones"]

    assert len(conversaciones) == 1
    assert conversaciones[0]["origen"] == CLIENTE
    assert conversaciones[0]["puertoDestino"] == 443
    assert conversaciones[0]["paquetes"] == 2


def test_sniPartidoEnDosSegmentos():
    # con claves poscuanticas el ClientHello ya no cabe en un paquete y el SNI puede ir en el segundo
    saludo = _clientHello("web.ejemplo.com", relleno=1500)
    paquetes = [
        _ipv4(6, _tcp(443, b"", 99, 0x02)), _ipv4(6, _tcp(443, saludo[:1400], 100)),
        _ipv4(6, _tcp(443, saludo[:1400], 100)), _ipv4(6, _tcp(443, saludo[1400:], 1500)),
    ]

    assert pcap.analizarPcap(_pcap(*paquetes))["servidoresTls"] == [{"nombre": "web.ejemplo.com", "servidor": f"{SERVIDOR}:443", "conexiones": 1}]


def test_httpYCredenciales():
    basica = base64.b64encode(b"ana:clave1")
    peticion = b"GET /privado HTTP/1.1\r\nHost: web.lan\r\nAuthorization: Basic " + basica + b"\r\nUser-Agent: curl/8\r\n\r\n"
    formulario = b"POST /login HTTP/1.1\r\nHost: web.lan\r\n\r\nusername=luis&password=clave2"
    resultado = pcap.analizarPcap(_pcap(
        _ipv4(6, _tcp(80, peticion + formulario)),
        _ipv4(6, _tcp(21, b"USER ftpuser\r\nPASS clave3\r\n")),
        _ipv4(6, _tcp(143, b'a1 LOGIN "eva" "clave4"\r\n')),
        _ipv4(6, _tcp(25, b"AUTH PLAIN " + base64.b64encode(b"\0sam\0clave5") + b"\r\n")),
    ))

    assert [(p["metodo"], p["host"], p["ruta"]) for p in resultado["peticionesHttp"]] == [("GET", "web.lan", "/privado"), ("POST", "web.lan", "/login")]
    assert {(c["protocolo"], c["usuario"], c["contrasena"]) for c in resultado["credencialesEnClaro"]} == {
        ("HTTP Basic", "ana", "clave1"), ("Formulario HTTP", "luis", "clave2"), ("FTP", "ftpuser", "clave3"),
        ("IMAP", "eva", "clave4"), ("SMTP", "sam", "clave5"),
    }
    assert "sin cifrar: 5." in resultado["avisos"][0]


def test_avisaDeBarridoYDeSuplantacionArp():
    def arp(mac: bytes) -> bytes:
        return _ethernet(0x0806, struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + mac + _ip("192.168.1.1") + MAC_B + _ip(CLIENTE))

    avisos = " ".join(pcap.analizarPcap(_pcap(
        *(_ipv4(6, _tcp(puerto, b"", banderas=0x02)) for puerto in range(1, 151)), arp(MAC_A), arp(MAC_B),
    ))["avisos"])

    assert "probo 150 puertos" in avisos
    assert "varias MAC dicen ser 192.168.1.1" in avisos


def test_ipv6YVlan():
    udp = _dns("seis.ejemplo.com", 28)
    ipv6 = struct.pack(">IHBB", 0x60000000, len(udp), 17, 64) + b"\x20\x01" + b"\0" * 13 + b"\x01" + b"\x20\x01" + b"\0" * 13 + b"\x02" + udp
    resultado = pcap.analizarPcap(_pcap(_ethernet(0x8100, b"\0\x05\x86\xdd" + ipv6)))

    assert resultado["consultasDns"][0] == {"nombre": "seis.ejemplo.com", "tipo": "AAAA", "consultas": 1, "clientes": ["2001::1"]}


@pytest.mark.parametrize("datos, mensaje", [(b"", "No es una captura"), (b"%PDF-1.7", "No es una captura"), (_pcap(), "ningun paquete"), (_pcap()[:10], "truncada")])
def test_rechazaLoQueNoEsUnaCaptura(datos, mensaje):
    with pytest.raises(ValueError, match=mensaje):
        pcap.analizarPcap(datos)


def test_capturasCorruptasNoRompen():
    azar = random.Random(5)
    paquetes = (
        _ipv4(6, _tcp(443, _clientHello("a.com"))), _ipv4(17, _dns("a.com")), _ipv4(6, _tcp(80, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")),
        _ethernet(0x86DD, b"\x60" + b"\0" * 5 + b"\0\x40" + b"\1" * 60),
    )
    for original in (_pcap(*paquetes), _pcapng(*paquetes)):
        for _ in range(1500):
            datos = bytearray(original[:azar.randrange(24, len(original) + 1)])
            for _ in range(azar.randrange(1, 12)):
                datos[azar.randrange(4, len(datos))] = azar.randrange(256)
            try:
                pcap.analizarPcap(bytes(datos))
            except ValueError:
                pass


def test_capturaGrandeEsRapida():
    paquete = _ipv4(6, _tcp(443, b"x" * 1000))
    registro = struct.pack("<IIII", 1, 0, len(paquete), len(paquete)) + paquete
    datos = _pcap() + registro * 100_000

    inicio = time.perf_counter()
    assert pcap.analizarPcap(datos)["paquetes"] == 100_000
    assert time.perf_counter() - inicio < 10


def test_rutaAnalizaEnElSandbox():
    with app.app_context():
        limiter.reset()
    respuesta = app.test_client().post(
        "/archivos/api/analizar-pcap", data={"archivo": (io.BytesIO(_pcap(_ipv4(17, _dns("ejemplo.com")))), "red.pcap")},
    )

    assert respuesta.status_code == 200
    assert respuesta.get_json()["consultasDns"][0]["nombre"] == "ejemplo.com"
