"""Tests de ping, traceroute y barrido de la LAN (categories/redes/diagnostico.py).

Los comandos del sistema se sustituyen por un doble que devuelve salidas reales de Linux, asi
que no se envia trafico y el resultado no depende del sistema donde corren los tests.
"""

import ipaddress
import subprocess

import pytest

import acceso_ajustes
from app import app, limiter
from categories.redes import diagnostico

SALIDA_PING_LINUX = """\
PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.
64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.2 ms
64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=15.8 ms

--- 8.8.8.8 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1001ms
"""
SALIDA_PING_WINDOWS_ES = """\
Respuesta desde 192.168.1.1: bytes=32 tiempo<1m TTL=64
    (0% perdidos),
"""
SALIDA_TRACEROUTE_LINUX = """\
traceroute to 1.1.1.1 (1.1.1.1), 20 hops max, 60 byte packets
 1  192.168.1.1  0.512 ms
 2  *
 3  10.220.0.1  9.871 ms
 4  1.1.1.1  12.004 ms
"""


@pytest.fixture
def comandosFalsos(monkeypatch):
    """Simula Linux con ping y traceroute instalados; guarda cada comando ejecutado."""
    ejecutados = []
    salidas = {"ping": SALIDA_PING_LINUX, "traceroute": SALIDA_TRACEROUTE_LINUX}

    def ejecutar(comando, **opciones):
        ejecutados.append((comando, opciones))
        return subprocess.CompletedProcess(comando, 0, stdout=salidas[comando[0].rsplit("/", 1)[-1]], stderr="")

    monkeypatch.setattr(diagnostico, "ES_WINDOWS", False)
    monkeypatch.setattr(diagnostico.shutil, "which", lambda nombre: f"/usr/bin/{nombre}")
    monkeypatch.setattr(diagnostico.subprocess, "run", ejecutar)
    return ejecutados


def test_hacerPing_publico(comandosFalsos):
    resultado = diagnostico.hacerPing("8.8.8.8", "2")
    comando, opciones = comandosFalsos[0]
    assert comando == ["/usr/bin/ping", "-4", "-n", "-c", "2", "-W", "2", "8.8.8.8"]
    # nunca se usa shell
    assert "shell" not in opciones
    assert resultado["responde"] is True
    assert resultado["respuestas"] == 2
    assert resultado["perdidaPorcentaje"] == 0.0
    assert resultado["latenciaMediaMs"] == 15.0


def test_hacerPing_usaLaIpResueltaNoElNombre(comandosFalsos, monkeypatch):
    monkeypatch.setattr(diagnostico.socket, "getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("93.184.216.34", 0))])
    diagnostico.hacerPing("example.com", 1)
    assert comandosFalsos[0][0][-1] == "93.184.216.34"


@pytest.mark.parametrize("destino", ["192.168.1.1", "10.0.0.1", "127.0.0.1", "fe80::1", "::1"])
def test_hacerPing_redInternaPideSesion(comandosFalsos, destino):
    with pytest.raises(diagnostico.SinSesionAjustes):
        diagnostico.hacerPing(destino)
    assert comandosFalsos == []


def test_hacerPing_redInternaConSesion(comandosFalsos):
    assert diagnostico.hacerPing("192.168.1.1", 1, conSesion=True)["ip"] == "192.168.1.1"


@pytest.mark.parametrize("destino, paquetes", [
    ("", 1), ("-f", 1), ("--help", 1), ("8.8.8.8", 0), ("8.8.8.8", 11), ("8.8.8.8", "x"),
    ("224.0.0.1", 1), ("0.0.0.0", 1), ("255.255.255.255", 1), ("a" * 300, 1),
])
def test_hacerPing_entradasInvalidas(comandosFalsos, destino, paquetes):
    with pytest.raises(ValueError):
        diagnostico.hacerPing(destino, paquetes, conSesion=True)
    assert comandosFalsos == []


def test_hacerPing_sinPingInstalado(monkeypatch):
    monkeypatch.setattr(diagnostico.shutil, "which", lambda nombre: None)
    with pytest.raises(ValueError, match="iputils-ping"):
        diagnostico.hacerPing("8.8.8.8")


def test_hacerPing_plazoAgotado(comandosFalsos, monkeypatch):
    def colgarse(comando, **opciones):
        raise subprocess.TimeoutExpired(comando, 1)

    monkeypatch.setattr(diagnostico.subprocess, "run", colgarse)
    with pytest.raises(ValueError, match="plazo"):
        diagnostico.hacerPing("8.8.8.8")


def test_interpretarPing_windowsEnCastellano():
    resumen = diagnostico.interpretarPing(SALIDA_PING_WINDOWS_ES)
    assert resumen["respuestas"] == 1
    assert resumen["perdidaPorcentaje"] == 0.0


def test_hacerTraceroute(comandosFalsos):
    resultado = diagnostico.hacerTraceroute("1.1.1.1", "20")
    assert comandosFalsos[0][0] == ["/usr/bin/traceroute", "-4", "-n", "-q", "1", "-w", "2", "-m", "20", "1.1.1.1"]
    assert resultado["alcanzado"] is True
    assert resultado["saltos"][1] == {"salto": 2, "ip": None, "latenciaMs": None}
    assert resultado["saltos"][3] == {"salto": 4, "ip": "1.1.1.1", "latenciaMs": 12.004}


def test_interpretarTraceroute_tracertWindows():
    salida = "  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n  2     *        *        *     Tiempo de espera agotado.\n  3    14 ms    13 ms    13 ms  8.8.8.8\n"
    saltos = diagnostico.interpretarTraceroute(salida)
    assert saltos[0] == {"salto": 1, "ip": "192.168.1.1", "latenciaMs": 0.5}
    assert saltos[1]["ip"] is None
    assert saltos[2]["ip"] == "8.8.8.8"


@pytest.mark.parametrize("saltos", ["0", "31", "x"])
def test_hacerTraceroute_saltosInvalidos(comandosFalsos, saltos):
    with pytest.raises(ValueError):
        diagnostico.hacerTraceroute("1.1.1.1", saltos)


def test_barrerRed_sinSesionSiempreRechaza(comandosFalsos):
    with pytest.raises(diagnostico.SinSesionAjustes):
        diagnostico.barrerRed("192.168.1.0/24", "icmp", conSesion=False)


@pytest.mark.parametrize("red, modo", [
    ("8.8.8.0/24", "icmp"), ("192.168.0.0/16", "icmp"), ("127.0.0.0/24", "icmp"),
    ("no-es-red", "icmp"), ("192.168.1.0/24", "otro"), ("fd00::/120", "icmp"),
])
def test_barrerRed_entradasInvalidas(comandosFalsos, red, modo):
    with pytest.raises(ValueError):
        diagnostico.barrerRed(red, modo, conSesion=True)


def test_barrerRed_encuentraEquiposYFabricante(monkeypatch):
    activos = {"192.168.1.1", "192.168.1.20"}

    def ejecutar(comando, **opciones):
        salida = "64 bytes from x: icmp_seq=1 ttl=64 time=0.4 ms\n" if comando[-1] in activos else "1 packets transmitted, 0 received, 100% packet loss\n"
        return subprocess.CompletedProcess(comando, 0, stdout=salida, stderr="")

    monkeypatch.setattr(diagnostico, "ES_WINDOWS", False)
    monkeypatch.setattr(diagnostico.shutil, "which", lambda nombre: f"/usr/bin/{nombre}")
    monkeypatch.setattr(diagnostico.subprocess, "run", ejecutar)
    monkeypatch.setattr(diagnostico.socket, "gethostbyaddr", lambda ip: ("router.lan", [], [ip]) if ip.endswith(".1") else (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(diagnostico, "_tablaArp", lambda: {"192.168.1.1": "00:00:0C:11:22:33"})
    resultado = diagnostico.barrerRed("192.168.1.0/24", "icmp", conSesion=True)
    assert resultado["equiposProbados"] == 254
    assert [equipo["ip"] for equipo in resultado["equipos"]] == ["192.168.1.1", "192.168.1.20"]
    router = resultado["equipos"][0]
    assert router["nombre"] == "router.lan"
    assert "cisco" in router["fabricante"].lower()
    assert resultado["equipos"][1]["mac"] is None


# --- rutas: la sesion de Ajustes decide ------------------------------------------------------

@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


def test_apiPing_redInternaSinSesionResponde403(cliente, comandosFalsos):
    respuesta = cliente.post("/redes/api/ping", json={"host": "192.168.1.1"})
    assert respuesta.status_code == 403
    assert "Ajustes" in respuesta.get_json()["error"]


def test_apiBarridoLan_conSesionFunciona(cliente, comandosFalsos, monkeypatch):
    monkeypatch.setattr(acceso_ajustes, "peticionAutenticada", lambda: True)
    monkeypatch.setattr(diagnostico, "_tablaArp", dict)
    respuesta = cliente.post("/redes/api/barrido-lan", json={"red": "192.168.1.0/30"})
    assert respuesta.status_code == 200
    assert respuesta.get_json()["equiposProbados"] == 2


def test_validarDestino_redesInternasPermitidasPorConfiguracion(monkeypatch):
    monkeypatch.setattr(diagnostico.Config, "osintPermitirRedesInternas", True)
    assert diagnostico.validarDestino("10.1.2.3", conSesion=False) == ipaddress.ip_address("10.1.2.3")
