import pytest

from categories.redes import logic


def test_ipADecimal():
    resultado = logic.ipADecimal("192.168.1.1")
    assert resultado["decimal"] == 3232235777


def test_ipADecimal_invalida():
    with pytest.raises(ValueError):
        logic.ipADecimal("300.1.1.1")


def test_decimalAIp():
    resultado = logic.decimalAIp(3232235777)
    assert resultado["ip"] == "192.168.1.1"


def test_calcularSubred():
    resultado = logic.calcularSubred("192.168.1.0/24")
    assert resultado["direccionRed"] == "192.168.1.0"
    assert resultado["broadcast"] == "192.168.1.255"
    assert resultado["numHostsUtilizables"] == 254


def test_calcularSubred_invalida():
    with pytest.raises(ValueError):
        logic.calcularSubred("no-es-un-cidr")


def test_validarIp_valida():
    resultado = logic.validarIp("10.0.0.1")
    assert resultado["valida"] is True
    assert resultado["version"] == 4
    assert resultado["privada"] is True


def test_validarIp_invalida():
    resultado = logic.validarIp("no-es-una-ip")
    assert resultado["valida"] is False


def test_calcularWildcard():
    resultado = logic.calcularWildcard("192.168.1.0/24")
    assert resultado["wildcard"] == "0.0.0.255"


def test_generarMacAleatoria_formato():
    resultado = logic.generarMacAleatoria()
    partes = resultado["mac"].split(":")
    assert len(partes) == 6
    assert all(len(parte) == 2 for parte in partes)


def test_ipv4AIpv6():
    resultado = logic.ipv4AIpv6("192.168.1.1")
    assert resultado["ipv6"] == "::ffff:192.168.1.1"


def test_ipv4AIpv6_invalida():
    with pytest.raises(ValueError):
        logic.ipv4AIpv6("300.1.1.1")


def test_ipv6AIpv4():
    resultado = logic.ipv6AIpv4("::ffff:192.168.1.1")
    assert resultado["ipv4"] == "192.168.1.1"


def test_ipv6AIpv4_no_mapeada():
    with pytest.raises(ValueError):
        logic.ipv6AIpv4("2606:4700::1")


def test_ipv6AIpv4_invalida():
    with pytest.raises(ValueError):
        logic.ipv6AIpv4("no-es-una-ipv6")


# --- Wake-on-LAN -----------------------------------------------------------------------------

def test_construirPaqueteMagico_estructura():
    paquete = logic.construirPaqueteMagico("aa-bb-cc-dd-ee-ff")
    assert len(paquete) == 102
    assert paquete[:6] == b"\xff" * 6
    assert paquete[6:12] == bytes.fromhex("AABBCCDDEEFF")
    assert paquete[6:] == bytes.fromhex("AABBCCDDEEFF") * 16


@pytest.mark.parametrize("mac", ["", "AA:BB:CC", "GG:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF:00"])
def test_construirPaqueteMagico_macInvalida(mac):
    with pytest.raises(ValueError):
        logic.construirPaqueteMagico(mac)


def test_enviarWakeOnLan_enviaAlBroadcast(monkeypatch):
    enviados = []

    class SocketFalso:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def setsockopt(self, *args):
            pass

        def sendto(self, datos, destino):
            enviados.append((datos, destino))

    monkeypatch.setattr(logic.socket, "socket", SocketFalso)
    monkeypatch.setattr(logic, "_seEjecutaEnDocker", lambda: False)
    resultado = logic.enviarWakeOnLan("AA:BB:CC:DD:EE:FF", "192.168.1.255", "7")
    assert enviados == [(logic.construirPaqueteMagico("AABBCCDDEEFF"), ("192.168.1.255", 7))]
    assert resultado["enviado"] is True
    assert "aviso" not in resultado


def test_enviarWakeOnLan_avisaEnDocker(monkeypatch):
    monkeypatch.setattr(logic.socket.socket, "sendto", lambda *args: 102)
    monkeypatch.setattr(logic, "_seEjecutaEnDocker", lambda: True)
    resultado = logic.enviarWakeOnLan("AABBCCDDEEFF")
    assert resultado["destino"] == "255.255.255.255"
    assert resultado["puerto"] == 9
    assert "Docker" in resultado["aviso"]


@pytest.mark.parametrize("broadcast", ["8.8.8.8", "no-es-ip", "::1"])
def test_enviarWakeOnLan_rechazaDestinosFueraDeLaLan(broadcast):
    with pytest.raises(ValueError):
        logic.enviarWakeOnLan("AA:BB:CC:DD:EE:FF", broadcast)


@pytest.mark.parametrize("puerto", ["0", "70000", "abc"])
def test_enviarWakeOnLan_puertoInvalido(puerto):
    with pytest.raises(ValueError):
        logic.enviarWakeOnLan("AA:BB:CC:DD:EE:FF", "192.168.1.255", puerto)


def test_enviarWakeOnLan_falloDeRedSeConvierteEnValueError(monkeypatch):
    def fallar(*args):
        raise OSError("red caida")

    monkeypatch.setattr(logic.socket.socket, "sendto", fallar)
    with pytest.raises(ValueError, match="No se pudo enviar"):
        logic.enviarWakeOnLan("AA:BB:CC:DD:EE:FF", "192.168.1.255")


# --- Fabricante por MAC ----------------------------------------------------------------------

BASE_OUI_FALSA = {"001A2B": "Fabricante Largo", "70B3D5123": "Fabricante MA-S", "70B3D5": "IEEE Registration Authority"}


def test_describirMac_usaElPrefijoMasLargo():
    resultado = logic.describirMac("70:B3:D5:12:34:56", BASE_OUI_FALSA)
    assert resultado["prefijo"] == "70B3D5123"
    assert resultado["fabricante"] == "Fabricante MA-S"


def test_describirMac_notacionesDistintas():
    for mac in ("00:1a:2b:3c:4d:5e", "001A.2B3C.4D5E", "00-1A-2B-3C-4D-5E"):
        assert logic.describirMac(mac, BASE_OUI_FALSA)["fabricante"] == "Fabricante Largo"


def test_describirMac_administradaLocalmente():
    resultado = logic.describirMac("02:00:00:00:00:01", BASE_OUI_FALSA)
    assert resultado["fabricante"] is None
    assert resultado["administradaLocalmente"] is True
    assert "nota" in resultado


def test_describirMac_multicast():
    assert logic.describirMac("01:00:5E:00:00:01", BASE_OUI_FALSA)["multicast"] is True


def test_buscarFabricantesMac_conBaseReal():
    # 00:00:0C es de Cisco desde los origenes del registro: estable en cualquier version de la base
    resultado = logic.buscarFabricantesMac("00:00:0C:12:34:56\nno-es-mac")
    assert resultado["total"] == 2
    assert "cisco" in resultado["resultados"][0]["fabricante"].lower()
    assert "error" in resultado["resultados"][1]


def test_buscarFabricantesMac_vacio():
    with pytest.raises(ValueError):
        logic.buscarFabricantesMac("  ")


def test_buscarFabricantesMac_demasiadas():
    with pytest.raises(ValueError):
        logic.buscarFabricantesMac("\n".join(["00:00:0C:00:00:00"] * (logic.MAX_MACS_POR_CONSULTA + 1)))


def test_buscarFabricantesMac_sinBase(monkeypatch, tmp_path):
    logic._cargarBaseOui.cache_clear()
    monkeypatch.setattr(logic, "RUTA_BASE_OUI", str(tmp_path / "no-existe.txt"))
    try:
        with pytest.raises(logic.SinBaseOui):
            logic.buscarFabricantesMac("00:00:0C:00:00:00")
    finally:
        logic._cargarBaseOui.cache_clear()


# --- VLSM ------------------------------------------------------------------------------------

def test_calcularVlsm_asignaDeMayorAMenor():
    resultado = logic.calcularVlsm("192.168.1.0/24", "IT: 20\nVentas: 50\nEnlace: 2")
    subredes = {subred["nombre"]: subred for subred in resultado["subredes"]}
    assert [subred["nombre"] for subred in resultado["subredes"]] == ["Ventas", "IT", "Enlace"]
    assert subredes["Ventas"]["subred"] == "192.168.1.0/26"
    assert subredes["IT"]["subred"] == "192.168.1.64/27"
    assert subredes["Enlace"]["subred"] == "192.168.1.96/31"
    assert subredes["Ventas"]["desperdicio"] == 12
    assert resultado["direccionesUsadas"] == 98
    assert resultado["siguienteLibre"] == "192.168.1.98"


def test_calcularVlsm_bloqueExactoNoSeQuedaCorto():
    # 62 hosts caben justos en un /26 (64 - red - broadcast); 63 ya necesitan un /25
    assert logic.calcularVlsm("10.0.0.0/24", "62")["subredes"][0]["subred"] == "10.0.0.0/26"
    assert logic.calcularVlsm("10.0.0.0/24", "63")["subredes"][0]["subred"] == "10.0.0.0/25"


def test_calcularVlsm_noCabe():
    with pytest.raises(ValueError, match="No cabe"):
        logic.calcularVlsm("192.168.1.0/24", "A: 200\nB: 100")


@pytest.mark.parametrize("red, subredes", [
    ("no-es-red", "A: 10"), ("2001:db8::/64", "A: 10"), ("192.168.1.0/24", ""),
    ("192.168.1.0/24", "A: 0"), ("192.168.1.0/24", "A: muchos"), ("192.168.1.0/30", "A: 100"),
])
def test_calcularVlsm_entradasInvalidas(red, subredes):
    with pytest.raises(ValueError):
        logic.calcularVlsm(red, subredes)


def test_calcularVlsm_limiteDeSubredes():
    with pytest.raises(ValueError, match="Maximo"):
        logic.calcularVlsm("10.0.0.0/8", "\n".join(["1"] * (logic.MAX_SUBREDES_VLSM + 1)))


# --- Agregar CIDRs ---------------------------------------------------------------------------

def test_agregarCidrs_juntaContiguosYQuitaContenidos():
    resultado = logic.agregarCidrs("10.0.0.0/25\n10.0.0.128/25\n10.0.0.5\n# comentario\n10.0.0.0/24")
    assert resultado["ipv4"] == ["10.0.0.0/24"]
    assert resultado["bloquesEntrada"] == 4
    assert resultado["bloquesResultado"] == 1


def test_agregarCidrs_rangoYMezclaDeVersiones():
    resultado = logic.agregarCidrs("192.168.0.0-192.168.0.3, 2001:db8::/33, 2001:db8:8000::/33")
    assert resultado["ipv4"] == ["192.168.0.0/30"]
    assert resultado["ipv6"] == ["2001:db8::/32"]


@pytest.mark.parametrize("entrada", ["", "no-es-cidr", "10.0.0.5-10.0.0.1", "10.0.0.1-2001:db8::1"])
def test_agregarCidrs_entradasInvalidas(entrada):
    with pytest.raises(ValueError):
        logic.agregarCidrs(entrada)


# --- IP en lista de rangos -------------------------------------------------------------------

def test_comprobarIpsEnRangos():
    resultado = logic.comprobarIpsEnRangos(
        "10.1.2.3\n8.8.8.8\n2001:db8::1\nbasura",
        "10.0.0.0/8\n10.1.0.0-10.1.255.255\n2001:db8::/32",
    )
    porIp = {fila["ip"]: fila for fila in resultado["resultados"]}
    assert porIp["10.1.2.3"]["rangos"] == ["10.0.0.0/8", "10.1.0.0-10.1.255.255"]
    assert porIp["8.8.8.8"]["incluida"] is False
    assert porIp["2001:db8::1"]["incluida"] is True
    assert "error" in porIp["basura"]
    assert resultado["incluidas"] == 2


def test_comprobarIpsEnRangos_limites():
    with pytest.raises(ValueError):
        logic.comprobarIpsEnRangos("\n".join(["1.1.1.1"] * (logic.MAX_IPS_A_COMPROBAR + 1)), "10.0.0.0/8")
    with pytest.raises(ValueError):
        logic.comprobarIpsEnRangos("1.1.1.1", "")
