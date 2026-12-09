"""Tests de la inspeccion de comprimidos, PDF, volcado hexadecimal y ejecutables PE/ELF."""

import io
import os
import struct
import tarfile
import time
import zipfile

import pytest

from categories.archivos import comprimidos, ejecutables, inspeccion


# --- ZIP / TAR -------------------------------------------------------------------------------

def _zip(entradas: dict[str, bytes], enlaces: tuple[str, ...] = ()) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archivo:
        for nombre, contenido in entradas.items():
            archivo.writestr(nombre, contenido)
        for nombre in enlaces:
            informacion = zipfile.ZipInfo(nombre)
            informacion.external_attr = (0o120777 << 16)
            archivo.writestr(informacion, "/etc/passwd")
    return buffer.getvalue()


def test_inspeccionarComprimido_zipLimpio():
    resultado = comprimidos.inspeccionarComprimido(_zip({"docs/leeme.txt": b"hola", "foto.jpg": b"\xff\xd8"}))
    assert resultado["formato"] == "ZIP"
    assert resultado["totalEntradas"] == 2
    assert resultado["seguro"] is True
    assert resultado["entradas"][0]["nombre"] == "docs/leeme.txt"


def test_inspeccionarComprimido_zipConTrampas():
    datos = _zip(
        {"../../etc/cron.d/x": b"x", "factura.pdf.exe": b"MZ", "bomba.txt": b"\x00" * 2_000_000, "interno.zip": b"PK"},
        enlaces=("enlace",),
    )
    resultado = comprimidos.inspeccionarComprimido(datos)
    assert resultado["seguro"] is False
    assert resultado["rutasInseguras"] == 1
    assert resultado["enlacesSimbolicos"] == 1
    assert resultado["ratioSospechoso"] == 1
    assert resultado["ejecutables"] == 1
    avisos = {entrada["nombre"]: entrada["avisos"] for entrada in resultado["entradas"]}
    assert "doble extension" in avisos["factura.pdf.exe"]
    assert "archivo comprimido anidado" in avisos["interno.zip"]
    assert len(resultado["riesgos"]) == 4


def _tarGz(miembros: list[tarfile.TarInfo]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archivo:
        for miembro in miembros:
            contenido = b"x" * miembro.size
            archivo.addfile(miembro, io.BytesIO(contenido) if miembro.isfile() else None)
    return buffer.getvalue()


def test_inspeccionarComprimido_tarGz():
    normal = tarfile.TarInfo("app/main.py")
    normal.size = 10
    setuid = tarfile.TarInfo("bin/herramienta")
    setuid.size = 5
    setuid.mode = 0o4755
    enlace = tarfile.TarInfo("app/config")
    enlace.type = tarfile.SYMTYPE
    enlace.linkname = "../../../etc/shadow"
    resultado = comprimidos.inspeccionarComprimido(_tarGz([normal, setuid, enlace]))
    assert resultado["formato"] == "TAR"
    assert resultado["totalEntradas"] == 3
    assert resultado["setuid"] == 1
    assert resultado["enlacesSimbolicos"] == 1
    porNombre = {entrada["nombre"]: entrada for entrada in resultado["entradas"]}
    assert porNombre["bin/herramienta"]["permisos"] == "rwsr-xr-x"
    assert any("fuera del destino" in aviso for aviso in porNombre["app/config"]["avisos"])
    assert resultado["seguro"] is False


@pytest.mark.parametrize("datos", [b"", b"esto no es un comprimido", b"PK\x03\x04roto"])
def test_inspeccionarComprimido_invalido(datos):
    with pytest.raises(ValueError):
        comprimidos.inspeccionarComprimido(datos)


# --- PDF -------------------------------------------------------------------------------------

PDF_MALICIOSO = (
    b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R /Names << /J#61vaScript 3 0 R >> >> endobj\n"
    b"2 0 obj << /S /JavaScript /JS (app.alert\\(1\\);) >> endobj\n"
    b"4 0 obj << /URI (http://malo.example/x) >> endobj\n%%EOF\nanexo"
)


def test_analizarPdf_malicioso():
    resultado = inspeccion.analizarPdf(PDF_MALICIOSO)
    assert resultado["riesgo"] == "alto"
    assert resultado["version"] == "1.7"
    assert resultado["objetos"] == 3
    # /J#61vaScript cuenta como /JavaScript
    assert resultado["palabrasClave"]["/JavaScript"] == 2
    assert resultado["urls"] == ["http://malo.example/x"]
    assert resultado["fragmentosJavaScript"] == ["app.alert\\(1\\);"]
    assert any("escapes" in aviso for aviso in resultado["avisos"])
    assert any("despues del ultimo" in aviso for aviso in resultado["avisos"])


def test_analizarPdf_limpio():
    resultado = inspeccion.analizarPdf(b"%PDF-1.4\n1 0 obj << /Type /Catalog /JSON 1 >> endobj\n%%EOF\n")
    assert resultado["riesgo"] == "bajo"
    # /JSON no es /JS
    assert resultado["palabrasClave"] == {}


@pytest.mark.parametrize("datos", [b"", b"no es un pdf"])
def test_analizarPdf_invalido(datos):
    with pytest.raises(ValueError):
        inspeccion.analizarPdf(datos)


@pytest.mark.parametrize("relleno", [b"/JS (", b"1", b"/", b"/#41"])
def test_analizarPdf_peorCasoAcotado(relleno):
    datos = b"%PDF-1.4\n" + relleno * (8_000_000 // len(relleno))
    inicio = time.perf_counter()
    inspeccion.analizarPdf(datos)
    assert time.perf_counter() - inicio < 5


# --- Volcado hexadecimal ---------------------------------------------------------------------

def test_volcadoHexadecimal_formatoHexdump():
    resultado = inspeccion.volcadoHexadecimal(bytes(range(20)) + b"AB", "0", 18)
    lineas = resultado["volcado"].splitlines()
    assert lineas[0] == "00000000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |................|"
    assert lineas[1].startswith("00000010  10 11 ")
    assert resultado["siguienteDesplazamiento"] == 18
    assert resultado["tamanoArchivo"] == 22


def test_volcadoHexadecimal_desplazamientoHexYUltimaPagina():
    resultado = inspeccion.volcadoHexadecimal(b"0123456789ABCDEF", "0xA", 100)
    assert resultado["desde"] == 10
    assert resultado["volcado"].endswith("|ABCDEF|")
    assert resultado["siguienteDesplazamiento"] is None


@pytest.mark.parametrize("desplazamiento, longitud", [("-1", 10), ("100", 10), ("abc", 10), ("0", 0), ("0", 999_999), ("0", "x")])
def test_volcadoHexadecimal_invalidos(desplazamiento, longitud):
    with pytest.raises(ValueError):
        inspeccion.volcadoHexadecimal(b"0123456789", desplazamiento, longitud)


# --- PE / ELF --------------------------------------------------------------------------------

RUTA_NOTEPAD = r"C:\Windows\System32\notepad.exe"


@pytest.mark.skipif(not os.path.exists(RUTA_NOTEPAD), reason="necesita un PE real de Windows")
def test_analizarEjecutable_peReal():
    with open(RUTA_NOTEPAD, "rb") as fichero:
        resultado = ejecutables.analizarEjecutable(fichero.read())
    assert resultado["formato"] == "PE"
    assert resultado["tipo"] == "EXE"
    assert resultado["protecciones"]["aslr"] is True
    assert any(seccion["nombre"] == ".text" for seccion in resultado["secciones"])
    assert resultado["bibliotecas"]


def _elf64(tipo: int = 3, pilaEjecutable: bool = False) -> bytes:
    """ELF64 little-endian minimo: PT_LOAD, PT_INTERP, PT_DYNAMIC (NEEDED + BIND_NOW), GNU_STACK y RELRO.

    Disposicion: cabecera (64) | 5 cabeceras de programa (5*56) | interprete | dynstr | dynamic |
    .shstrtab | 3 cabeceras de seccion (null, .text, .shstrtab).
    """
    base = 0x400000
    interprete = b"/lib64/ld-linux-x86-64.so.2\x00"
    dynstr = b"\x00libc.so.6\x00libssl.so.3\x00"
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    offInterp = 64 + 5 * 56
    offDynstr = offInterp + len(interprete)
    offDynamic = offDynstr + len(dynstr)
    dynamic = b"".join(struct.pack("<qQ", etiqueta, valor) for etiqueta, valor in (
        (1, 1), (1, 11), (5, base + offDynstr), (0x6FFFFFFB, 1), (0, 0),
    ))
    offShstrtab = offDynamic + len(dynamic)
    offSecciones = offShstrtab + len(shstrtab)
    tamanoTotal = offSecciones + 3 * 64
    cabecera = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9 + struct.pack(
        "<HHIQQQIHHHHHH", tipo, 62, 1, base + 0x1000, 64, offSecciones, 0, 64, 56, 5, 64, 3, 2,
    )
    programa = b"".join(struct.pack("<IIQQQQQQ", *campos) for campos in (
        (1, 5, 0, base, base, tamanoTotal, tamanoTotal, 0x1000),
        (3, 4, offInterp, base + offInterp, base + offInterp, len(interprete), len(interprete), 1),
        (2, 6, offDynamic, base + offDynamic, base + offDynamic, len(dynamic), len(dynamic), 8),
        (0x6474E551, 7 if pilaEjecutable else 6, 0, 0, 0, 0, 0, 16),
        (0x6474E552, 4, 0, base, base, 0, 0, 1),
    ))
    secciones = (
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        + struct.pack("<IIQQQQIIQQ", 1, 1, 0x6, base, 0, offInterp, 0, 0, 16, 0)
        + struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, offShstrtab, len(shstrtab), 0, 0, 1, 0)
    )
    return cabecera + programa + interprete + dynstr + dynamic + shstrtab + secciones


def test_analizarEjecutable_elfPie():
    resultado = ejecutables.analizarEjecutable(_elf64())
    assert resultado["formato"] == "ELF"
    assert resultado["bits"] == 64
    assert resultado["arquitectura"] == "x86-64"
    assert resultado["interprete"] == "/lib64/ld-linux-x86-64.so.2"
    assert resultado["bibliotecas"] == ["libc.so.6", "libssl.so.3"]
    assert resultado["protecciones"] == {"pie": True, "nx": True, "relro": "completo"}
    assert [seccion["nombre"] for seccion in resultado["secciones"]] == ["", ".text", ".shstrtab"]
    assert resultado["secciones"][1]["permisos"] == "r-x"
    assert resultado["sinSimbolos"] is True


def test_analizarEjecutable_elfSinPieYPilaEjecutable():
    resultado = ejecutables.analizarEjecutable(_elf64(tipo=2, pilaEjecutable=True))
    assert resultado["protecciones"]["pie"] is False
    assert resultado["protecciones"]["nx"] is False


@pytest.mark.parametrize("datos", [
    b"", b"texto plano", b"MZ" + b"\x00" * 100, b"\x7fELF\x02\x01", _elf64()[:100], b"\x7fELF\x09\x09" + b"\x00" * 100,
])
def test_analizarEjecutable_invalidos(datos):
    with pytest.raises(ValueError):
        ejecutables.analizarEjecutable(datos)


# --- Macros de Office ------------------------------------------------------------------------

from categories.archivos import macros  # noqa: E402

VBA_MALICIOSO = b'''Attribute VB_Name = "Module1"
Sub AutoOpen()
    Shell "powershell -enc SQBFAFgA", vbHide
    x = "http://malo.example/carga.exe"
End Sub
'''


def test_analizarMacros_vbaMalicioso():
    resultado = macros.analizarMacros(VBA_MALICIOSO, "modulo.bas")
    assert resultado["riesgo"] == "alto"
    assert resultado["tieneMacrosVba"] is True
    tipos = {indicador["tipo"] for indicador in resultado["indicadores"]}
    assert {"AutoExec", "Suspicious", "IOC"} <= tipos
    assert "Shell" in resultado["modulos"][0]["codigo"]


def test_analizarMacros_openXmlSinMacros():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as documento:
        documento.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        documento.writestr("word/document.xml", "<w:document/>")
    resultado = macros.analizarMacros(buffer.getvalue(), "limpio.docx")
    assert resultado["riesgo"] == "ninguno"
    assert resultado["modulos"] == []


@pytest.mark.parametrize("datos, nombre", [(b"", "a.doc"), (b"\xff\xd8\xff\xe0 imagen", "foto.jpg")])
def test_analizarMacros_noOffice(datos, nombre):
    with pytest.raises(ValueError):
        macros.analizarMacros(datos, nombre)


def test_analizarMacros_plazoAgotado(monkeypatch):
    def colgarse(*args, **kwargs):
        raise macros.subprocess.TimeoutExpired("olevba", 1)

    monkeypatch.setattr(macros.subprocess, "run", colgarse)
    with pytest.raises(ValueError, match="plazo"):
        macros.analizarMacros(VBA_MALICIOSO, "a.bas")


@pytest.mark.parametrize("nombre, esperado", [("../../etc/x.docm", "x.docm"), ("-rf.doc", "rf.doc"), ("", "documento"), ("a b;c.xls", "a_b_c.xls")])
def test_nombreSeguroParaOlevba(nombre, esperado):
    assert macros._nombreSeguro(nombre) == esperado
