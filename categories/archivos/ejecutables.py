"""Analisis estatico de ejecutables PE (Windows) y ELF (Linux).

Muestra lo que se mira primero al triar un binario: arquitectura, secciones con su entropia
(las muy altas delatan un empaquetador), bibliotecas importadas, funciones de la API que suele
usar el malware y las protecciones de compilacion (ASLR, DEP/NX, PIE, RELRO, CFG).

PE se lee con pefile, que ya usa "Analizar Firma Digital". ELF se lee a mano con ``struct``:
las cabeceras son tablas de tamano fijo y asi no hace falta otra dependencia. Todo acceso se
comprueba contra el tamano real del archivo, porque los binarios maliciosos suelen venir
truncados o con cabeceras manipuladas a proposito.
"""

import collections
import datetime
import math
import struct

import pefile

MAX_SECCIONES = 128
MAX_IMPORTS_POR_BIBLIOTECA = 300
# entropia de Shannon a partir de la cual una seccion parece comprimida o cifrada
ENTROPIA_EMPAQUETADO = 7.2
# funciones que, juntas, son tipicas de inyeccion, descarga, persistencia o evasion
APIS_SOSPECHOSAS = {
    "inyeccion": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
                  "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"},
    "descarga": {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
                 "InternetReadFile", "WinHttpOpen", "HttpSendRequestA", "HttpSendRequestW"},
    "ejecucion": {"WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "CreateProcessA", "CreateProcessW"},
    "evasion": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                "OutputDebugStringA", "GetTickCount", "NtSetInformationThread"},
    "persistencia": {"RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
                     "CreateServiceA", "CreateServiceW"},
    "cifrado": {"CryptEncrypt", "CryptDecrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA", "CryptAcquireContextW"},
    "teclado": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState"},
    "cargaDinamica": {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress"},
}
SECCIONES_EMPAQUETADOR = {
    "UPX0": "UPX", "UPX1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite",
    ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS", ".themida": "Themida", ".vmp0": "VMProtect",
    ".vmp1": "VMProtect", ".enigma1": "Enigma", ".nsp0": "NsPack", "PEC2": "PECompact",
}

MAQUINAS_ELF = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
TIPOS_ELF = {1: "REL (objeto reubicable)", 2: "EXEC (ejecutable)", 3: "DYN (biblioteca o ejecutable PIE)", 4: "CORE (volcado)"}
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 3, 0x6474E551, 0x6474E552
DT_NEEDED, DT_STRTAB, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 1, 5, 24, 30, 0x6FFFFFFB
SHF_WRITE, SHF_EXECINSTR = 0x1, 0x4
MAX_BIBLIOTECAS_ELF = 200


def _entropia(datos: bytes) -> float:
    if not datos:
        return 0.0
    total = len(datos)
    return round(-sum(cuenta / total * math.log2(cuenta / total) for cuenta in collections.Counter(datos).values()), 3)


# --- PE ----------------------------------------------------------------------------------------

def _seccionesPe(pe: pefile.PE) -> list[dict]:
    secciones = []
    for seccion in pe.sections[:MAX_SECCIONES]:
        nombre = seccion.Name.rstrip(b"\x00").decode("latin-1")
        caracteristicas = seccion.Characteristics
        permisos = ("r" if caracteristicas & 0x40000000 else "-") + ("w" if caracteristicas & 0x80000000 else "-") + ("x" if caracteristicas & 0x20000000 else "-")
        entropia = _entropia(seccion.get_data())
        avisos = []
        if permisos == "rwx":
            avisos.append("escritura y ejecucion a la vez")
        if entropia >= ENTROPIA_EMPAQUETADO:
            avisos.append("entropia muy alta (empaquetada o cifrada)")
        if seccion.SizeOfRawData == 0 and seccion.Misc_VirtualSize > 0 and permisos[2] == "x":
            avisos.append("ejecutable vacia en disco (se rellena al cargar: tipico de empaquetadores)")
        secciones.append({
            "nombre": nombre, "tamanoVirtual": seccion.Misc_VirtualSize, "tamanoEnDisco": seccion.SizeOfRawData,
            "permisos": permisos, "entropia": entropia, "avisos": avisos,
        })
    return secciones


def _importsPe(pe: pefile.PE) -> tuple[list[dict], dict[str, list[str]]]:
    bibliotecas = []
    nombresImportados = set()
    for entrada in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        funciones = [
            importacion.name.decode("latin-1") if importacion.name else f"ordinal {importacion.ordinal}"
            for importacion in entrada.imports[:MAX_IMPORTS_POR_BIBLIOTECA]
        ]
        nombresImportados.update(funciones)
        bibliotecas.append({"biblioteca": entrada.dll.decode("latin-1"), "funciones": len(entrada.imports), "nombres": funciones})
    sospechosas = {
        categoria: sorted(apis & nombresImportados)
        for categoria, apis in APIS_SOSPECHOSAS.items() if apis & nombresImportados
    }
    return bibliotecas, sospechosas


def _proteccionesPe(pe: pefile.PE) -> dict:
    caracteristicas = pe.OPTIONAL_HEADER.DllCharacteristics
    return {
        "aslr": bool(caracteristicas & 0x0040),
        "aslrAltaEntropia": bool(caracteristicas & 0x0020),
        "dep": bool(caracteristicas & 0x0100),
        "cfg": bool(caracteristicas & 0x4000),
        "sinSeh": bool(caracteristicas & 0x0400),
    }


def analizarPe(datos: bytes) -> dict:
    """Analisis estatico de un ejecutable o DLL de Windows.

    Raises:
        ValueError: Si no es un PE valido.
    """
    try:
        pe = pefile.PE(data=datos, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
    except pefile.PEFormatError as error:
        raise ValueError(f"No se pudo analizar el ejecutable PE: {error}")
    try:
        cabecera = pe.FILE_HEADER
        es64 = pe.OPTIONAL_HEADER.Magic == 0x20B
        secciones = _seccionesPe(pe)
        bibliotecas, sospechosas = _importsPe(pe)
        exportaciones = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        finUltimaSeccion = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections), default=0)
        empaquetadores = sorted({SECCIONES_EMPAQUETADOR[s["nombre"]] for s in secciones if s["nombre"] in SECCIONES_EMPAQUETADOR})
        resultado = {
            "formato": "PE",
            "arquitectura": pefile.MACHINE_TYPE.get(cabecera.Machine, hex(cabecera.Machine)).replace("IMAGE_FILE_MACHINE_", ""),
            "bits": 64 if es64 else 32,
            "tipo": "DLL" if cabecera.Characteristics & 0x2000 else "EXE",
            "subsistema": pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)).replace("IMAGE_SUBSYSTEM_", ""),
            # el enlazador lo rellena con la hora de compilacion, aunque se puede falsificar
            "fechaCompilacion": datetime.datetime.fromtimestamp(cabecera.TimeDateStamp, datetime.timezone.utc).isoformat(),
            "puntoEntrada": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "imphash": pe.get_imphash() or None,
            "protecciones": _proteccionesPe(pe),
            "empaquetador": empaquetadores or None,
            "bytesOverlay": max(len(datos) - finUltimaSeccion, 0),
            "secciones": secciones,
            "bibliotecas": bibliotecas,
            "apisSospechosas": sospechosas,
            "exportaciones": len(exportaciones.symbols) if exportaciones else 0,
        }
    except (pefile.PEFormatError, AttributeError, IndexError, struct.error, ValueError, OverflowError) as error:
        raise ValueError(f"Ejecutable PE mal formado: {error}")
    finally:
        pe.close()
    return resultado


# --- ELF ---------------------------------------------------------------------------------------

class _LectorElf:
    """Lee estructuras de un ELF respetando su clase (32/64 bits) y su orden de bytes."""

    def __init__(self, datos: bytes):
        if len(datos) < 52:
            raise ValueError("ELF truncado: no cabe la cabecera")
        clase, orden = datos[4], datos[5]
        if clase not in (1, 2) or orden not in (1, 2):
            raise ValueError("Cabecera ELF no valida (clase u orden de bytes desconocidos)")
        self.datos = datos
        self.es64 = clase == 2
        self.orden = "<" if orden == 1 else ">"

    def leer(self, formato: str, posicion: int) -> tuple:
        estructura = struct.Struct(self.orden + formato)
        if posicion < 0 or posicion + estructura.size > len(self.datos):
            raise ValueError("ELF truncado o con desplazamientos fuera del archivo")
        return estructura.unpack_from(self.datos, posicion)

    def cadena(self, posicion: int) -> str:
        if not 0 <= posicion < len(self.datos):
            return ""
        fin = self.datos.find(b"\x00", posicion, posicion + 4096)
        return self.datos[posicion:fin if fin != -1 else posicion + 4096].decode("latin-1")


def _cabeceraElf(lector: _LectorElf) -> dict:
    if lector.es64:
        campos = lector.leer("HHIQQQIHHHHHH", 16)
    else:
        campos = lector.leer("HHIIIIIHHHHHH", 16)
    tipo, maquina, _, entrada, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx = campos
    return {"tipo": tipo, "maquina": maquina, "entrada": entrada, "phoff": phoff, "phentsize": phentsize,
            "phnum": phnum, "shoff": shoff, "shentsize": shentsize, "shnum": min(shnum, MAX_SECCIONES), "shstrndx": shstrndx}


def _segmentosElf(lector: _LectorElf, cabecera: dict) -> list[dict]:
    segmentos = []
    for indice in range(min(cabecera["phnum"], MAX_SECCIONES)):
        posicion = cabecera["phoff"] + indice * cabecera["phentsize"]
        if lector.es64:
            tipo, banderas, offset, virtual, _, tamano, _, _ = lector.leer("IIQQQQQQ", posicion)
        else:
            tipo, offset, virtual, _, tamano, _, banderas, _ = lector.leer("IIIIIIII", posicion)
        segmentos.append({"tipo": tipo, "banderas": banderas, "offset": offset, "virtual": virtual, "tamano": tamano})
    return segmentos


def _seccionesElf(lector: _LectorElf, cabecera: dict) -> list[dict]:
    crudas = []
    for indice in range(cabecera["shnum"]):
        posicion = cabecera["shoff"] + indice * cabecera["shentsize"]
        if lector.es64:
            nombre, tipo, banderas, _, offset, tamano, _, _, _, _ = lector.leer("IIQQQQIIQQ", posicion)
        else:
            nombre, tipo, banderas, _, offset, tamano, _, _, _, _ = lector.leer("IIIIIIIIII", posicion)
        crudas.append((nombre, tipo, banderas, offset, tamano))
    tablaNombres = crudas[cabecera["shstrndx"]][3] if cabecera["shstrndx"] < len(crudas) else None
    secciones = []
    for nombre, tipo, banderas, offset, tamano in crudas:
        # tipo 8 (NOBITS, .bss) no ocupa espacio en el archivo
        contenido = lector.datos[offset:offset + tamano] if tipo != 8 else b""
        permisos = "r" + ("w" if banderas & SHF_WRITE else "-") + ("x" if banderas & SHF_EXECINSTR else "-")
        entropia = _entropia(contenido)
        secciones.append({
            "nombre": lector.cadena(tablaNombres + nombre) if tablaNombres is not None else "",
            "tamano": tamano, "permisos": permisos, "entropia": entropia,
            "avisos": ["entropia muy alta (empaquetada o cifrada)"] if entropia >= ENTROPIA_EMPAQUETADO else [],
        })
    return secciones


def _dinamicaElf(lector: _LectorElf, segmentos: list[dict]) -> tuple[list[str], bool]:
    """Bibliotecas NEEDED y si se enlaza con BIND_NOW (necesario para RELRO completo)."""
    dinamico = next((segmento for segmento in segmentos if segmento["tipo"] == PT_DYNAMIC), None)
    if dinamico is None:
        return [], False
    formato, tamano = ("qQ", 16) if lector.es64 else ("iI", 8)
    entradas = []
    for posicion in range(dinamico["offset"], dinamico["offset"] + min(dinamico["tamano"], 64 * 1024), tamano):
        etiqueta, valor = lector.leer(formato, posicion)
        if etiqueta == 0:
            break
        entradas.append((etiqueta, valor))
    bindNow = any(etiqueta == DT_BIND_NOW or (etiqueta == DT_FLAGS and valor & 0x8) or (etiqueta == DT_FLAGS_1 and valor & 0x1) for etiqueta, valor in entradas)
    # los nombres de NEEDED son desplazamientos en .dynstr, de la que DT_STRTAB da la direccion
    # virtual; el segmento cargable que la contiene dice donde esta en el archivo
    strtab = next((valor for etiqueta, valor in entradas if etiqueta == DT_STRTAB), None)
    bibliotecas = []
    if strtab is not None:
        base = _virtualAOffset(segmentos, strtab)
        if base is not None:
            bibliotecas = [lector.cadena(base + valor) for etiqueta, valor in entradas if etiqueta == DT_NEEDED][:MAX_BIBLIOTECAS_ELF]
    return bibliotecas, bindNow


def _virtualAOffset(segmentos: list[dict], direccion: int) -> int | None:
    """Traduce una direccion virtual a desplazamiento en el archivo usando los PT_LOAD."""
    for segmento in segmentos:
        if segmento["tipo"] == PT_LOAD and segmento["virtual"] <= direccion < segmento["virtual"] + segmento["tamano"]:
            return segmento["offset"] + direccion - segmento["virtual"]
    return None


def analizarElf(datos: bytes) -> dict:
    """Analisis estatico de un binario ELF de Linux.

    Raises:
        ValueError: Si no es un ELF valido o esta truncado.
    """
    lector = _LectorElf(datos)
    cabecera = _cabeceraElf(lector)
    segmentos = _segmentosElf(lector, cabecera)
    secciones = _seccionesElf(lector, cabecera)
    bibliotecas, bindNow = _dinamicaElf(lector, segmentos)
    pilaEjecutable = next((bool(segmento["banderas"] & 0x1) for segmento in segmentos if segmento["tipo"] == PT_GNU_STACK), True)
    interpreteSeg = next((segmento for segmento in segmentos if segmento["tipo"] == PT_INTERP), None)
    interprete = lector.cadena(interpreteSeg["offset"]) if interpreteSeg else None
    relro = any(segmento["tipo"] == PT_GNU_RELRO for segmento in segmentos)
    nombresSecciones = {seccion["nombre"] for seccion in secciones}
    return {
        "formato": "ELF",
        "bits": 64 if lector.es64 else 32,
        "ordenBytes": "little-endian" if lector.orden == "<" else "big-endian",
        "arquitectura": MAQUINAS_ELF.get(cabecera["maquina"], str(cabecera["maquina"])),
        "tipo": TIPOS_ELF.get(cabecera["tipo"], str(cabecera["tipo"])),
        "puntoEntrada": hex(cabecera["entrada"]),
        "interprete": interprete,
        "enlazadoEstatico": interprete is None and cabecera["tipo"] == 2,
        "protecciones": {
            "pie": cabecera["tipo"] == 3 and interprete is not None,
            "nx": not pilaEjecutable,
            "relro": ("completo" if bindNow else "parcial") if relro else "no",
        },
        "sinSimbolos": ".symtab" not in nombresSecciones,
        "empaquetador": ["UPX"] if b"UPX!" in datos[:4096] else None,
        "bibliotecas": bibliotecas,
        "secciones": secciones,
    }


def analizarEjecutable(datos: bytes) -> dict:
    """Detecta si el archivo es PE o ELF y lo analiza.

    Args:
        datos: Bytes del ejecutable.

    Returns:
        Arquitectura, secciones, bibliotecas, protecciones y, en PE, APIs sospechosas.

    Raises:
        ValueError: Si esta vacio, no es PE ni ELF o esta mal formado.
    """
    if not datos:
        raise ValueError("El archivo esta vacio")
    if datos.startswith(b"MZ"):
        return analizarPe(datos)
    if datos.startswith(b"\x7fELF"):
        try:
            return analizarElf(datos)
        except struct.error as error:
            raise ValueError(f"ELF mal formado: {error}")
    raise ValueError("Solo se analizan ejecutables PE (Windows) y ELF (Linux); Mach-O no esta soportado")
