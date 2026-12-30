"""ZIP con cifrado AES-256 de WinZip (AE-2), el que abren 7-Zip, WinRAR, WinZip o Keka.

``zipfile`` no sabe cifrar ni leer AES: aqui se escribe el contenedor a mano y, al descifrar, se usa
solo para leer el indice y para el cifrado antiguo (ZipCrypto).
"""

import hmac
import io
import os
import struct
import sys
import time
import zipfile
import zlib
from array import array
from typing import NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .cifrado_comun import ERROR_CONTRASENA, ERROR_DESCOMPRIMIDO, MAX_BYTES_DESCOMPRIMIDOS

FIRMA = b"PK\x03\x04"
METODO_AES = 99
ID_EXTRA_AES = 0x9901
VERSION_AE2 = 2
FUERZA_AES_256 = 3
# fijadas por el formato
ITERACIONES = 1000
TAMANO_VERIFICADOR = 2
TAMANO_MAC = 10
VERSION_NECESARIA = 51
BANDERA_CIFRADO = 0x1
BANDERA_CIFRADO_FUERTE = 0x40
BANDERA_UTF8 = 0x800
MAX_BYTES_SIN_ZIP64 = 2**32 - 2**16
BYTES_POR_TANDA = 1024 * 1024


class _Claves(NamedTuple):
    cifrado: bytes
    autenticacion: bytes
    verificador: bytes


def _derivar(contrasena: bytes, sal: bytes, bytesClave: int) -> _Claves:
    # SHA-1 lo impone el formato
    material = PBKDF2HMAC(hashes.SHA1(), 2 * bytesClave + TAMANO_VERIFICADOR, sal, ITERACIONES).derive(contrasena)
    return _Claves(material[:bytesClave], material[bytesClave:2 * bytesClave], material[2 * bytesClave:])


def _aplicarCtr(clave: bytes, datos: bytes) -> bytes:
    """AES-CTR con el contador en little endian y desde 1; el modo CTR normal lo lleva en big endian."""
    generador = Cipher(algorithms.AES(clave), modes.ECB()).encryptor()
    partes = []
    for inicio in range(0, len(datos), BYTES_POR_TANDA):
        tanda = datos[inicio:inicio + BYTES_POR_TANDA]
        bloques = (len(tanda) + 15) // 16
        primero = inicio // 16 + 1
        contadores = array("Q", bytes(16 * bloques))
        contadores[::2] = array("Q", range(primero, primero + bloques))
        if sys.byteorder == "big":
            contadores.byteswap()
        flujo = generador.update(contadores.tobytes())[:len(tanda)]
        partes.append((int.from_bytes(tanda, "little") ^ int.from_bytes(flujo, "little")).to_bytes(len(tanda), "little"))
    return b"".join(partes)


def cifrar(datos: bytes, contrasena: bytes, nombre: str) -> bytes:
    """Crea un ZIP con un unico archivo cifrado con AES-256.

    Raises:
        ValueError: Si no cabe en un ZIP sin las extensiones de 64 bits.
    """
    compresor = zlib.compressobj(wbits=-15)
    contenido, metodo = compresor.compress(datos) + compresor.flush(), zipfile.ZIP_DEFLATED
    if len(contenido) >= len(datos):
        contenido, metodo = datos, zipfile.ZIP_STORED
    if len(datos) > MAX_BYTES_SIN_ZIP64:
        raise ValueError("El archivo es demasiado grande para el formato ZIP: el maximo son 4 GB")

    sal = os.urandom(16)
    claves = _derivar(contrasena, sal, 32)
    cifrado = _aplicarCtr(claves.cifrado, contenido)
    cuerpo = b"".join((sal, claves.verificador, cifrado, hmac.digest(claves.autenticacion, cifrado, "sha1")[:TAMANO_MAC]))

    nombreBytes = nombre.encode("utf-8")
    extra = struct.pack("<HHH2sBH", ID_EXTRA_AES, 7, VERSION_AE2, b"AE", FUERZA_AES_256, metodo)
    ahora = time.localtime()
    fecha = (max(ahora.tm_year, 1980) - 1980) << 9 | ahora.tm_mon << 5 | ahora.tm_mday
    hora = ahora.tm_hour << 11 | ahora.tm_min << 5 | ahora.tm_sec // 2
    # AE-2 deja el CRC a cero: delataria el contenido y ya esta el HMAC
    comun = struct.pack(
        "<HHHHHIIIHH", VERSION_NECESARIA, BANDERA_CIFRADO | BANDERA_UTF8, METODO_AES, hora, fecha, 0, len(cuerpo), len(datos), len(nombreBytes), len(extra),
    )
    cabeceraLocal = FIRMA + comun + nombreBytes + extra
    # hecho en Unix (3) y con permisos rw-r--r--
    central = b"PK\x01\x02" + struct.pack("<H", 3 << 8 | VERSION_NECESARIA) + comun + struct.pack("<HHHII", 0, 0, 0, 0o100644 << 16, 0) + nombreBytes + extra
    final = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(central), len(cabeceraLocal) + len(cuerpo), 0)
    return b"".join((cabeceraLocal, cuerpo, central, final))


def _leerExtraAes(extra: bytes) -> tuple[int, int]:
    """Bytes de la clave y metodo de compresion real de una entrada AES."""
    while len(extra) >= 4:
        identificador, longitud = struct.unpack_from("<HH", extra)
        if identificador == ID_EXTRA_AES and longitud >= 7 and len(extra) >= 11:
            fuerza, metodo = struct.unpack_from("<BH", extra, 8)
            if fuerza in (1, 2, 3):
                return 8 + 8 * fuerza, metodo
        extra = extra[4 + longitud:]
    raise ValueError("El ZIP esta danado")


def _descifrarAes(archivo: bytes, entrada: zipfile.ZipInfo, contrasena: bytes, maximo: int) -> bytes:
    bytesClave, metodo = _leerExtraAes(entrada.extra)
    cabecera = archivo[entrada.header_offset:entrada.header_offset + 30]
    if len(cabecera) < 30 or not cabecera.startswith(FIRMA):
        raise ValueError("El ZIP esta danado")
    longitudNombre, longitudExtra = struct.unpack_from("<HH", cabecera, 26)
    inicio = entrada.header_offset + 30 + longitudNombre + longitudExtra
    cuerpo = archivo[inicio:inicio + entrada.compress_size]
    tamanoSal = bytesClave // 2
    if len(cuerpo) != entrada.compress_size or len(cuerpo) < tamanoSal + TAMANO_VERIFICADOR + TAMANO_MAC:
        raise ValueError("El archivo cifrado esta incompleto")

    claves = _derivar(contrasena, cuerpo[:tamanoSal], bytesClave)
    cifrado, mac = cuerpo[tamanoSal + TAMANO_VERIFICADOR:-TAMANO_MAC], cuerpo[-TAMANO_MAC:]
    if not hmac.compare_digest(hmac.digest(claves.autenticacion, cifrado, "sha1")[:TAMANO_MAC], mac):
        raise ValueError(ERROR_CONTRASENA)
    contenido = _aplicarCtr(claves.cifrado, cifrado)
    if metodo == zipfile.ZIP_DEFLATED:
        contenido = zlib.decompressobj(-15).decompress(contenido, maximo + 1)
    elif metodo != zipfile.ZIP_STORED:
        raise ValueError("El ZIP usa una compresion que no se admite: descifralo con 7-Zip")
    return contenido


def _leerEntrada(archivo: bytes, comprimido: zipfile.ZipFile, entrada: zipfile.ZipInfo, contrasena: bytes, maximo: int) -> bytes:
    if entrada.flag_bits & BANDERA_CIFRADO_FUERTE:
        raise ValueError("El ZIP usa el cifrado propio de PKWARE, que no se admite")
    if entrada.compress_type == METODO_AES:
        contenido = _descifrarAes(archivo, entrada, contrasena, maximo)
    else:
        with comprimido.open(entrada, pwd=contrasena) as abierto:
            contenido = abierto.read(maximo + 1)
    if len(contenido) > maximo:
        raise ValueError(ERROR_DESCOMPRIMIDO)
    return contenido


def descifrar(archivo: bytes, contrasena: bytes) -> tuple[str | None, bytes]:
    """Descifra un ZIP con AES o con el cifrado antiguo.

    Args:
        archivo: Contenido del ZIP.
        contrasena: Contrasena en UTF-8.

    Returns:
        Nombre y contenido del archivo si solo hay uno. Con varios, None y un ZIP sin cifrar con todos.

    Raises:
        ValueError: Si no esta cifrado, la contrasena no es correcta o esta danado.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(archivo)) as comprimido:
            entradas = comprimido.infolist()
            if not any(entrada.flag_bits & BANDERA_CIFRADO for entrada in entradas):
                raise ValueError("El ZIP no esta cifrado: no hace falta contrasena para abrirlo")
            if len(entradas) == 1:
                return entradas[0].filename, _leerEntrada(archivo, comprimido, entradas[0], contrasena, MAX_BYTES_DESCOMPRIMIDOS)
            salida, restante = io.BytesIO(), MAX_BYTES_DESCOMPRIMIDOS
            with zipfile.ZipFile(salida, "w", zipfile.ZIP_DEFLATED) as descifrado:
                for entrada in entradas:
                    contenido = b"" if entrada.is_dir() else _leerEntrada(archivo, comprimido, entrada, contrasena, restante)
                    restante -= len(contenido)
                    nueva = zipfile.ZipInfo(entrada.filename, entrada.date_time)
                    nueva.compress_type, nueva.external_attr = zipfile.ZIP_DEFLATED, entrada.external_attr
                    descifrado.writestr(nueva, contenido)
            return None, salida.getvalue()
    except NotImplementedError as error:
        raise ValueError("El ZIP usa una compresion que no se admite: descifralo con 7-Zip") from error
    # RuntimeError es lo que lanza zipfile con una contrasena equivocada
    except (RuntimeError, zlib.error, EOFError) as error:
        raise ValueError(ERROR_CONTRASENA) from error
    except (zipfile.BadZipFile, struct.error, OSError, OverflowError) as error:
        # la contrasena de ZipCrypto se comprueba con un solo byte: 1 de cada 256 falla ya en el CRC
        raise ValueError(f"{ERROR_CONTRASENA}, o el ZIP no es valido") from error
