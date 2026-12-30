"""Mensajes OpenPGP cifrados con contrasena (RFC 4880), los de ``gpg --symmetric``.

Se escribe SKESK v4 con S2K iterado SHA-256 y un paquete de datos con MDC, que leen GnuPG,
Kleopatra, OpenPGP.js y el resto. Se leen ademas las variantes que producen esos programas.
"""

import base64
import binascii
import bz2
import hashlib
import hmac
import os
import re
import time
import zlib
from collections.abc import Iterator

from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from .cifrado_comun import ERROR_CONTRASENA, ERROR_DESCOMPRIMIDO, MAX_BYTES_DESCOMPRIMIDOS

FIRMA_ARMADURA = b"-----BEGIN PGP MESSAGE-----"
PAQUETE_CLAVE_PUBLICA = 1
PAQUETE_CLAVE_CONTRASENA = 3
PAQUETE_COMPRIMIDO = 8
PAQUETE_CIFRADO_ANTIGUO = 9
PAQUETE_LITERAL = 11
PAQUETE_CIFRADO_MDC = 18
PAQUETE_CIFRADO_OCB = 20
CABECERA_MDC = b"\xd3\x14"
TAMANO_SHA1 = 20
TAMANO_BLOQUE = 16
AES_256 = 9
BYTES_CLAVE_AES = {7: 16, 8: 24, AES_256: 32}
SHA_256 = 8
HASHES_S2K = {1: "md5", 2: "sha1", 3: "ripemd160", SHA_256: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}
S2K_ITERADO = 3
# el maximo del formato: 65 MB de SHA-256 por intento
CONTADOR_S2K = 0xFF
MAX_ANIDAMIENTO = 4
_ARMADURA = re.compile(rb"-----BEGIN PGP MESSAGE-----[ \t]*\r?\n(?:[^\r\n]+:[^\r\n]*\r?\n)*\s*([A-Za-z0-9+/=\s]+?)-----END PGP MESSAGE-----")
_ERROR_DANADO = "El archivo OpenPGP esta danado o incompleto"


def _derivar(contrasena: bytes, algoritmo: str, sal: bytes, bytesAHashear: int, bytesClave: int) -> bytes:
    semilla = sal + contrasena
    bytesAHashear = max(bytesAHashear, len(semilla))
    # se hashea a tandas: repetir la semilla entera ocuparia 65 MB
    tanda = semilla * max(1, min(2**16, bytesAHashear) // len(semilla))
    completas, resto = divmod(bytesAHashear, len(tanda))
    clave, prefijo = b"", b""
    while len(clave) < bytesClave:
        resumen = hashlib.new(algoritmo, prefijo, usedforsecurity=False)
        for _ in range(completas):
            resumen.update(tanda)
        resumen.update(tanda[:resto])
        clave += resumen.digest()
        prefijo += b"\0"
    return clave[:bytesClave]


def _bytesDelContador(contador: int) -> int:
    return (16 + (contador & 15)) << ((contador >> 4) + 6)


def _cfb(clave: bytes) -> Cipher:
    return Cipher(algorithms.AES(clave), CFB(bytes(TAMANO_BLOQUE)))


def _paquete(tipo: int, *partes: bytes) -> bytes:
    cuerpo = b"".join(partes)
    return b"".join((bytes([0xC0 | tipo, 0xFF]), len(cuerpo).to_bytes(4, "big"), cuerpo))


def cifrar(datos: bytes, contrasena: bytes, nombre: str) -> bytes:
    """Cifra como ``gpg --symmetric --cipher-algo AES256``.

    Raises:
        ValueError: Si el archivo no cabe en un paquete OpenPGP.
    """
    sal = os.urandom(8)
    clave = _derivar(contrasena, HASHES_S2K[SHA_256], sal, _bytesDelContador(CONTADOR_S2K), 32)
    nombreBytes = nombre.encode("utf-8")
    if len(nombreBytes) > 255:
        nombreBytes = b""
    prefijo = os.urandom(TAMANO_BLOQUE)
    try:
        literal = _paquete(PAQUETE_LITERAL, b"b", bytes([len(nombreBytes)]), nombreBytes, int(time.time()).to_bytes(4, "big"), datos)
        claro = b"".join((prefijo, prefijo[-2:], literal, CABECERA_MDC))
        cifrador = _cfb(clave).encryptor()
        cifrado = cifrador.update(claro) + cifrador.update(hashlib.sha1(claro, usedforsecurity=False).digest()) + cifrador.finalize()
        return _paquete(PAQUETE_CLAVE_CONTRASENA, bytes([4, AES_256, S2K_ITERADO, SHA_256]), sal, bytes([CONTADOR_S2K])) + _paquete(
            PAQUETE_CIFRADO_MDC, b"\x01", cifrado,
        )
    except OverflowError as error:
        raise ValueError("El archivo es demasiado grande para cifrarlo") from error


def _leerLongitud(datos: bytes, posicion: int) -> tuple[int, int, bool]:
    """Longitud en formato nuevo: valor, posicion siguiente y si es un trozo parcial."""
    primero = datos[posicion]
    if primero < 192:
        return primero, posicion + 1, False
    if primero < 224:
        return ((primero - 192) << 8) + datos[posicion + 1] + 192, posicion + 2, False
    if primero == 255:
        return int.from_bytes(datos[posicion + 1:posicion + 5], "big"), posicion + 5, False
    return 1 << (primero & 31), posicion + 1, True


def _leerPaquetes(datos: bytes) -> Iterator[tuple[int, bytes]]:
    posicion = 0
    while posicion < len(datos):
        etiqueta = datos[posicion]
        posicion += 1
        if not etiqueta & 0x80:
            raise ValueError(_ERROR_DANADO)
        trozos = []
        parcial = True
        if etiqueta & 0x40:
            tipo = etiqueta & 0x3F
            while parcial:
                longitud, posicion, parcial = _leerLongitud(datos, posicion)
                trozos.append(datos[posicion:posicion + longitud])
                if len(trozos[-1]) != longitud:
                    raise ValueError(_ERROR_DANADO)
                posicion += longitud
        else:
            tipo, clase = etiqueta >> 2 & 0xF, etiqueta & 3
            if clase == 3:
                longitud = len(datos) - posicion
            else:
                longitud = int.from_bytes(datos[posicion:posicion + (1 << clase)], "big")
                posicion += 1 << clase
            trozos.append(datos[posicion:posicion + longitud])
            if len(trozos[-1]) != longitud:
                raise ValueError(_ERROR_DANADO)
            posicion += longitud
        yield tipo, trozos[0] if len(trozos) == 1 else b"".join(trozos)


def _claveDeSesion(paquete: bytes, contrasena: bytes) -> bytes | None:
    """Clave que da la contrasena segun un paquete SKESK, o None si no es la suya o no se admite."""
    version, cifrado, tipoS2k, resumen = paquete[:4]
    if version != 4 or cifrado not in BYTES_CLAVE_AES or tipoS2k not in (0, 1, S2K_ITERADO) or resumen not in HASHES_S2K:
        return None
    posicion = 4
    sal, bytesAHashear = b"", 0
    if tipoS2k:
        sal, posicion = paquete[4:12], 12
    if tipoS2k == S2K_ITERADO:
        bytesAHashear, posicion = _bytesDelContador(paquete[12]), 13
    clave = _derivar(contrasena, HASHES_S2K[resumen], sal, bytesAHashear, BYTES_CLAVE_AES[cifrado])
    envuelta = paquete[posicion:]
    if not envuelta:
        return clave
    sesion = _cfb(clave).decryptor().update(envuelta)
    return sesion[1:] if BYTES_CLAVE_AES.get(sesion[0]) == len(sesion) - 1 else None


def _descifrarConMdc(paquete: bytes, clave: bytes) -> bytes | None:
    claro = _cfb(clave).decryptor().update(paquete[1:])
    fin = len(claro) - TAMANO_SHA1
    if fin < TAMANO_BLOQUE + 4 or claro[14:16] != claro[16:18] or claro[fin - 2:fin] != CABECERA_MDC:
        return None
    if not hmac.compare_digest(hashlib.sha1(memoryview(claro)[:fin], usedforsecurity=False).digest(), claro[fin:]):
        return None
    return claro[TAMANO_BLOQUE + 2:fin - 2]


def _descomprimir(paquete: bytes) -> bytes:
    algoritmo, datos = paquete[0], paquete[1:]
    if algoritmo == 0:
        return datos
    if algoritmo not in (1, 2, 3):
        raise ValueError("El archivo OpenPGP usa una compresion que no se admite")
    descompresor = bz2.BZ2Decompressor() if algoritmo == 3 else zlib.decompressobj(-15 if algoritmo == 1 else 15)
    try:
        claro = descompresor.decompress(datos, MAX_BYTES_DESCOMPRIMIDOS + 1)
    except (zlib.error, OSError) as error:
        raise ValueError(_ERROR_DANADO) from error
    if len(claro) > MAX_BYTES_DESCOMPRIMIDOS:
        raise ValueError(ERROR_DESCOMPRIMIDO)
    return claro


def _extraerLiteral(datos: bytes) -> tuple[str | None, bytes]:
    for _ in range(MAX_ANIDAMIENTO):
        # las firmas que pueda haber alrededor no se comprueban: aqui solo se descifra
        tipo, cuerpo = next((paquete for paquete in _leerPaquetes(datos) if paquete[0] in (PAQUETE_COMPRIMIDO, PAQUETE_LITERAL)), (None, b""))
        if tipo == PAQUETE_LITERAL:
            finNombre = 2 + cuerpo[1]
            return cuerpo[2:finNombre].decode("utf-8", errors="replace") or None, cuerpo[finNombre + 4:]
        if tipo is None:
            break
        datos = _descomprimir(cuerpo)
    raise ValueError("El archivo OpenPGP no contiene datos que se puedan extraer")


def esOpenPgp(archivo: bytes) -> bool:
    """Indica si parece un mensaje OpenPGP cifrado, en binario o con armadura de texto."""
    if archivo.startswith(FIRMA_ARMADURA):
        return True
    try:
        tipo, cuerpo = next(_leerPaquetes(archivo))
    except (ValueError, IndexError, StopIteration):
        return False
    return tipo in (PAQUETE_CLAVE_PUBLICA, PAQUETE_CLAVE_CONTRASENA) and cuerpo[:1] in (b"\x03", b"\x04", b"\x05", b"\x06")


def descifrar(archivo: bytes, contrasena: bytes) -> tuple[str | None, bytes]:
    """Descifra un mensaje OpenPGP protegido con contrasena.

    Args:
        archivo: Mensaje binario o con armadura de texto.
        contrasena: Contrasena en UTF-8.

    Returns:
        El nombre guardado dentro, o None si no lo lleva, y el contenido.

    Raises:
        ValueError: Si se cifro para una clave publica, usa algo que no se admite, la contrasena no
            es correcta o esta danado.
    """
    if archivo.startswith(FIRMA_ARMADURA):
        armadura = _ARMADURA.match(archivo)
        if armadura is None:
            raise ValueError(_ERROR_DANADO)
        # la ultima linea, "=XXXX", es un CRC: la integridad ya la da el MDC
        cuerpo = re.sub(rb"\r?\n=[A-Za-z0-9+/]{4}\s*$", b"", armadura[1])
        try:
            archivo = base64.b64decode(b"".join(cuerpo.split()), validate=True)
        except binascii.Error as error:
            raise ValueError(_ERROR_DANADO) from error
    try:
        paquetes = list(_leerPaquetes(archivo))
        sobres = [cuerpo for tipo, cuerpo in paquetes if tipo == PAQUETE_CLAVE_CONTRASENA]
        if not sobres:
            raise ValueError("El archivo OpenPGP se cifro para una clave publica, no con una contrasena")
        cifrado = next((cuerpo for tipo, cuerpo in paquetes if tipo == PAQUETE_CIFRADO_MDC and cuerpo[:1] == b"\x01"), None)
        if cifrado is None:
            if any(tipo in (PAQUETE_CIFRADO_ANTIGUO, PAQUETE_CIFRADO_OCB, PAQUETE_CIFRADO_MDC) for tipo, _ in paquetes):
                raise ValueError("El archivo OpenPGP usa un modo de cifrado que no se admite (sin MDC, OCB o RFC 9580): descifralo con gpg")
            raise ValueError(_ERROR_DANADO)
        if not any(sobre[0] == 4 and sobre[1] in BYTES_CLAVE_AES for sobre in sobres):
            raise ValueError("El archivo OpenPGP no usa AES: descifralo con gpg")
        for sobre in sobres:
            clave = _claveDeSesion(sobre, contrasena)
            claro = _descifrarConMdc(cifrado, clave) if clave else None
            if claro is not None:
                return _extraerLiteral(claro)
    # las longitudes y posiciones salen del archivo: si apuntan fuera, esta cortado
    except IndexError as error:
        raise ValueError(_ERROR_DANADO) from error
    raise ValueError(ERROR_CONTRASENA)
