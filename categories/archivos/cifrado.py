"""Cifrado y descifrado de archivos con contrasena, en el formato propio o en el de otros programas.

Los formatos compatibles estan en ``cifrado_openpgp``, ``cifrado_age``, ``cifrado_zip`` y
``cifrado_openssl``. Al descifrar, el formato se reconoce por los primeros bytes.

Formato propio (.cifrado)::

    firma "WTSC" (4) | version (1) | sal (16) | nonce (12) | cuerpo cifrado con AES-256-GCM

El cuerpo lleva dentro la longitud del nombre original (2), el nombre y los datos. La cabecera va
como datos asociados: si se altera un solo byte del archivo, el descifrado falla en vez de
devolver un contenido manipulado. La version fija tambien los parametros de scrypt.
"""

import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import cifrado_age, cifrado_openpgp, cifrado_openssl, cifrado_zip
from .cifrado_comun import (
    ERROR_CONTRASENA,
    FORMATO_AGE,
    FORMATO_OPENPGP,
    FORMATO_OPENSSL_128,
    FORMATO_WEBSTOOLS,
    FORMATO_ZIP,
    ITERACIONES_OPENSSL,
    validarFormato,
    validarIteraciones,
)
from .logic import _nombreSeguro

FIRMA_CIFRADO = b"WTSC"
VERSION_CIFRADO = 1
EXTENSION_CIFRADO = ".cifrado"
TAMANO_SAL = 16
TAMANO_NONCE = 12
TAMANO_ETIQUETA_GCM = 16
TAMANO_CABECERA = len(FIRMA_CIFRADO) + 1 + TAMANO_SAL + TAMANO_NONCE
BYTES_LONGITUD_NOMBRE = 2
# unos 128 MB y decimas de segundo por intento: encarece probar contrasenas a la fuerza
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
# extensiones de los formatos compatibles: al descifrar se quitan si el archivo no guarda su nombre
EXTENSIONES_COMPATIBLES = (".gpg", ".pgp", ".asc", ".age", ".enc")


def _aBytes(contrasena: str) -> bytes:
    # NFC: la misma tilde puede llegar como uno o dos caracteres segun el sistema del cliente
    return unicodedata.normalize("NFC", contrasena).encode("utf-8")


def _derivarClave(contrasena: str, sal: bytes) -> bytes:
    return Scrypt(salt=sal, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(_aBytes(contrasena))


def _bytesClaveOpenssl(formato: str) -> int:
    return 16 if formato == FORMATO_OPENSSL_128 else 32


def cifrarArchivo(
    fileBytes: bytes,
    nombreOriginal: str,
    contrasena: str,
    confirmacion: str,
    formato: str = FORMATO_WEBSTOOLS,
    iteraciones: int | str = ITERACIONES_OPENSSL,
) -> tuple[str, bytes]:
    """Cifra un archivo con una contrasena.

    Args:
        fileBytes: Contenido del archivo.
        nombreOriginal: Nombre con el que se subio.
        contrasena: Contrasena de la que sale la clave.
        confirmacion: La contrasena repetida: una errata dejaria el archivo irrecuperable.
        formato: Uno de ``cifrado_comun.FORMATOS``.
        iteraciones: Iteraciones de PBKDF2; solo se usan en los formatos de OpenSSL.

    Returns:
        El nombre del archivo cifrado y su contenido.

    Raises:
        ValueError: Si falta algun dato, las contrasenas no coinciden, el formato no existe o el
            archivo es demasiado grande.
    """
    if not fileBytes:
        raise ValueError("El archivo esta vacio")
    if not contrasena:
        raise ValueError("Falta la contrasena")
    if not confirmacion:
        raise ValueError("Repite la contrasena para cifrar: si tuviera una errata no podrias recuperar el archivo")
    if contrasena != confirmacion:
        raise ValueError("Las contrasenas no coinciden")
    validarFormato(formato)

    nombre = _nombreSeguro(nombreOriginal)
    if formato == FORMATO_WEBSTOOLS:
        return nombre + EXTENSION_CIFRADO, _cifrarPropio(fileBytes, nombre, contrasena)
    clave = _aBytes(contrasena)
    if formato == FORMATO_OPENPGP:
        return nombre + ".gpg", cifrado_openpgp.cifrar(fileBytes, clave, nombre)
    if formato == FORMATO_AGE:
        return nombre + ".age", cifrado_age.cifrar(fileBytes, clave)
    if formato == FORMATO_ZIP:
        return nombre + ".zip", cifrado_zip.cifrar(fileBytes, clave, nombre)
    return nombre + ".enc", cifrado_openssl.cifrar(fileBytes, clave, _bytesClaveOpenssl(formato), validarIteraciones(iteraciones))


def _cifrarPropio(fileBytes: bytes, nombre: str, contrasena: str) -> bytes:
    nombreBytes = nombre.encode("utf-8")
    sal, nonce = os.urandom(TAMANO_SAL), os.urandom(TAMANO_NONCE)
    cabecera = FIRMA_CIFRADO + bytes([VERSION_CIFRADO]) + sal + nonce
    cuerpo = len(nombreBytes).to_bytes(BYTES_LONGITUD_NOMBRE, "big") + nombreBytes + fileBytes
    try:
        return cabecera + AESGCM(_derivarClave(contrasena, sal)).encrypt(nonce, cuerpo, cabecera)
    except OverflowError as error:
        raise ValueError("El archivo es demasiado grande para cifrarlo: el maximo son 2 GB") from error


def _nombreSinExtension(nombreSubido: str) -> str:
    nombre = _nombreSeguro(nombreSubido)
    base, extension = os.path.splitext(nombre)
    return base if base and extension.lower() in EXTENSIONES_COMPATIBLES else f"descifrado-{nombre}"


def descifrarArchivo(
    fileBytes: bytes,
    contrasena: str,
    nombreSubido: str = "",
    formato: str = FORMATO_WEBSTOOLS,
    iteraciones: int | str = ITERACIONES_OPENSSL,
) -> tuple[str, bytes]:
    """Recupera un archivo cifrado con ``cifrarArchivo`` o con un programa compatible.

    Args:
        fileBytes: Contenido del archivo cifrado.
        contrasena: Contrasena con la que se cifro.
        nombreSubido: Nombre del archivo cifrado, para los formatos que no guardan el original.
        formato: Solo decide el tamano de clave de los archivos de OpenSSL, que no lo indican; los
            demas formatos se reconocen por su contenido.
        iteraciones: Iteraciones de PBKDF2; solo se usan en los archivos de OpenSSL.

    Returns:
        El nombre original, si se conoce, y el contenido descifrado.

    Raises:
        ValueError: Si no se reconoce el formato, la contrasena no es la correcta o el archivo se
            ha modificado.
    """
    if not fileBytes:
        raise ValueError("El archivo esta vacio")
    if not contrasena:
        raise ValueError("Falta la contrasena")
    validarFormato(formato)
    if fileBytes.startswith(FIRMA_CIFRADO):
        return _descifrarPropio(fileBytes, contrasena)

    clave = _aBytes(contrasena)
    nombre = None
    if fileBytes.startswith((cifrado_openssl.FIRMA, cifrado_openssl.FIRMA_BASE64)):
        datos = cifrado_openssl.descifrar(fileBytes, clave, _bytesClaveOpenssl(formato), validarIteraciones(iteraciones))
    elif fileBytes.startswith((cifrado_age.FIRMA, cifrado_age.FIRMA_ARMADURA)):
        datos = cifrado_age.descifrar(fileBytes, clave)
    elif fileBytes.startswith(cifrado_zip.FIRMA):
        nombre, datos = cifrado_zip.descifrar(fileBytes, clave)
    elif cifrado_openpgp.esOpenPgp(fileBytes):
        nombre, datos = cifrado_openpgp.descifrar(fileBytes, clave)
    else:
        raise ValueError("El archivo no se cifro con esta herramienta ni con un formato compatible (OpenPGP, age, ZIP u OpenSSL)")
    return _nombreSeguro(nombre) if nombre else _nombreSinExtension(nombreSubido), datos


def _descifrarPropio(fileBytes: bytes, contrasena: str) -> tuple[str, bytes]:
    if len(fileBytes) < TAMANO_CABECERA + BYTES_LONGITUD_NOMBRE + TAMANO_ETIQUETA_GCM:
        raise ValueError("El archivo cifrado esta incompleto")
    version = fileBytes[len(FIRMA_CIFRADO)]
    if version != VERSION_CIFRADO:
        raise ValueError(f"Version de archivo cifrado no soportada ({version})")

    cabecera = fileBytes[:TAMANO_CABECERA]
    nonce = cabecera[-TAMANO_NONCE:]
    sal = cabecera[-TAMANO_NONCE - TAMANO_SAL:-TAMANO_NONCE]
    try:
        cuerpo = AESGCM(_derivarClave(contrasena, sal)).decrypt(nonce, fileBytes[TAMANO_CABECERA:], cabecera)
    except InvalidTag as error:
        raise ValueError(ERROR_CONTRASENA) from error
    except OverflowError as error:
        raise ValueError("El archivo es demasiado grande para descifrarlo: el maximo son 2 GB") from error

    inicioDatos = BYTES_LONGITUD_NOMBRE + int.from_bytes(cuerpo[:BYTES_LONGITUD_NOMBRE], "big")
    # quien conoce la contrasena puede fabricar el archivo a mano: el nombre se vuelve a limpiar
    nombre = _nombreSeguro(cuerpo[BYTES_LONGITUD_NOMBRE:inicioDatos].decode("utf-8", errors="replace"))
    return nombre, cuerpo[inicioDatos:]
