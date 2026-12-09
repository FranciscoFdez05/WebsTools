"""Segundo factor TOTP (RFC 6238) y claves SSH.

TOTP se implementa con ``hmac`` de la biblioteca estandar: el algoritmo cabe en pocas lineas y
asi no hace falta una dependencia mas. Las claves SSH usan ``cryptography``, que ya esta.
"""

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
import urllib.parse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from .certificados import describirClavePublica

ACCIONES_TOTP = ("generar", "codigo-actual", "verificar", "qr")
ALGORITMOS_TOTP = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
DIGITOS_TOTP = (6, 8)
PERIODO_TOTP_POR_DEFECTO = 30
# 160 bits: el tamano que recomienda la RFC 4226 para el secreto con HMAC-SHA1
BYTES_SECRETO_TOTP = 20
# pasos de tolerancia a cada lado al verificar: cubre relojes desfasados hasta un periodo
VENTANA_VERIFICACION_TOTP = 1

TIPOS_CLAVE_SSH = ("ed25519", "rsa-4096")
ACCIONES_SSH = ("generar", "huella")
MAX_CARACTERES_COMENTARIO_SSH = 200


def _decodificarSecretoBase32(secreto: str) -> bytes:
    """Decodifica un secreto TOTP en Base32 tolerando espacios, minusculas y falta de relleno.

    Raises:
        ValueError: Si no es Base32 valido.
    """
    limpio = re.sub(r"[\s-]", "", secreto or "").upper()
    if not limpio:
        raise ValueError("Falta el secreto (Base32, como el que muestra la app al dar de alta el 2FA)")
    try:
        return base64.b32decode(limpio + "=" * (-len(limpio) % 8))
    except (ValueError, base64.binascii.Error):
        raise ValueError("El secreto no es Base32 valido (solo letras A-Z y digitos 2-7)")


def _parametrosTotp(digitos: object, periodo: object, algoritmo: str) -> tuple[int, int, str]:
    try:
        digitos = int(str(digitos).strip() or DIGITOS_TOTP[0])
        periodo = int(str(periodo).strip() or PERIODO_TOTP_POR_DEFECTO)
    except ValueError:
        raise ValueError("Digitos y periodo deben ser numeros")
    if digitos not in DIGITOS_TOTP:
        raise ValueError("Los digitos deben ser 6 u 8")
    if not 10 <= periodo <= 300:
        raise ValueError("El periodo debe estar entre 10 y 300 segundos")
    algoritmo = (algoritmo or "SHA1").upper()
    if algoritmo not in ALGORITMOS_TOTP:
        raise ValueError(f"Algoritmo no valido. Usa uno de: {', '.join(ALGORITMOS_TOTP)}")
    return digitos, periodo, algoritmo


def calcularCodigoTotp(clave: bytes, momento: float, digitos: int = 6, periodo: int = 30, algoritmo: str = "SHA1") -> str:
    """Codigo TOTP de un instante (RFC 6238, truncado dinamico de la RFC 4226).

    Args:
        clave: Secreto ya decodificado.
        momento: Instante Unix en segundos.
        digitos: Longitud del codigo.
        periodo: Duracion de cada codigo en segundos.
        algoritmo: SHA1, SHA256 o SHA512.

    Returns:
        El codigo con ceros a la izquierda.

    Example:
        >>> calcularCodigoTotp(b"12345678901234567890", 59, 8)
        '94287082'
    """
    contador = int(momento // periodo)
    resumen = hmac.new(clave, struct.pack(">Q", contador), ALGORITMOS_TOTP[algoritmo]).digest()
    desplazamiento = resumen[-1] & 0x0F
    numero = struct.unpack(">I", resumen[desplazamiento:desplazamiento + 4])[0] & 0x7FFFFFFF
    return str(numero % 10 ** digitos).zfill(digitos)


def construirUriTotp(secreto: str, cuenta: str, emisor: str, digitos: int, periodo: int, algoritmo: str) -> str:
    """URI otpauth:// que entienden Google Authenticator, Aegis, 1Password, etc."""
    cuenta = (cuenta or "usuario").strip()
    emisor = (emisor or "").strip()
    etiqueta = f"{emisor}:{cuenta}" if emisor else cuenta
    parametros = {"secret": secreto, "digits": digitos, "period": periodo, "algorithm": algoritmo}
    if emisor:
        parametros["issuer"] = emisor
    return f"otpauth://totp/{urllib.parse.quote(etiqueta)}?{urllib.parse.urlencode(parametros)}"


def gestionarTotp(accion: str, secreto: str = "", codigo: str = "", cuenta: str = "", emisor: str = "",
                  digitos: object = 6, periodo: object = PERIODO_TOTP_POR_DEFECTO, algoritmo: str = "SHA1",
                  momento: float | None = None) -> dict:
    """Genera un secreto TOTP, calcula el codigo actual o verifica uno.

    Args:
        accion: ``generar``, ``codigo-actual`` o ``verificar`` (``qr`` lo resuelve la ruta con
            ``uriTotpParaQr``).
        secreto: Secreto en Base32 (no hace falta al generar).
        codigo: Codigo a verificar.
        cuenta: Nombre de la cuenta para la URI (ej. el email).
        emisor: Servicio que emite el 2FA.
        digitos: 6 u 8.
        periodo: Segundos que dura cada codigo.
        algoritmo: SHA1 (el que usan casi todas las apps), SHA256 o SHA512.
        momento: Instante Unix de referencia; por defecto, el actual.

    Returns:
        Segun la accion: secreto y URI, codigo actual y segundos restantes, o si el codigo vale.

    Raises:
        ValueError: Si la accion o algun parametro no son validos.
    """
    if accion not in ACCIONES_TOTP or accion == "qr":
        raise ValueError(f"Accion no valida. Usa una de: {', '.join(ACCIONES_TOTP)}")
    digitos, periodo, algoritmo = _parametrosTotp(digitos, periodo, algoritmo)
    momento = time.time() if momento is None else momento
    if accion == "generar":
        secreto = base64.b32encode(secrets.token_bytes(BYTES_SECRETO_TOTP)).decode("ascii").rstrip("=")
    clave = _decodificarSecretoBase32(secreto)
    secretoNormalizado = base64.b32encode(clave).decode("ascii").rstrip("=")
    actual = calcularCodigoTotp(clave, momento, digitos, periodo, algoritmo)
    restantes = periodo - int(momento % periodo)

    if accion == "verificar":
        codigo = re.sub(r"\s", "", codigo or "")
        if not codigo.isdigit():
            raise ValueError("Escribe el codigo a verificar (solo digitos)")
        for desfase in range(-VENTANA_VERIFICACION_TOTP, VENTANA_VERIFICACION_TOTP + 1):
            esperado = calcularCodigoTotp(clave, momento + desfase * periodo, digitos, periodo, algoritmo)
            # comparacion en tiempo constante: no revela cuantos digitos coinciden
            if hmac.compare_digest(esperado, codigo):
                return {"valido": True, "desfasePeriodos": desfase}
        return {"valido": False, "nota": "Si el codigo es de tu app y no valida, revisa la hora del movil y del servidor"}

    resultado = {"codigoActual": actual, "segundosRestantes": restantes, "secreto": secretoNormalizado}
    if accion == "generar":
        resultado["uri"] = construirUriTotp(secretoNormalizado, cuenta, emisor, digitos, periodo, algoritmo)
        resultado["nota"] = "Para el QR, ejecuta la accion qr con este secreto. Guarda el secreto como copia de seguridad: no se almacena."
    return resultado


def uriTotpParaQr(secreto: str, cuenta: str = "", emisor: str = "", digitos: object = 6,
                  periodo: object = PERIODO_TOTP_POR_DEFECTO, algoritmo: str = "SHA1") -> str:
    """URI otpauth validada, lista para convertirla en codigo QR.

    Raises:
        ValueError: Si el secreto o los parametros no son validos.
    """
    digitos, periodo, algoritmo = _parametrosTotp(digitos, periodo, algoritmo)
    secretoNormalizado = base64.b32encode(_decodificarSecretoBase32(secreto)).decode("ascii").rstrip("=")
    return construirUriTotp(secretoNormalizado, cuenta, emisor, digitos, periodo, algoritmo)


def _huellasSsh(blob: bytes) -> dict:
    """Huellas de una clave publica SSH tal como las muestra ``ssh-keygen -l``."""
    sha256 = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    md5 = hashlib.md5(blob, usedforsecurity=False).hexdigest()
    return {"huellaSha256": f"SHA256:{sha256}", "huellaMd5": "MD5:" + ":".join(md5[i:i + 2] for i in range(0, 32, 2))}


def _generarClaveSsh(tipo: str, comentario: str, frase: str) -> dict:
    if tipo not in TIPOS_CLAVE_SSH:
        raise ValueError(f"Tipo no valido. Usa uno de: {', '.join(TIPOS_CLAVE_SSH)}")
    comentario = (comentario or "").strip()
    if len(comentario) > MAX_CARACTERES_COMENTARIO_SSH or any(caracter in comentario for caracter in "\r\n"):
        raise ValueError(f"El comentario debe ser una sola linea de hasta {MAX_CARACTERES_COMENTARIO_SSH} caracteres")
    clavePrivada = ed25519.Ed25519PrivateKey.generate() if tipo == "ed25519" else rsa.generate_private_key(65537, 4096)
    cifrado = serialization.BestAvailableEncryption(frase.encode("utf-8")) if frase else serialization.NoEncryption()
    privada = clavePrivada.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, cifrado).decode("ascii")
    publica = clavePrivada.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")
    blob = base64.b64decode(publica.split()[1])
    resultado = {
        "tipo": tipo,
        "clavePublica": f"{publica} {comentario}".strip(),
        "clavePrivada": privada,
        "cifradaConFrase": bool(frase),
        **_huellasSsh(blob),
    }
    if not frase:
        resultado["aviso"] = "La clave privada no tiene frase de paso: cualquiera que copie el archivo podra usarla"
    return resultado


def huellaClavePublicaSsh(texto: str) -> dict:
    """Tipo, tamano y huellas de una clave publica SSH (una linea de authorized_keys).

    Raises:
        ValueError: Si no es una clave publica SSH valida.
    """
    partes = (texto or "").strip().split(maxsplit=2)
    if len(partes) < 2:
        raise ValueError("Pega una clave publica SSH (ssh-ed25519 AAAA... comentario)")
    try:
        clave = serialization.load_ssh_public_key(f"{partes[0]} {partes[1]}".encode("ascii"))
        blob = base64.b64decode(partes[1], validate=True)
    except (ValueError, UnicodeEncodeError, base64.binascii.Error) as error:
        raise ValueError(f"Clave publica SSH no valida: {error}")
    return {"algoritmo": partes[0], **describirClavePublica(clave), "comentario": partes[2] if len(partes) > 2 else None, **_huellasSsh(blob)}


def gestionarClaveSsh(accion: str, tipo: str = "ed25519", comentario: str = "", frase: str = "", clavePublica: str = "") -> dict:
    """Genera un par de claves SSH o calcula la huella de una clave publica.

    Args:
        accion: ``generar`` o ``huella``.
        tipo: ``ed25519`` (recomendado) o ``rsa-4096`` (para sistemas antiguos).
        comentario: Comentario de la clave publica (ej. usuario@equipo).
        frase: Frase de paso para cifrar la clave privada (recomendable).
        clavePublica: Clave publica a analizar (accion ``huella``).

    Returns:
        Las claves en formato OpenSSH y sus huellas, o los datos de la clave publica.

    Raises:
        ValueError: Si la accion o los datos no son validos.
    """
    if accion == "generar":
        return _generarClaveSsh(tipo, comentario, frase)
    if accion == "huella":
        return huellaClavePublicaSsh(clavePublica)
    raise ValueError(f"Accion no valida. Usa una de: {', '.join(ACCIONES_SSH)}")
