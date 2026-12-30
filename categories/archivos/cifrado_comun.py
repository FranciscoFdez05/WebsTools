"""Lo que comparten los formatos de Cifrar / Descifrar Archivo.

Solo biblioteca estandar: lo importa tambien la aplicacion, que no necesita cargar el cifrado.
"""

FORMATO_WEBSTOOLS = "WebsTools (.cifrado)"
FORMATO_OPENPGP = "OpenPGP / GnuPG AES-256 (.gpg)"
FORMATO_AGE = "age ChaCha20-Poly1305 (.age)"
FORMATO_ZIP = "ZIP AES-256 (.zip)"
FORMATO_OPENSSL_256 = "OpenSSL AES-256-CBC (.enc)"
FORMATO_OPENSSL_128 = "OpenSSL AES-128-CBC (.enc)"
FORMATOS = (FORMATO_WEBSTOOLS, FORMATO_OPENPGP, FORMATO_AGE, FORMATO_ZIP, FORMATO_OPENSSL_256, FORMATO_OPENSSL_128)

# lo que recomienda OWASP para PBKDF2-HMAC-SHA256; openssl usa 10000 si no se le indica -iter
ITERACIONES_OPENSSL = 600_000
MIN_ITERACIONES_OPENSSL = 1000
MAX_ITERACIONES_OPENSSL = 10_000_000

# un ZIP o un .gpg de pocos KB puede declarar terabytes: por encima se rechaza
MAX_BYTES_DESCOMPRIMIDOS = 1024**3

ERROR_CONTRASENA = "Contrasena incorrecta o archivo danado"
ERROR_DESCOMPRIMIDO = "El contenido descomprimido es demasiado grande: el maximo es 1 GB"


def validarFormato(formato: str) -> str:
    """Devuelve el formato si es uno de ``FORMATOS``.

    Raises:
        ValueError: Si no existe.
    """
    if formato not in FORMATOS:
        raise ValueError(f"Formato no valido. Elige uno de estos: {', '.join(FORMATOS)}")
    return formato


def validarIteraciones(iteraciones: int | str) -> int:
    """Convierte y acota las iteraciones de PBKDF2.

    Raises:
        ValueError: Si no es un entero dentro de los limites.
    """
    try:
        valor = int(iteraciones)
    except (TypeError, ValueError):
        valor = 0
    if not MIN_ITERACIONES_OPENSSL <= valor <= MAX_ITERACIONES_OPENSSL:
        raise ValueError(f"Las iteraciones deben ser un numero entre {MIN_ITERACIONES_OPENSSL} y {MAX_ITERACIONES_OPENSSL}")
    return valor
