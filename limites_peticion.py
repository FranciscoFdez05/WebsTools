"""Limites de uso que se aplican a la peticion en curso segun quien la hace.

El administrador (usuario root) no tiene cuotas; los demas, las de Ajustes > Limites. Esta
decision vive aqui para que la subida, los campos, el limitador y el sandbox la tomen igual.

Solo se levantan cuotas: el aislamiento del sandbox, los turnos de analisis y la comprobacion de
CSRF valen tambien para root, porque un archivo hostil lo es lo suba quien lo suba.
"""

from flask import has_request_context

import acceso_ajustes
from config import Config

PIXELES_POR_MEGAPIXEL = 1_000_000
# "sin limite" para setrlimit y los temporizadores, que exigen un numero: 1 TB queda por encima
# de cualquier servidor y manda la memoria del contenedor
MEMORIA_SIN_LIMITE_MB = 1024 * 1024
# un dia y no infinito: un analisis colgado acaba soltando su turno y su hilo de gunicorn
PLAZO_SIN_LIMITE_SEGUNDOS = 24 * 3600


def sinLimites() -> bool:
    """Indica si la peticion en curso es del administrador con sesion iniciada.

    Solo vale la cookie de sesion y no la contrasena por HTTP Basic: comprobarla calcula un hash
    caro, y hacerlo antes del limitador dejaria saturar el servidor con contrasenas falsas.

    Returns:
        True para root; False para cuentas, anonimos y codigo fuera de una peticion.
    """
    return has_request_context() and acceso_ajustes.sesionValida()


def maxPixelesImagen() -> int | None:
    """Pixeles que puede tener una imagen subida.

    Returns:
        El maximo, o None si no hay limite (el valor que entiende Pillow).
    """
    return None if sinLimites() else Config.maxMegapixeles * PIXELES_POR_MEGAPIXEL


def memoriaSandboxMb() -> int:
    """Memoria maxima del proceso de analisis, en MB."""
    return MEMORIA_SIN_LIMITE_MB if sinLimites() else Config.sandboxMemoriaMb


def plazoSandboxSegundos() -> int:
    """Segundos que puede durar un analisis antes de matar su proceso."""
    return PLAZO_SIN_LIMITE_SEGUNDOS if sinLimites() else Config.sandboxPlazoSegundos
