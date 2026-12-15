"""Contrasena de Ajustes: donde se guarda, como se comprueba y la sesion del navegador.

**De donde sale la contrasena.** La elegida desde la web (crearla con el codigo del log o
cambiarla en Ajustes) se guarda como hash en `data/ajustes/password.json` y gana a la de
`.env` (`AJUSTES_PASSWORD`) o `config.ini` (`[app] ajustesPassword`), que siguen valiendo
mientras nadie la cambie desde la web. data/ no esta versionado y en Docker es el unico
directorio en el que la app puede escribir.

**Primera contrasena desde la red.** Sin ninguna configurada, cualquiera que llegase antes
podria quedarse con Ajustes. Para crearla hace falta un codigo de un solo uso que la app
escribe en su log al arrancar: solo lo ve quien tiene acceso al servidor.

**Sesion.** Tras entrar, la cookie de sesion de Flask (firmada con SECRET_KEY) guarda una
huella de la contrasena vigente. Al cambiarla, la huella deja de coincidir y las cookies de
los demas navegadores dejan de valer. La huella es un HMAC con la SECRET_KEY: la cookie es
legible (esta firmada, no cifrada) y un hash directo de la contrasena se podria atacar por
fuerza bruta fuera de linea.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import request, session
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config

log = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
RUTA_PASSWORD = RAIZ / "data" / "ajustes" / "password.json"

LONGITUD_MINIMA = 8
# el hash es caro a proposito (scrypt): una contrasena de megas seria trabajo regalado
LONGITUD_MAXIMA = 256
BYTES_CODIGO = 9
CLAVE_SESION = "ajustes"
PERMISOS_ARCHIVO = 0o600


class ErrorPassword(ValueError):
    """Codigo, contrasena actual o contrasena nueva no validos; el usuario puede corregirlo."""


class AlmacenPassword:
    """Repository del hash de la contrasena elegida desde la web.

    Args:
        ruta: Archivo JSON donde se guarda el hash.
    """

    def __init__(self, ruta: Path):
        self.ruta = ruta

    def leerHash(self) -> str:
        """Devuelve el hash guardado, o cadena vacia si no hay o el archivo no se puede leer.

        Returns:
            El hash en el formato de werkzeug.security, o "".
        """
        try:
            datos = json.loads(self.ruta.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return ""
        except (OSError, ValueError):
            # un archivo roto no puede dejar Ajustes sin proteger si hay otra contrasena en
            # .env; se avisa y se sigue con esa
            log.exception("No se pudo leer %s; se ignora", self.ruta)
            return ""
        hashGuardado = datos.get("hash") if isinstance(datos, dict) else None
        return hashGuardado if isinstance(hashGuardado, str) else ""

    def guardarHash(self, hashPassword: str) -> None:
        """Escribe el hash de forma atomica y solo legible por el usuario del proceso.

        Args:
            hashPassword: Hash generado con werkzeug.security.generate_password_hash.

        Raises:
            OSError: Si no se puede escribir en data/.
        """
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        contenido = json.dumps({"hash": hashPassword, "actualizado": datetime.now(timezone.utc).isoformat()})
        rutaTemporal = self.ruta.with_suffix(".tmp")
        descriptor = os.open(rutaTemporal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PERMISOS_ARCHIVO)
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            archivo.write(contenido)
        os.replace(rutaTemporal, self.ruta)


almacen = AlmacenPassword(RUTA_PASSWORD)

_cerrojo = threading.Lock()
_codigoConfiguracion: str | None = None


def _textoIgual(a: str, b: str) -> bool:
    # compare_digest con str solo admite ASCII; en bytes acepta cualquier contrasena
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def hayPassword() -> bool:
    """Indica si Ajustes tiene contrasena, guardada desde la web o configurada."""
    return bool(almacen.leerHash() or Config.ajustesPassword)


def passwordCorrecta(enviada: str | None) -> bool:
    """Comprueba una contrasena contra la vigente.

    Args:
        enviada: Contrasena recibida; None o vacia nunca es correcta.

    Returns:
        True si coincide.
    """
    if not enviada or len(enviada) > LONGITUD_MAXIMA:
        return False
    hashGuardado = almacen.leerHash()
    if hashGuardado:
        return check_password_hash(hashGuardado, enviada)
    return bool(Config.ajustesPassword) and _textoIgual(enviada, Config.ajustesPassword)


def _huella() -> str:
    """HMAC de la contrasena vigente: cambia en cuanto cambia la contrasena."""
    material = almacen.leerHash() or Config.ajustesPassword
    return hmac.new(Config.secretKey.encode("utf-8"), b"ajustes\0" + material.encode("utf-8"), hashlib.sha256).hexdigest()


def _validarNueva(nueva: str, repetida: str) -> None:
    """Rechaza una contrasena nueva demasiado corta, demasiado larga o mal repetida.

    Raises:
        ErrorPassword: Con el motivo, para mostrarlo tal cual.
    """
    if len(nueva) < LONGITUD_MINIMA:
        raise ErrorPassword(f"La contrasena nueva debe tener al menos {LONGITUD_MINIMA} caracteres.")
    if len(nueva) > LONGITUD_MAXIMA:
        raise ErrorPassword(f"La contrasena nueva no puede pasar de {LONGITUD_MAXIMA} caracteres.")
    if not _textoIgual(nueva, repetida):
        raise ErrorPassword("Las dos contrasenas nuevas no coinciden.")


def _guardar(nueva: str) -> None:
    almacen.guardarHash(generate_password_hash(nueva))
    log.warning("Contrasena de Ajustes cambiada desde la web (%s)", almacen.ruta)


def codigoConfiguracion() -> str:
    """Devuelve el codigo de un solo uso para crear la primera contrasena desde la red.

    La primera llamada lo genera y lo escribe en el log del servidor, que es el unico sitio
    donde se puede leer.

    Returns:
        El codigo vigente.
    """
    global _codigoConfiguracion
    with _cerrojo:
        if _codigoConfiguracion is None:
            _codigoConfiguracion = secrets.token_urlsafe(BYTES_CODIGO)
            log.warning(
                "Ajustes no tiene contrasena. Para crearla desde otro equipo abre /ajustes y "
                "usa este codigo de un solo uso: %s", _codigoConfiguracion,
            )
        return _codigoConfiguracion


def anunciarCodigoSiHaceFalta() -> None:
    """Escribe el codigo en el log al arrancar si todavia no hay contrasena."""
    if not hayPassword():
        codigoConfiguracion()


def crearPasswordInicial(codigo: str, nueva: str, repetida: str) -> None:
    """Crea la primera contrasena con el codigo del log.

    Args:
        codigo: Codigo de un solo uso escrito en el log.
        nueva: Contrasena elegida.
        repetida: La misma, repetida.

    Raises:
        ErrorPassword: Si ya hay contrasena, el codigo no coincide o la nueva no es valida.
    """
    global _codigoConfiguracion
    # dentro del cerrojo: dos peticiones con el codigo correcto a la vez no pueden crear dos
    with _cerrojo:
        if hayPassword():
            raise ErrorPassword("Ajustes ya tiene contrasena: inicia sesion con ella.")
        if _codigoConfiguracion is None or not _textoIgual(codigo or "", _codigoConfiguracion):
            raise ErrorPassword("El codigo no es correcto. Copialo del log del servidor.")
        _validarNueva(nueva, repetida)
        _guardar(nueva)
        _codigoConfiguracion = None


def cambiarPassword(actual: str, nueva: str, repetida: str) -> None:
    """Cambia la contrasena desde Ajustes.

    Sin contrasena previa (solo se llega asi desde el propio servidor) no se pide la actual.

    Args:
        actual: Contrasena vigente.
        nueva: Contrasena elegida.
        repetida: La misma, repetida.

    Raises:
        ErrorPassword: Si la actual no es correcta o la nueva no es valida.
    """
    global _codigoConfiguracion
    with _cerrojo:
        if hayPassword() and not passwordCorrecta(actual):
            raise ErrorPassword("La contrasena actual no es correcta.")
        _validarNueva(nueva, repetida)
        _guardar(nueva)
        _codigoConfiguracion = None


def iniciarSesion(recordar: bool = True) -> None:
    """Marca el navegador como autenticado.

    Args:
        recordar: True para que la cookie sobreviva a cerrar el navegador.
    """
    session[CLAVE_SESION] = _huella()
    session.permanent = recordar


def cerrarSesion() -> None:
    """Quita la autenticacion de Ajustes de la cookie de este navegador."""
    session.pop(CLAVE_SESION, None)


def sesionValida() -> bool:
    """True si la cookie de este navegador corresponde a la contrasena vigente."""
    token = session.get(CLAVE_SESION)
    return isinstance(token, str) and hayPassword() and _textoIgual(token, _huella())


def peticionAutenticada() -> bool:
    """True si la peticion trae una sesion valida o la contrasena por HTTP Basic.

    Basic se sigue aceptando para scripts y curl; el navegador usa la cookie.
    """
    return sesionValida() or passwordCorrecta(getattr(request.authorization, "password", None))
