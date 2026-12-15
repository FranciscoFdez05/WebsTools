"""Cuentas de usuario con acceso limitado: solo herramientas y con su propio limite de subida.

**Quien es quien.** El administrador entra con el usuario `root` y la contrasena de Ajustes
(ver acceso_ajustes); no tiene entrada en este archivo. Las cuentas las crea el administrador
desde Ajustes > Cuentas y no pueden abrir Ajustes ni ninguna de sus APIs.

**Donde se guardan.** En `data/cuentas/cuentas.json`: si se exige iniciar sesion para usar la
web y la lista de cuentas, con la contrasena como hash de werkzeug. data/ no esta versionado y
en Docker es el unico directorio en el que la app puede escribir.

**Sesion.** La cookie firmada de Flask guarda el nombre y una huella (HMAC con la SECRET_KEY)
del hash vigente de la cuenta. Borrar la cuenta o cambiarle la contrasena invalida en el acto
las sesiones abiertas con ella, igual que hace Ajustes con su contrasena.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import threading
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from flask import session
from werkzeug.security import check_password_hash, generate_password_hash

import acceso_ajustes
from config import SUBIDA_MAXIMA_CONFIGURABLE_MB, Config

log = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
RUTA_CUENTAS = RAIZ / "data" / "cuentas" / "cuentas.json"

CLAVE_SESION = "cuenta"
# el nombre del administrador en el formulario de acceso. "webstools" es el usuario oculto que
# llevaba el formulario antiguo: los gestores de contrasenas lo tienen guardado con la de Ajustes
NOMBRE_ADMIN = "root"
# "admin" fue el nombre hasta la 2.1.0: sigue entrando por el mismo motivo que "webstools"
NOMBRES_RESERVADOS = frozenset({NOMBRE_ADMIN, "admin", "webstools"})
PATRON_NOMBRE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
LIMITE_SUBIDA_MINIMO_MB = 1
# el mismo tope que admite Ajustes > Limites para la subida global
LIMITE_SUBIDA_MAXIMO_MB = SUBIDA_MAXIMA_CONFIGURABLE_MB
# acota el tamano del archivo y el trabajo de cada lectura; muy por encima de un uso domestico
MAX_CUENTAS = 500
PERMISOS_ARCHIVO = 0o600
# hash valido de una contrasena que nadie conoce: con un usuario inexistente se compara contra
# el igualmente, asi el tiempo de respuesta no revela que nombres existen
_HASH_SENUELO = generate_password_hash("cuenta-inexistente")


class ErrorCuenta(ValueError):
    """Nombre, contrasena o limite no validos, o cuenta inexistente; el mensaje se muestra tal cual."""


@dataclass(frozen=True)
class Cuenta:
    """Una cuenta de usuario.

    Attributes:
        nombre: Identificador con el que entra, en minusculas.
        hashPassword: Hash de werkzeug.security de su contrasena.
        limiteSubidaMb: Tamano maximo de cada subida que haga, en MB.
        creada: Fecha de creacion en ISO 8601 (UTC).
    """

    nombre: str
    hashPassword: str
    limiteSubidaMb: int
    creada: str

    def publica(self) -> dict:
        """Datos que puede ver el panel de Ajustes: todo menos el hash.

        Returns:
            Nombre, limite propio, limite que se aplica de verdad y fecha de creacion.
        """
        return {
            "nombre": self.nombre,
            "limiteSubidaMb": self.limiteSubidaMb,
            "limiteEfectivoMb": limiteEfectivoMb(self),
            "creada": self.creada,
        }


@dataclass(frozen=True)
class EstadoCuentas:
    """Contenido de cuentas.json.

    Attributes:
        exigirSesion: True si la web solo se usa con sesion de administrador o de cuenta.
        cuentas: Cuentas por nombre.
    """

    exigirSesion: bool
    cuentas: dict[str, Cuenta]


class AlmacenCuentas:
    """Repository de cuentas.json, con cache invalidada por la fecha de modificacion.

    Cada peticion con sesion de cuenta consulta su entrada: la cache evita releer y parsear el
    archivo en cada una mientras nadie lo cambie.

    Args:
        ruta: Archivo JSON donde se guardan las cuentas.
    """

    def __init__(self, ruta: Path):
        self.ruta = ruta
        self._cache: tuple[int, EstadoCuentas] | None = None

    def leer(self) -> EstadoCuentas:
        """Devuelve el estado guardado; vacio si no hay archivo o esta roto.

        Returns:
            Si se exige sesion y las cuentas validas del archivo.
        """
        try:
            marca = self.ruta.stat().st_mtime_ns
        except FileNotFoundError:
            return EstadoCuentas(False, {})
        except OSError:
            log.exception("No se pudo consultar %s; se trata como vacio", self.ruta)
            return EstadoCuentas(False, {})
        if self._cache is not None and self._cache[0] == marca:
            return self._cache[1]
        estado = self._parsear()
        self._cache = (marca, estado)
        return estado

    def _parsear(self) -> EstadoCuentas:
        try:
            datos = json.loads(self.ruta.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # un archivo roto no tumba la web: se avisa y se sigue como si no hubiera cuentas
            log.exception("No se pudo leer %s; se ignora", self.ruta)
            return EstadoCuentas(False, {})
        if not isinstance(datos, dict):
            log.warning("%s no contiene un objeto JSON; se ignora", self.ruta)
            return EstadoCuentas(False, {})
        cuentas = {}
        for entrada in datos.get("cuentas") or []:
            try:
                cuenta = Cuenta(**entrada)
            except TypeError:
                log.warning("Cuenta mal formada en %s; se ignora", self.ruta)
                continue
            cuentas[cuenta.nombre] = cuenta
        return EstadoCuentas(datos.get("exigirSesion") is True, cuentas)

    def guardar(self, estado: EstadoCuentas) -> None:
        """Escribe el estado de forma atomica y solo legible por el usuario del proceso.

        Args:
            estado: Estado completo a guardar.

        Raises:
            OSError: Si no se puede escribir en data/.
        """
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        contenido = json.dumps(
            {"exigirSesion": estado.exigirSesion, "cuentas": [asdict(cuenta) for cuenta in estado.cuentas.values()]},
            indent=2,
        )
        rutaTemporal = self.ruta.with_suffix(".tmp")
        descriptor = os.open(rutaTemporal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PERMISOS_ARCHIVO)
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            archivo.write(contenido)
        os.replace(rutaTemporal, self.ruta)
        self._cache = None


almacen = AlmacenCuentas(RUTA_CUENTAS)
# leer-modificar-escribir: dos altas a la vez no pueden perder una de ellas
_cerrojo = threading.Lock()


# --- validacion ------------------------------------------------------------------------------

def normalizarNombre(nombre: str) -> str:
    """Pasa un nombre a la forma con la que se guarda (sin espacios y en minusculas).

    Args:
        nombre: Nombre tal como lo escribio el usuario.

    Returns:
        El nombre normalizado.
    """
    return (nombre or "").strip().lower()


def esNombreAdmin(nombre: str | None) -> bool:
    """Indica si el nombre del formulario de acceso corresponde al administrador.

    Vacio cuenta como administrador: el formulario antiguo solo pedia la contrasena y los
    scripts que lo usen siguen funcionando.

    Args:
        nombre: Valor del campo usuario.

    Returns:
        True si hay que comprobar la contrasena de Ajustes.
    """
    normalizado = normalizarNombre(nombre or "")
    return not normalizado or normalizado in NOMBRES_RESERVADOS


def _validarNombre(nombre: str) -> None:
    if nombre in NOMBRES_RESERVADOS:
        raise ErrorCuenta(f"El nombre {nombre} esta reservado para el administrador.")
    if not PATRON_NOMBRE.match(nombre):
        raise ErrorCuenta(
            "El nombre debe tener de 3 a 32 caracteres: letras minusculas, numeros, punto, guion "
            "o guion bajo, y empezar por letra o numero."
        )


def _validarPassword(password: str) -> None:
    if not isinstance(password, str) or len(password) < acceso_ajustes.LONGITUD_MINIMA:
        raise ErrorCuenta(f"La contrasena debe tener al menos {acceso_ajustes.LONGITUD_MINIMA} caracteres.")
    if len(password) > acceso_ajustes.LONGITUD_MAXIMA:
        raise ErrorCuenta(f"La contrasena no puede pasar de {acceso_ajustes.LONGITUD_MAXIMA} caracteres.")


def _validarLimite(limiteMb: object) -> int:
    # bool es int en Python: True no puede colarse como "1 MB"
    if isinstance(limiteMb, bool) or not isinstance(limiteMb, int):
        raise ErrorCuenta("El limite de subida debe ser un numero entero de MB.")
    if not LIMITE_SUBIDA_MINIMO_MB <= limiteMb <= LIMITE_SUBIDA_MAXIMO_MB:
        raise ErrorCuenta(
            f"El limite de subida debe estar entre {LIMITE_SUBIDA_MINIMO_MB} y {LIMITE_SUBIDA_MAXIMO_MB} MB."
        )
    return limiteMb


def _cuentaExistente(estado: EstadoCuentas, nombre: str) -> Cuenta:
    cuenta = estado.cuentas.get(normalizarNombre(nombre))
    if cuenta is None:
        raise ErrorCuenta("No existe ninguna cuenta con ese nombre.")
    return cuenta


# --- servicio --------------------------------------------------------------------------------

def limiteEfectivoMb(cuenta: Cuenta) -> int:
    """Limite de subida que se aplica a una cuenta: el suyo, sin pasar nunca del global.

    Args:
        cuenta: Cuenta a consultar.

    Returns:
        MB maximos por subida.
    """
    return min(cuenta.limiteSubidaMb, Config.maxUploadMb)


def listarCuentas() -> list[dict]:
    """Cuentas guardadas, ordenadas por nombre y sin hashes.

    Returns:
        Lista de diccionarios de Cuenta.publica().
    """
    return [cuenta.publica() for _, cuenta in sorted(almacen.leer().cuentas.items())]


def exigeSesion() -> bool:
    """True si la web solo se puede usar con sesion de administrador o de cuenta."""
    return almacen.leer().exigirSesion


def fijarExigirSesion(exigir: bool) -> None:
    """Activa o desactiva la obligacion de iniciar sesion para usar la web.

    Args:
        exigir: Nuevo valor.
    """
    with _cerrojo:
        estado = almacen.leer()
        almacen.guardar(replace(estado, exigirSesion=bool(exigir)))
    log.warning("Inicio de sesion obligatorio %s desde Ajustes", "activado" if exigir else "desactivado")


def crearCuenta(nombre: str, password: str, limiteSubidaMb: object) -> Cuenta:
    """Da de alta una cuenta nueva.

    Args:
        nombre: Nombre con el que entrara.
        password: Contrasena inicial.
        limiteSubidaMb: MB maximos por subida.

    Returns:
        La cuenta creada.

    Raises:
        ErrorCuenta: Si algun dato no es valido, el nombre ya existe o se llego al maximo.
    """
    nombre = normalizarNombre(nombre)
    _validarNombre(nombre)
    _validarPassword(password)
    limite = _validarLimite(limiteSubidaMb)
    with _cerrojo:
        estado = almacen.leer()
        if nombre in estado.cuentas:
            raise ErrorCuenta(f"Ya existe una cuenta llamada {nombre}.")
        if len(estado.cuentas) >= MAX_CUENTAS:
            raise ErrorCuenta(f"Se ha llegado al maximo de {MAX_CUENTAS} cuentas.")
        cuenta = Cuenta(nombre, generate_password_hash(password), limite, datetime.now(timezone.utc).isoformat())
        almacen.guardar(replace(estado, cuentas={**estado.cuentas, nombre: cuenta}))
    log.warning("Cuenta %s creada desde Ajustes (limite %s MB)", nombre, limite)
    return cuenta


def borrarCuenta(nombre: str) -> None:
    """Elimina una cuenta; sus sesiones abiertas dejan de valer.

    Args:
        nombre: Cuenta a borrar.

    Raises:
        ErrorCuenta: Si no existe.
    """
    with _cerrojo:
        estado = almacen.leer()
        cuenta = _cuentaExistente(estado, nombre)
        restantes = {clave: valor for clave, valor in estado.cuentas.items() if clave != cuenta.nombre}
        almacen.guardar(replace(estado, cuentas=restantes))
    log.warning("Cuenta %s borrada desde Ajustes", cuenta.nombre)


def cambiarLimite(nombre: str, limiteSubidaMb: object) -> Cuenta:
    """Cambia el limite de subida de una cuenta; se aplica desde su siguiente peticion.

    Args:
        nombre: Cuenta a modificar.
        limiteSubidaMb: Nuevo limite en MB.

    Returns:
        La cuenta modificada.

    Raises:
        ErrorCuenta: Si no existe o el limite no es valido.
    """
    limite = _validarLimite(limiteSubidaMb)
    with _cerrojo:
        estado = almacen.leer()
        cuenta = replace(_cuentaExistente(estado, nombre), limiteSubidaMb=limite)
        almacen.guardar(replace(estado, cuentas={**estado.cuentas, cuenta.nombre: cuenta}))
    return cuenta


def restablecerPassword(nombre: str, password: str) -> None:
    """Pone una contrasena nueva a una cuenta y cierra sus sesiones abiertas.

    Args:
        nombre: Cuenta a modificar.
        password: Contrasena nueva.

    Raises:
        ErrorCuenta: Si no existe o la contrasena no es valida.
    """
    _validarPassword(password)
    with _cerrojo:
        estado = almacen.leer()
        cuenta = replace(_cuentaExistente(estado, nombre), hashPassword=generate_password_hash(password))
        almacen.guardar(replace(estado, cuentas={**estado.cuentas, cuenta.nombre: cuenta}))
    log.warning("Contrasena de la cuenta %s cambiada desde Ajustes", cuenta.nombre)


def autenticar(nombre: str | None, password: str | None) -> Cuenta | None:
    """Comprueba nombre y contrasena de una cuenta.

    Args:
        nombre: Nombre enviado en el formulario.
        password: Contrasena enviada.

    Returns:
        La cuenta si los datos son correctos, o None.
    """
    if not password or len(password) > acceso_ajustes.LONGITUD_MAXIMA:
        return None
    cuenta = almacen.leer().cuentas.get(normalizarNombre(nombre or ""))
    if cuenta is None:
        check_password_hash(_HASH_SENUELO, password)
        return None
    return cuenta if check_password_hash(cuenta.hashPassword, password) else None


# --- sesion ----------------------------------------------------------------------------------

def _huella(cuenta: Cuenta) -> str:
    """HMAC del hash vigente de la cuenta: cambia al cambiar la contrasena."""
    material = f"cuenta\0{cuenta.nombre}\0{cuenta.hashPassword}".encode("utf-8")
    return hmac.new(Config.secretKey.encode("utf-8"), material, hashlib.sha256).hexdigest()


def iniciarSesion(cuenta: Cuenta, recordar: bool = True) -> None:
    """Deja este navegador dentro con la cuenta, sin sesion de administrador.

    Args:
        cuenta: Cuenta ya autenticada.
        recordar: True para que la sesion sobreviva a cerrar el navegador.
    """
    acceso_ajustes.cerrarSesion()
    session[CLAVE_SESION] = {"nombre": cuenta.nombre, "huella": _huella(cuenta)}
    session.permanent = recordar


def cerrarSesion() -> None:
    """Quita la sesion de cuenta de la cookie de este navegador."""
    session.pop(CLAVE_SESION, None)


def cuentaDeLaSesion() -> Cuenta | None:
    """Cuenta con la que esta dentro este navegador, si sigue existiendo y su huella vale.

    Returns:
        La cuenta, o None si no hay sesion de cuenta o ya no es valida.
    """
    datos = session.get(CLAVE_SESION)
    if not isinstance(datos, dict):
        return None
    nombre, huella = datos.get("nombre"), datos.get("huella")
    if not isinstance(nombre, str) or not isinstance(huella, str):
        return None
    cuenta = almacen.leer().cuentas.get(nombre)
    if cuenta is None or not hmac.compare_digest(huella.encode("utf-8"), _huella(cuenta).encode("utf-8")):
        return None
    return cuenta


# --- enlaces que abre un programa sin la cookie ----------------------------------------------

def firmar(texto: str) -> str:
    """Firma un texto con la SECRET_KEY para que valga como permiso sin sesion.

    Lo usa el enlace de VLC: lo abre el reproductor, que no lleva la cookie del navegador.

    Args:
        texto: Lo que se autoriza, p. ej. la URL del video y la calidad.

    Returns:
        Firma hexadecimal.
    """
    return hmac.new(Config.secretKey.encode("utf-8"), b"enlace\0" + texto.encode("utf-8"), hashlib.sha256).hexdigest()


def firmaValida(texto: str, firma: str | None) -> bool:
    """Comprueba una firma de `firmar`.

    Args:
        texto: Lo que deberia estar autorizado.
        firma: Firma recibida.

    Returns:
        True si coincide.
    """
    return isinstance(firma, str) and hmac.compare_digest(firma.encode("utf-8"), firmar(texto).encode("utf-8"))
