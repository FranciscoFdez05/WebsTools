"""Modo mantenimiento: la web se cierra a todos menos al administrador.

Sirve para actualizar, cambiar ajustes delicados o investigar un problema sin que nadie use
las herramientas mientras tanto. Con el modo activo, `app.py` responde 503 con el aviso a quien
no tenga sesion de administrador; Ajustes, la pagina de acceso, /healthz y los archivos
estaticos siguen abiertos para poder entrar y desactivarlo.

Se guarda en `data/ajustes/modos.json` para que sobreviva a un reinicio: un mantenimiento no
debe terminar solo porque el contenedor se reinicie a mitad.
"""

import json
import logging
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
RUTA_MODOS = RAIZ / "data" / "ajustes" / "modos.json"
PERMISOS_ARCHIVO = 0o600
MENSAJE_POR_DEFECTO = "WebsTools esta en mantenimiento. Vuelve a intentarlo en unos minutos."
MAX_CARACTERES_MENSAJE = 300


class ErrorModo(ValueError):
    """Un valor enviado desde Ajustes no es valido; el mensaje se muestra tal cual."""


@dataclass(frozen=True)
class EstadoMantenimiento:
    """Estado del modo mantenimiento.

    Attributes:
        activo: True si la web esta cerrada a quien no es administrador.
        mensaje: Aviso que ven los demas.
        desde: Fecha y hora de activacion, o vacia si no esta activo.
    """

    activo: bool = False
    mensaje: str = MENSAJE_POR_DEFECTO
    desde: str = ""


class AlmacenModos:
    """Repository del estado de los modos en un archivo JSON.

    Guarda en memoria lo ultimo leido: `app.py` lo consulta en cada peticion y leer el disco
    cada vez seria trabajo inutil. Solo este proceso escribe el archivo.

    Args:
        ruta: Archivo JSON donde se guarda.
    """

    def __init__(self, ruta: Path) -> None:
        self.ruta = ruta
        self._cerrojo = threading.Lock()
        self._cache: EstadoMantenimiento | None = None

    def _leerDisco(self) -> EstadoMantenimiento:
        try:
            datos = json.loads(self.ruta.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return EstadoMantenimiento()
        except (OSError, ValueError):
            # un archivo roto no puede dejar la web cerrada sin forma de abrirla
            log.exception("No se pudo leer %s; se considera el mantenimiento desactivado", self.ruta)
            return EstadoMantenimiento()
        mantenimiento = datos.get("mantenimiento") if isinstance(datos, dict) else None
        if not isinstance(mantenimiento, dict):
            return EstadoMantenimiento()
        mensaje = mantenimiento.get("mensaje")
        return EstadoMantenimiento(
            activo=mantenimiento.get("activo") is True,
            mensaje=mensaje if isinstance(mensaje, str) and mensaje.strip() else MENSAJE_POR_DEFECTO,
            desde=str(mantenimiento.get("desde") or ""),
        )

    def leer(self) -> EstadoMantenimiento:
        """Estado vigente (de la memoria tras la primera lectura)."""
        with self._cerrojo:
            if self._cache is None:
                self._cache = self._leerDisco()
            return self._cache

    def guardar(self, estado: EstadoMantenimiento) -> None:
        """Escribe el estado de forma atomica y lo deja en memoria.

        Args:
            estado: Estado nuevo.

        Raises:
            OSError: Si no se puede escribir en data/.
        """
        with self._cerrojo:
            self.ruta.parent.mkdir(parents=True, exist_ok=True)
            rutaTemporal = self.ruta.with_suffix(".tmp")
            descriptor = os.open(rutaTemporal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PERMISOS_ARCHIVO)
            with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
                json.dump({"mantenimiento": asdict(estado)}, archivo, indent=2)
            os.replace(rutaTemporal, self.ruta)
            self._cache = estado


almacen = AlmacenModos(RUTA_MODOS)


def mantenimiento() -> EstadoMantenimiento:
    """Estado actual del modo mantenimiento."""
    return almacen.leer()


def cambiarMantenimiento(activo: object, mensaje: object = None) -> EstadoMantenimiento:
    """Activa o desactiva el modo mantenimiento.

    Args:
        activo: True para cerrar la web a quien no es administrador.
        mensaje: Aviso para los demas; vacio o None deja el de por defecto.

    Returns:
        El estado guardado.

    Raises:
        ErrorModo: Si los valores no son validos.
        OSError: Si no se puede guardar.
    """
    if not isinstance(activo, bool):
        raise ErrorModo("Indica si el modo mantenimiento va activado (true o false).")
    if mensaje is not None and not isinstance(mensaje, str):
        raise ErrorModo("El mensaje debe ser texto.")
    texto = (mensaje or "").strip()
    if len(texto) > MAX_CARACTERES_MENSAJE:
        raise ErrorModo(f"El mensaje no puede pasar de {MAX_CARACTERES_MENSAJE} caracteres.")

    anterior = almacen.leer()
    # al seguir activo se conserva la hora original: cambiar solo el texto no reinicia la cuenta
    if not activo:
        desde = ""
    elif anterior.activo and anterior.desde:
        desde = anterior.desde
    else:
        desde = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    estado = EstadoMantenimiento(activo, texto or MENSAJE_POR_DEFECTO, desde)
    almacen.guardar(estado)
    log.warning("Modo mantenimiento %s desde Ajustes", "activado" if activo else "desactivado")
    return estado
