"""Registro en memoria de los errores que la aplicacion tolera para seguir funcionando.

Una categoria que no importa al arrancar, un modulo que falla al recargarse o una herramienta
que lanza una excepcion no tumban la app: se apuntan aqui y se ven en el panel Dev de la
cabecera (solo para el administrador). Vive en la memoria del proceso porque la app corre en
uno solo (ver el CMD del Dockerfile) y porque son errores de la ejecucion actual: al reiniciar
dejan de tener sentido.
"""

import threading
import traceback
from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime

from config import Config

# origenes posibles de un error, para que el panel los agrupe y los tests los comprueben
ORIGEN_ARRANQUE = "arranque"
ORIGEN_CATALOGO = "catalogo"
ORIGEN_RECARGA = "recarga"
ORIGEN_EJECUCION = "ejecucion"
# errores de JavaScript del navegador del administrador (static/js/errores-navegador.js)
ORIGEN_NAVEGADOR = "navegador"


@dataclass
class ErrorRegistrado:
    """Un error apuntado, con cuantas veces se ha repetido.

    Attributes:
        origen: Fase en la que ocurrio (arranque, catalogo, recarga, ejecucion o navegador).
        contexto: Donde ocurrio: categoria, modulo o ruta de la peticion.
        mensaje: Tipo y texto de la excepcion.
        traza: Traceback completo, para localizar el fallo sin ir a los logs.
        primeraVez: Fecha y hora de la primera aparicion.
        ultimaVez: Fecha y hora de la ultima aparicion.
        veces: Cuantas veces se ha repetido el mismo error.
    """

    origen: str
    contexto: str
    mensaje: str
    traza: str
    primeraVez: str
    ultimaVez: str
    veces: int = 1


class RegistroErrores:
    """Lista acotada de errores, segura entre los hilos de gunicorn.

    El mismo error (mismo origen, contexto y mensaje) no se duplica: suma una vez y pasa a ser
    el mas reciente. Sin eso, una categoria rota que el catalogo intenta importar en cada visita
    a la portada llenaria el registro con copias y echaria fuera los demas errores.

    Args:
        maxEntradas: Errores distintos que se guardan; al pasarse se descarta el mas antiguo.

    Example:
        >>> registro = RegistroErrores(10)
        >>> try:
        ...     raise ValueError("roto")
        ... except ValueError as error:
        ...     registro.registrar(ORIGEN_ARRANQUE, "redes", error)
        >>> len(registro)
        1
    """

    def __init__(self, maxEntradas: int) -> None:
        self.maxEntradas = maxEntradas
        self._errores: OrderedDict[tuple[str, str, str], ErrorRegistrado] = OrderedDict()
        self._candado = threading.Lock()

    def registrar(self, origen: str, contexto: str, error: BaseException) -> bool:
        """Apunta un error o suma una repeticion si ya estaba.

        Args:
            origen: Fase en la que ocurrio; una de las constantes ORIGEN_*.
            contexto: Categoria, modulo o ruta donde ocurrio.
            error: La excepcion capturada; su traceback se guarda como texto.

        Returns:
            True si el error es nuevo, False si solo se ha sumado una repeticion. Quien llama
            lo usa para escribir en el log una sola vez y no en cada repeticion.
        """
        mensaje = f"{type(error).__name__}: {error}"
        traza = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        return self.registrarTexto(origen, contexto, mensaje, traza)

    def registrarTexto(self, origen: str, contexto: str, mensaje: str, traza: str) -> bool:
        """Apunta un error que no es una excepcion de Python, como uno de JavaScript.

        Args:
            origen: Fase en la que ocurrio; una de las constantes ORIGEN_*.
            contexto: Donde ocurrio (pagina, archivo, ruta).
            mensaje: Texto del error, que junto a origen y contexto lo identifica.
            traza: Pila o detalle del error, ya como texto.

        Returns:
            True si el error es nuevo, False si solo se ha sumado una repeticion.
        """
        ahora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        clave = (origen, contexto, mensaje)

        with self._candado:
            existente = self._errores.get(clave)
            if existente is not None:
                existente.veces += 1
                existente.ultimaVez = ahora
                existente.traza = traza
                self._errores.move_to_end(clave)
                return False
            self._errores[clave] = ErrorRegistrado(origen, contexto, mensaje, traza, ahora, ahora)
            while len(self._errores) > self.maxEntradas:
                self._errores.popitem(last=False)
            return True

    def listar(self) -> list[dict]:
        """Errores apuntados, del mas reciente al mas antiguo.

        Returns:
            Una lista de diccionarios con los campos de ErrorRegistrado.
        """
        with self._candado:
            return [asdict(error) for error in reversed(self._errores.values())]

    def limpiar(self) -> None:
        """Vacia el registro (boton Limpiar del panel Dev)."""
        with self._candado:
            self._errores.clear()

    def __len__(self) -> int:
        with self._candado:
            return len(self._errores)


# compartido por toda la app: el arranque, el catalogo y el manejador de errores escriben en el
registro = RegistroErrores(Config.devMaxErrores)
