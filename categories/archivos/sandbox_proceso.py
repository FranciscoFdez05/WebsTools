"""Proceso aislado que ejecuta una herramienta de analisis de archivos.

Los archivos que se suben pueden estar hechos para romper a quien los lee (bombas de
descompresion, estructuras que cuelgan un parser, fallos de libmagic o Pillow). Por eso la
aplicacion no los procesa: ``sandbox.py`` lanza este script con ``python -I``, le pasa la
peticion por la entrada estandar y lo mata si se pasa del plazo.

El orden importa: primero se cargan las bibliotecas, luego el proceso se encierra (ver
``aislamiento_linux.py``) y solo entonces lee la peticion, que trae el archivo del usuario.

Argumentos: herramienta, memoria maxima en MB, segundos maximos de CPU, si se exige el
aislamiento del kernel (1 o 0) y descriptor por el que anunciar el PID (-1 si no hay).

Peticion y respuesta son un mensaje (``codificarMensaje``): una linea JSON y detras los bytes
en bruto. La respuesta lleva uno de estos campos:

- ``valores`` y ``esTupla``: el resultado.
- ``error``: la herramienta rechaza el archivo; el texto es para el usuario.
- ``fallo``: error de programacion; el detalle sale por la salida de error.
- ``aislamiento``: el sistema no permite aislar el proceso; no se ha leido el archivo.

Solo biblioteca estandar en la cabecera: la aplicacion importa tambien este modulo.
"""

import importlib
import json
import os
import sys
import traceback
from collections.abc import Sequence
from typing import Any, NamedTuple

RAIZ_PROYECTO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BYTES_POR_MB = 1024 * 1024
MAX_BYTES_FICHERO = 256 * BYTES_POR_MB
MAX_DESCRIPTORES = 64


class Herramienta(NamedTuple):
    """Una funcion que se puede pedir al proceso y lo que necesita para correr encerrada."""

    modulo: str
    funcion: str
    # libmagic se localiza lanzando ldconfig, que encerrado ya no se puede: se carga antes
    usaMagic: bool = False
    lanzaProcesos: bool = False
    # biblioteca que la funcion importa por su cuenta y conviene cargar sin restricciones
    precarga: str | None = None
    # otras categorias tambien leen datos hostiles (imagenes, expresiones regulares)
    paquete: str = "categories.archivos"
    # tope propio por debajo de [sandbox] memoriaMb para lo que nunca necesita tanto
    memoriaMaxMb: int | None = None

    @property
    def rutaModulo(self) -> str:
        """Nombre completo del modulo, listo para ``importlib.import_module``."""
        return f"{self.paquete}.{self.modulo}"


# lista blanca: lo unico que se puede pedir. Solo exiftool obliga a permitir otros procesos
HERRAMIENTAS = {
    "generarHashes": Herramienta("logic", "generarHashes"),
    "verificarHash": Herramienta("logic", "verificarHash"),
    "detectarTipoArchivo": Herramienta("logic", "detectarTipoArchivo", usaMagic=True),
    "calcularEntropia": Herramienta("logic", "calcularEntropia"),
    "verMetadatos": Herramienta("logic", "verMetadatos", usaMagic=True, lanzaProcesos=True),
    "eliminarMetadatos": Herramienta("logic", "eliminarMetadatos", usaMagic=True, lanzaProcesos=True),
    "editarMetadatosImagen": Herramienta("logic", "editarMetadatosImagen", usaMagic=True, lanzaProcesos=True),
    "extraerStrings": Herramienta("logic", "extraerStrings"),
    "explorarBaseDatos": Herramienta("logic", "explorarBaseDatos"),
    "analizarFirmaDigital": Herramienta("logic", "analizarFirmaDigital"),
    "ocultarArchivoEnImagen": Herramienta("logic", "ocultarArchivoEnImagen"),
    "extraerArchivoDeImagen": Herramienta("logic", "extraerArchivoDeImagen"),
    "cifrarArchivo": Herramienta("cifrado", "cifrarArchivo"),
    "descifrarArchivo": Herramienta("cifrado", "descifrarArchivo"),
    "inspeccionarComprimido": Herramienta("comprimidos", "inspeccionarComprimido"),
    "analizarPdf": Herramienta("inspeccion", "analizarPdf"),
    "volcadoHexadecimal": Herramienta("inspeccion", "volcadoHexadecimal"),
    "analizarEjecutable": Herramienta("ejecutables", "analizarEjecutable"),
    "extraerMacros": Herramienta("macros_proceso", "analizar", precarga="oletools.olevba"),
    "analizarPcap": Herramienta("pcap", "analizarPcap"),
    "escanearYara": Herramienta("yara_proceso", "escanear"),
    # un log de cientos de MB ocuparia el GIL de la app durante minutos
    "analizarLogWeb": Herramienta("log_web", "analizar", paquete="categories.utilidades"),
    # Pillow y zbar son bibliotecas nativas leyendo una imagen subida
    "leerQr": Herramienta("qr_proceso", "leerQr", paquete="categories.utilidades"),
    # re no admite plazo: una expresion con retroceso catastrofico bloquearia el GIL de la app
    "probarRegex": Herramienta("regex_proceso", "ejecutar", paquete="categories.texto", memoriaMaxMb=512),
}


def codificarMensaje(valores: Sequence[Any], **campos: Any) -> bytes:
    """Serializa valores con los bytes en bruto, sin el coste de pasarlos a base64.

    Args:
        valores: Valores que son ``bytes`` o serializables a JSON.
        **campos: Campos adicionales de la cabecera.

    Returns:
        Una linea JSON con la descripcion de cada valor y, detras, los bytes concatenados.
    """
    descripciones = [{"longitud": len(valor)} if isinstance(valor, bytes) else {"json": valor} for valor in valores]
    cabecera = json.dumps({**campos, "valores": descripciones}).encode("ascii")
    return b"\n".join((cabecera, b"".join(valor for valor in valores if isinstance(valor, bytes))))


def decodificarMensaje(mensaje: bytes) -> tuple[dict[str, Any], list[Any]]:
    """Deshace ``codificarMensaje`` sin fiarse del contenido.

    Args:
        mensaje: Mensaje recibido. La respuesta viene de un proceso que ha leido un archivo
            hostil, asi que puede traer cualquier cosa.

    Returns:
        La cabecera y los valores.

    Raises:
        ValueError: Si el mensaje no tiene la forma esperada.
    """
    linea, separador, binario = mensaje.partition(b"\n")
    cabecera = json.loads(linea)
    if not separador or not isinstance(cabecera, dict) or not isinstance(cabecera.get("valores"), list):
        raise ValueError("Mensaje sin la forma esperada")
    valores, posicion = [], 0
    for descripcion in cabecera["valores"]:
        if not isinstance(descripcion, dict) or descripcion.keys() not in ({"json"}, {"longitud"}):
            raise ValueError("Valor sin la forma esperada")
        if "json" in descripcion:
            valores.append(descripcion["json"])
            continue
        longitud = descripcion["longitud"]
        if type(longitud) is not int or not 0 <= longitud <= len(binario) - posicion:
            raise ValueError("Longitud imposible")
        valores.append(binario[posicion:posicion + longitud])
        posicion += longitud
    return cabecera, valores


def limitarRecursos(memoriaMb: int, segundosCpu: int) -> None:
    """Recorta lo que pueden gastar este proceso y los que lance (exiftool hereda los limites).

    En Windows no existe el modulo ``resource`` y solo queda el plazo que pone ``sandbox.py``.

    Args:
        memoriaMb: Memoria virtual maxima.
        segundosCpu: Tiempo de CPU maximo.
    """
    try:
        import resource
    except ImportError:
        return
    limites = {
        resource.RLIMIT_AS: memoriaMb * BYTES_POR_MB,
        resource.RLIMIT_CPU: segundosCpu,
        # exiftool trabaja sobre una copia en disco del archivo, que puede ser tan grande como
        # permita la memoria
        resource.RLIMIT_FSIZE: max(MAX_BYTES_FICHERO, memoriaMb * BYTES_POR_MB),
        resource.RLIMIT_NOFILE: MAX_DESCRIPTORES,
        # un volcado de memoria dejaria en disco el archivo analizado
        resource.RLIMIT_CORE: 0,
    }
    for recurso, valor in limites.items():
        maximoActual = resource.getrlimit(recurso)[1]
        # el limite duro no se puede subir: si el sistema ya impone uno menor, manda ese
        if maximoActual != resource.RLIM_INFINITY:
            valor = min(valor, maximoActual)
        resource.setrlimit(recurso, (valor, valor))


def _ofrecerseAlOomKiller() -> None:
    """Si el contenedor se queda sin memoria, que el kernel elija este proceso y no la app."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as ajuste:
            ajuste.write("1000")
    except OSError:
        # es una preferencia, no una barrera: sin ella siguen el limite de memoria y el plazo
        pass


def _anunciarPid(descriptor: int) -> None:
    """Da el PID al lanzador para que pueda matar el grupo entero.

    Se hace antes de leer nada del usuario y se cierra: despues, un proceso comprometido no
    puede anunciar un PID ajeno.
    """
    if descriptor >= 0:
        os.write(descriptor, str(os.getpid()).encode("ascii"))
        os.close(descriptor)


def _aislar(permitirProcesos: bool, exigirAislamiento: bool) -> None:
    from categories.archivos import aislamiento_linux

    try:
        aislamiento_linux.aislar(os.getcwd(), permitirProcesos)
    except aislamiento_linux.AislamientoError as error:
        if exigirAislamiento:
            raise
        sys.stderr.write(f"AVISO: analisis sin aislamiento completo: {error}\n")


def cargarHerramienta(herramienta: Herramienta) -> Any:
    """Importa el modulo de la herramienta y lo que no se podra cargar ya encerrado.

    Args:
        herramienta: Entrada de ``HERRAMIENTAS``.

    Returns:
        El modulo con la funcion.
    """
    modulo = importlib.import_module(herramienta.rutaModulo)
    if herramienta.usaMagic:
        modulo._cargarMagic()
    if herramienta.precarga:
        importlib.import_module(herramienta.precarga)
    return modulo


def _fijarMaxPixeles(maxPixeles: int | None) -> None:
    """Aplica el limite de pixeles de esta peticion, si la herramienta usa Pillow.

    Args:
        maxPixeles: Pixeles maximos por imagen, o None para no limitarlos.
    """
    # sin importarla: encerrado ya no se puede, y quien la usa la carga en su cabecera
    pillow = sys.modules.get("PIL.Image")
    if pillow is not None:
        pillow.MAX_IMAGE_PIXELS = maxPixeles


def _ejecutar(nombreHerramienta: str, exigirAislamiento: bool) -> bytes:
    herramienta = HERRAMIENTAS[nombreHerramienta]
    modulo = cargarHerramienta(herramienta)
    if sys.platform.startswith("linux"):
        try:
            _aislar(herramienta.lanzaProcesos, exigirAislamiento)
        except RuntimeError as error:
            return codificarMensaje([], aislamiento=str(error))
    try:
        cabecera, argumentos = decodificarMensaje(sys.stdin.buffer.read())
        if "maxPixeles" in cabecera:
            _fijarMaxPixeles(cabecera["maxPixeles"])
        resultado = getattr(modulo, herramienta.funcion)(*argumentos)
    except ValueError as error:
        return codificarMensaje([], error=str(error))
    esTupla = isinstance(resultado, tuple)
    return codificarMensaje(resultado if esTupla else [resultado], esTupla=esTupla)


def main() -> None:
    """Se encierra, atiende una unica peticion y escribe la respuesta."""
    nombreHerramienta = sys.argv[1]
    memoriaMb, segundosCpu, exigirAislamiento, descriptorPid = (int(argumento) for argumento in sys.argv[2:6])
    _anunciarPid(descriptorPid)
    atender(nombreHerramienta, memoriaMb, segundosCpu, bool(exigirAislamiento))


def atender(nombreHerramienta: str, memoriaMb: int, segundosCpu: int, exigirAislamiento: bool) -> None:
    """Limita el proceso, se encierra, lee la peticion de la entrada estandar y responde.

    Lo usan este script y los hijos de ``sandbox_servidor.py``, que llegan aqui con las
    bibliotecas ya cargadas.

    Args:
        nombreHerramienta: Una de ``HERRAMIENTAS``.
        memoriaMb: Memoria virtual maxima.
        segundosCpu: Tiempo de CPU maximo.
        exigirAislamiento: Si sin Landlock y seccomp no se debe leer la peticion.
    """
    _ofrecerseAlOomKiller()
    limitarRecursos(memoriaMb, segundosCpu)
    # la respuesta sale por una copia de la salida estandar y la original pasa a la de error: lo
    # que imprima un parser, tambien desde C, no puede mezclarse con ella
    with os.fdopen(os.dup(1), "wb") as salida:
        os.dup2(2, 1)
        # python -I no mete el proyecto en sys.path. Al final, para que nunca tape a la
        # biblioteca estandar ni a las dependencias
        if RAIZ_PROYECTO not in sys.path:
            sys.path.append(RAIZ_PROYECTO)
        try:
            respuesta = _ejecutar(nombreHerramienta, exigirAislamiento)
        except MemoryError:
            respuesta = codificarMensaje([], error="El archivo necesita demasiada memoria para procesarlo")
        except Exception as error:
            # no se silencia: el lanzador lo registra con esta traza y responde un error interno
            traceback.print_exc()
            respuesta = codificarMensaje([], fallo=type(error).__name__)
        salida.write(respuesta)


if __name__ == "__main__":
    main()
