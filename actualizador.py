"""Comprobacion y aplicacion de actualizaciones de WebsTools desde GitHub.

La comprobacion lee el version.py de la rama configurada en GitHub (ver version_remota.py)
y lo compara con la version local. Aplicarla es un "git pull --ff-only" sobre
el propio arbol de trabajo desde el que corre la app: por eso solo funciona si el despliegue
es un clon de git (en Docker, con el repo montado en /app, ver docker-compose.yml; con
install.sh, el propio clon desde el que corre el servicio) y nunca acepta remoto ni rama de
la peticion, siempre los suyos.
"""

import json
import logging
import re
import shutil
import time
from datetime import datetime
from pathlib import Path

import registro_procesos
import version_remota
from catalogo import recargarHerramientas
from config import Config
from version import VERSION

logger = logging.getLogger(__name__)

# raiz del proyecto: es tambien el clon de git sobre el que se actualiza
RAIZ = Path(__file__).resolve().parent

# git pull sale a la red: mas lento que un comando local, pero no debe colgar la peticion
TIMEOUT_GIT_SEGUNDOS = 120
TIMEOUT_GIT_LOCAL_SEGUNDOS = 15

# las notas de una release pueden ser larguisimas; en ajustes solo cabe un resumen
MAX_CARACTERES_NOTAS = 1200

# canal de senial con el vigilante del host (tools/actualizador/), no versionado
RUTA_DATOS = RAIZ / "data" / "tmp"
RUTA_SOLICITADA = RUTA_DATOS / "actualizacion.solicitada.json"
RUTA_ESTADO = RUTA_DATOS / "actualizacion.estado.json"
RUTA_LATIDO = RUTA_DATOS / "vigilante.latido"
# paso en curso que anuncian docker-update.sh e install.sh (funcion fase()) mientras el
# vigilante los ejecuta: es lo que mueve la lista de pasos de la ventana de actualizacion
RUTA_FASE = RUTA_DATOS / "actualizacion.fase"

# las claves que escriben los scripts; cualquier otra cosa en el fichero se ignora en vez de
# reenviarla tal cual a la pagina
FASES_CONOCIDAS = frozenset(
    {"comprobando", "descargando", "construyendo", "levantando", "esperando", "correcta", "volviendo"}
)

# pasado este tiempo sin que nadie consuma la senial ni actualice el estado, se da la
# actualizacion "en marcha" por perdida en vez de dejar el boton esperando para siempre
ESPERA_MAXIMA_SEGUNDOS = 900
# igual, pero para el latido del vigilante: si no lo ha tocado en este tiempo, se asume que
# no esta instalado o se ha caido
VIGILANTE_LATIDO_MAX_SEGUNDOS = 300

# "v1.2.3", "1.2.3-beta": se compara solo la parte numerica
_NUMERO_VERSION = re.compile(r"(\d+(?:\.\d+)*)")


def _versionComoTupla(version):
    """Version como tupla de enteros para poder ordenarlas ("1.10.0" > "1.9.0")."""
    coincidencia = _NUMERO_VERSION.search(version or "")
    if not coincidencia:
        return ()
    return tuple(int(parte) for parte in coincidencia.group(1).split("."))


def esMasNueva(remota, instalada):
    """True si la version remota es posterior a la instalada.

    Si alguna no tiene numero reconocible se cae a comparar el texto: sin numeros no hay
    forma de ordenarlas, pero un nombre distinto sigue indicando que hay algo nuevo.
    """
    remotaTupla, instaladaTupla = _versionComoTupla(remota), _versionComoTupla(instalada)
    if not remotaTupla or not instaladaTupla:
        return bool(remota) and remota != instalada
    return remotaTupla > instaladaTupla


def _git(*argumentos, timeout=TIMEOUT_GIT_LOCAL_SEGUNDOS):
    """Ejecuta git en la raiz del proyecto. Devuelve (ok, salida)."""
    # como subprocess.run, pero visible (y se puede matar) en el panel Dev
    proceso = registro_procesos.ejecutar(
        ["git", *argumentos],
        herramienta=f"git {argumentos[0]}" if argumentos else "git",
        cwd=RAIZ,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    salida = (proceso.stdout + proceso.stderr).strip()
    return proceso.returncode == 0, salida


def estadoRepositorio():
    """Si se puede aplicar la actualizacion aqui y, si no, por que no.

    Aplicarla necesita git instalado y que el codigo que ejecuta la app sea un clon con
    remoto; ademas se niega a pisar cambios locales sin confirmar, que un pull perderia o
    dejaria a medias en un conflicto.
    """
    if not shutil.which("git"):
        return {"puedeAplicar": False, "motivo": "git no esta instalado en el servidor.", "rama": None}

    if not (RAIZ / ".git").exists():
        return {
            "puedeAplicar": False,
            "motivo": "La aplicacion no se ejecuta desde un clon de git, asi que no hay de donde traer los cambios.",
            "rama": None,
        }

    okRama, rama = _git("rev-parse", "--abbrev-ref", "HEAD")
    if not okRama:
        return {"puedeAplicar": False, "motivo": f"No se pudo leer la rama actual: {rama}", "rama": None}

    okRemoto, _ = _git("remote", "get-url", "origin")
    if not okRemoto:
        return {"puedeAplicar": False, "motivo": "El clon no tiene configurado el remoto origin.", "rama": rama}

    okEstado, salida = _git("status", "--porcelain")
    if okEstado and salida:
        return {
            "puedeAplicar": False,
            "motivo": "Hay cambios locales sin confirmar: confirmalos o descartalos antes de actualizar.",
            "rama": rama,
        }

    return {"puedeAplicar": True, "motivo": "", "rama": rama}


def _notasComoTexto(novedades):
    # /ajustes pinta las notas como un bloque de texto: se unen las secciones nuevas
    partes = []
    for novedad in novedades:
        fecha = f" - {novedad['fecha']}" if novedad.get("fecha") else ""
        partes.append(f"## v{novedad['version']}{fecha}\n{novedad['texto']}")
    return "\n\n".join(partes)[:MAX_CARACTERES_NOTAS]


def comprobarActualizacion(forzar=False, consultor=None):
    """Compara la version instalada con la declarada en version.py de la rama de GitHub.

    Args:
        forzar: Saltar la cache de la consulta (boton "Comprobar versiones").
        consultor: ConsultorVersionRemota a usar; inyectable para los tests.

    Returns:
        Diccionario con la version instalada y la publicada, si hay actualizacion, las
        novedades del CHANGELOG, si se puede aplicar desde aqui y el error de la consulta.
    """
    estado = estadoRepositorio()
    remota = (consultor or version_remota.consultorPorDefecto).consultar(forzar=forzar)
    publicada = remota.get("publicada")
    novedades = remota.get("novedades") or []

    resultado = {
        "versionInstalada": VERSION,
        "versionDisponible": publicada,
        "hayActualizacion": esMasNueva(publicada, VERSION) if publicada else False,
        "url": f"https://github.com/{Config.repoGithub}/blob/{Config.ramaGithub}/CHANGELOG.md",
        "publicada": novedades[0].get("fecha") if novedades else None,
        "notas": _notasComoTexto(novedades),
        "novedades": novedades,
        "comprobado": remota.get("comprobado"),
        "puedeAplicar": estado["puedeAplicar"] and Config.permitirAplicarActualizacion,
        "motivoNoAplicar": estado["motivo"],
        "rama": estado["rama"],
        "error": remota.get("error"),
    }

    if estado["puedeAplicar"] and not Config.permitirAplicarActualizacion:
        resultado["motivoNoAplicar"] = (
            "Aplicar actualizaciones esta desactivado en config.ini ([actualizaciones] permitirAplicar)."
        )
    return resultado


def aplicarActualizacion():
    """Trae los cambios del remoto con un fast-forward y recarga el catalogo.

    Solo fast-forward: si la rama local ha divergido del remoto, el pull se niega en vez de
    fusionar o dejar conflictos en un servidor donde nadie los va a resolver a mano. El
    proceso de Python sigue con el codigo viejo en memoria, asi que se recarga el catalogo
    para que los cambios en herramientas se vean al momento y se avisa de que las rutas
    nuevas, las dependencias y la propia version solo entran al reiniciar.
    """
    if not Config.permitirAplicarActualizacion:
        raise ValueError(
            "Aplicar actualizaciones con git pull esta desactivado ([actualizaciones] permitirAplicar en "
            "config.ini, o WEBTOOLS_PERMITIR_APLICAR en Docker). Usa la actualizacion completa."
        )

    estado = estadoRepositorio()
    if not estado["puedeAplicar"]:
        raise ValueError(estado["motivo"])

    _, commitAnterior = _git("rev-parse", "--short", "HEAD")

    okPull, salidaPull = _git("pull", "--ff-only", timeout=TIMEOUT_GIT_SEGUNDOS)
    if not okPull:
        return {
            "actualizado": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "aplicado": False,
            "error": f"git pull fallo: {salidaPull}",
            "salida": salidaPull,
            "commitAnterior": commitAnterior,
            "commitNuevo": commitAnterior,
            "cambios": [],
            "requiereReinicio": False,
            "versionInstalada": VERSION,
            "catalogo": None,
        }

    _, commitNuevo = _git("rev-parse", "--short", "HEAD")
    huboCambios = commitNuevo != commitAnterior

    cambios = []
    if huboCambios:
        okLog, salidaLog = _git("log", "--oneline", "--no-decorate", f"{commitAnterior}..{commitNuevo}")
        if okLog and salidaLog:
            cambios = salidaLog.splitlines()

    return {
        "actualizado": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "aplicado": huboCambios,
        "error": None,
        "salida": salidaPull,
        "commitAnterior": commitAnterior,
        "commitNuevo": commitNuevo,
        "cambios": cambios,
        # la version en memoria y las rutas registradas siguen siendo las de antes del pull
        "requiereReinicio": huboCambios,
        "versionInstalada": VERSION,
        "catalogo": recargarHerramientas() if huboCambios else None,
    }


# --- Actualizacion completa: senial + vigilante en el host --------------------------------
#
# aplicarActualizacion() de arriba hace un pull dentro del propio proceso, pero no puede
# reconstruir la imagen ni reiniciarse a si mismo sin matarse a mitad de la operacion. Para
# eso, aqui solo se deja una senial en disco (data/tmp/, no versionado); quien de verdad
# actualiza es tools/actualizador/webtools-actualizador.sh, un temporizador de systemd que
# corre en el host (fuera del contenedor) y ejecuta docker-update.sh o
# install.sh --actualizar, que ya hacen build, comprobacion de salud y vuelta atras.


def _escribirJsonAtomico(ruta, datos):
    # escribir en un temporal del mismo directorio y renombrar es atomico: quien lea el
    # fichero final nunca ve un JSON a medio escribir
    ruta.parent.mkdir(parents=True, exist_ok=True)
    temporal = ruta.with_name(f"{ruta.name}.tmp")
    temporal.write_text(json.dumps(datos), encoding="utf-8")
    temporal.replace(ruta)


def _leerJson(ruta):
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _fechaAEpoch(fechaIso):
    if not fechaIso:
        return None
    try:
        return datetime.fromisoformat(fechaIso).timestamp()
    except ValueError:
        return None


def _leerFase() -> dict | None:
    """Paso en curso de la actualizacion completa, tal y como lo dejo el script del host.

    Returns:
        Diccionario con ``fase`` (una de FASES_CONOCIDAS), ``momento`` y ``detalle``, o None
        si no hay fichero o no tiene la forma esperada.
    """
    fase = _leerJson(RUTA_FASE)
    if not isinstance(fase, dict) or fase.get("fase") not in FASES_CONOCIDAS:
        return None
    return {
        "fase": fase["fase"],
        "momento": str(fase.get("momento") or ""),
        "detalle": str(fase.get("detalle") or ""),
    }


def panelActualizacion():
    """Estado de la actualizacion completa: si hay una en marcha, desde hace cuanto, si el
    vigilante del host esta vivo y el resultado de la ultima vez que corrio.

    No hace ninguna llamada de red: la comprobacion de version nueva sigue siendo
    comprobarActualizacion(), que es quien consulta GitHub.
    """
    solicitud = _leerJson(RUTA_SOLICITADA)
    estado = _leerJson(RUTA_ESTADO) or {}

    # "en marcha" cubre tanto "el vigilante ya esta trabajando en ello" (estado.json) como
    # "se acaba de pedir y el vigilante todavia no ha pasado a recogerla" (solicitada.json
    # sigue ahi: el vigilante la borra antes de empezar)
    enMarcha = estado.get("estado") == "en_marcha" or solicitud is not None
    # de donde salga la hora de referencia: la propia senial si no se ha consumido, lo que el
    # vigilante copio de ella al estado, o -si eso faltase- cuando el vigilante empezo a
    # trabajar. Sin ninguna de las tres no hay forma de saber si lleva demasiado en marcha.
    # La senial va primero: el estado que queda de la vez anterior lleva la hora de aquella, y con
    # ella una peticion recien hecha se daria por perdida
    solicitadaEn = (
        (solicitud.get("solicitadaEn") if solicitud else None)
        or estado.get("solicitadaEn")
        or (estado.get("actualizadoEn") if estado.get("estado") == "en_marcha" else None)
    )

    solicitadaHaceSegundos = None
    epoch = _fechaAEpoch(solicitadaEn)
    if epoch is not None:
        solicitadaHaceSegundos = round(time.time() - epoch)
        if enMarcha and solicitadaHaceSegundos > ESPERA_MAXIMA_SEGUNDOS:
            # nadie la ha consumido ni ha habido novedades en todo este tiempo: se da por
            # perdida en vez de dejar el boton esperando para siempre
            enMarcha = False

    vigilanteVisto = False
    try:
        vigilanteVisto = (time.time() - RUTA_LATIDO.stat().st_mtime) < VIGILANTE_LATIDO_MAX_SEGUNDOS
    except OSError:
        pass

    ultimoResultado = None
    if estado.get("estado") in ("ok", "fallo"):
        ultimoResultado = {
            "estado": estado["estado"],
            "actualizadoEn": estado.get("actualizadoEn"),
            "salida": estado.get("salida", ""),
        }

    return {
        "enMarcha": enMarcha,
        "solicitadaHaceSegundos": solicitadaHaceSegundos,
        "vigilanteVisto": vigilanteVisto,
        "ultimoResultado": ultimoResultado,
        # solo mientras el vigilante trabaja: antes de recogerla, o ya terminada, el fichero
        # que haya es de otra vez y la ventana daria por hechos pasos que no han empezado
        "fase": _leerFase() if enMarcha and estado.get("estado") == "en_marcha" else None,
    }


def solicitarActualizacion():
    """Deja la senial que el vigilante del host recogera para hacer la actualizacion completa.

    No hace nada mas: ni pull, ni build, ni reinicio. Eso es cosa del vigilante, que corre
    fuera del contenedor y si puede reconstruirse y reiniciarse sin matarse a mitad de camino.
    """
    panel = panelActualizacion()
    if panel["enMarcha"]:
        return {"aceptada": False, **panel}

    # la fase de la vez anterior (normalmente "correcta") haria creer a la ventana que esta
    # ya ha terminado; el vigilante tambien la borra, pero pasa a recoger cada 30s
    try:
        RUTA_FASE.unlink(missing_ok=True)
    except OSError as error:
        logger.warning("No se pudo borrar la fase anterior de la actualizacion: %s", error)

    _escribirJsonAtomico(RUTA_SOLICITADA, {
        "solicitadaEn": datetime.now().isoformat(timespec="seconds"),
        "versionInstalada": VERSION,
    })
    return {"aceptada": True, **panelActualizacion()}
