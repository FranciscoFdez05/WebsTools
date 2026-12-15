"""Compartir por QR: almacen de archivos cifrados de extremo a extremo.

El navegador de quien comparte cifra el archivo (y su nombre) con AES-256-GCM antes de subirlo
y pone la clave en el fragmento de la URL del QR (``#k=...``), que el navegador nunca envia al
servidor. Aqui solo llegan bytes opacos: este modulo no descifra nada ni sabe que contienen,
solo los guarda, controla su caducidad y cuantas veces se pueden recoger, y los borra.

Cada compartido son dos archivos en ``data/compartidos/``: ``<id>.bin`` con el cifrado y
``<id>.json`` con sus metadatos. Se guardan en disco y no en memoria para que un reinicio del
servidor no deje enlaces rotos antes de tiempo. El token de borrado se guarda como hash: quien
lea el directorio no puede usarlo para borrar compartidos ajenos.

Patron Repository: las rutas no tocan el disco, piden y entregan a traves de
``AlmacenCompartidos``; los tests lo instancian sobre un directorio temporal.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Callable

log = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent.parent.parent
# data/ no esta versionado y en Docker es el unico directorio en el que la app puede escribir
DIRECTORIO_COMPARTIDOS = RAIZ / "data" / "compartidos"

# etiqueta visible -> segundos. Mas de un dia deja de ser "pasarle algo al movil" y pasa a
# ser almacenamiento, que no es lo que pretende la herramienta
CADUCIDADES = {"10 minutos": 600, "1 hora": 3600, "24 horas": 86400}
# etiqueta visible -> descargas permitidas; None = sin limite hasta que caduque
DESCARGAS = {"1": 1, "5": 5, "ilimitadas": None}
CADUCIDAD_POR_DEFECTO = "1 hora"
DESCARGAS_POR_DEFECTO = "1"

# 16 bytes aleatorios en base64url: 22 caracteres, imposible de adivinar o recorrer
BYTES_ID = 16
_RE_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")
# vector de inicializacion de AES-GCM (12) mas la etiqueta de autenticacion (16): un cifrado
# mas corto no puede venir del navegador y se rechaza sin guardarlo
TAMANO_MINIMO_CIFRADO = 12 + 16
TAMANO_BLOQUE_COPIA = 1024 * 1024


class CompartidoNoEncontrado(LookupError):
    """El compartido no existe, ya caduco o agoto sus descargas."""


class CapacidadAgotada(RuntimeError):
    """No cabe otro compartido sin pasar de los topes de [compartir] en config.ini."""


@dataclass
class Compartido:
    """Metadatos de un archivo compartido.

    Attributes:
        id: Identificador aleatorio que va en la URL.
        tamano: Bytes del cifrado guardado (algo mas que el archivo original).
        creado: Marca de tiempo Unix de la subida.
        caduca: Marca de tiempo Unix a partir de la cual ya no se entrega.
        descargasRestantes: Descargas que quedan, o None si no hay limite.
        hashTokenBorrado: SHA-256 en hex del token que permite retirarlo antes de tiempo.
    """

    id: str
    tamano: int
    creado: float
    caduca: float
    descargasRestantes: int | None
    hashTokenBorrado: str

    def caducado(self, ahora: float) -> bool:
        """Indica si ya no se puede entregar.

        Args:
            ahora: Marca de tiempo Unix actual.

        Returns:
            True si paso su plazo o no le quedan descargas.
        """
        return ahora >= self.caduca or self.descargasRestantes == 0

    def publico(self) -> dict:
        """Datos que se pueden mostrar a quien tiene el enlace, sin el hash del token.

        Returns:
            Diccionario con id, tamano, caduca y descargasRestantes.
        """
        return {"id": self.id, "tamano": self.tamano, "caduca": self.caduca, "descargasRestantes": self.descargasRestantes}


def _hashToken(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def idValido(idCompartido: str) -> bool:
    """Indica si un texto tiene la forma de un id de compartido.

    Se comprueba antes de construir ninguna ruta de disco con el: impide salir del directorio
    con ``..`` o separadores.

    Args:
        idCompartido: Valor recibido en la URL.

    Returns:
        True si son 22 caracteres base64url.
    """
    return bool(_RE_ID.match(idCompartido or ""))


def resolverOpciones(caducidad: str | None, descargas: str | None) -> tuple[int, int | None]:
    """Traduce las etiquetas del formulario a segundos y numero de descargas.

    Args:
        caducidad: Una clave de CADUCIDADES, o None para la de por defecto.
        descargas: Una clave de DESCARGAS, o None para la de por defecto.

    Returns:
        Tupla (segundos de vida, descargas permitidas o None si son ilimitadas).

    Raises:
        ValueError: Si alguna etiqueta no es de las ofrecidas.
    """
    caducidad = caducidad or CADUCIDAD_POR_DEFECTO
    descargas = descargas or DESCARGAS_POR_DEFECTO
    if caducidad not in CADUCIDADES:
        raise ValueError(f"Caducidad no valida. Opciones: {', '.join(CADUCIDADES)}")
    if descargas not in DESCARGAS:
        raise ValueError(f"Numero de descargas no valido. Opciones: {', '.join(DESCARGAS)}")
    return CADUCIDADES[caducidad], DESCARGAS[descargas]


class AlmacenCompartidos:
    """Repository de los compartidos en disco.

    Un unico cerrojo serializa todas las operaciones: la app corre en un solo proceso con
    varios hilos, y descontar una descarga es leer, restar y escribir. Sin el, dos moviles
    que escanean a la vez un QR de un solo uso podrian llevarse los dos el archivo.

    Args:
        directorio: Donde se guardan los .bin y .json.
        reloj: Funcion que da la hora Unix; inyectable para probar la caducidad.
    """

    def __init__(self, directorio: Path, reloj: Callable[[], float] = time.time):
        self.directorio = directorio
        self.reloj = reloj
        self._cerrojo = threading.Lock()

    # --- rutas y metadatos ----------------------------------------------------

    def rutaDatos(self, idCompartido: str) -> Path:
        """Ruta del cifrado de un compartido.

        Args:
            idCompartido: Id ya validado con idValido.

        Returns:
            Ruta de ``<id>.bin``.
        """
        return self.directorio / f"{idCompartido}.bin"

    def _rutaMeta(self, idCompartido: str) -> Path:
        return self.directorio / f"{idCompartido}.json"

    def _leerMeta(self, idCompartido: str) -> Compartido | None:
        try:
            datos = json.loads(self._rutaMeta(idCompartido).read_text(encoding="utf-8"))
            return Compartido(**datos)
        except FileNotFoundError:
            return None
        except (OSError, ValueError, TypeError):
            # un .json roto no puede entregarse ni arreglarse: se trata como inexistente y la
            # purga lo retira
            log.warning("Metadatos ilegibles del compartido %s; se descarta", idCompartido)
            return None

    def _escribirMeta(self, compartido: Compartido) -> None:
        ruta = self._rutaMeta(compartido.id)
        temporal = ruta.with_suffix(".tmp")
        temporal.write_text(json.dumps(asdict(compartido)), encoding="utf-8")
        os.replace(temporal, ruta)

    def _todos(self) -> list[Compartido]:
        if not self.directorio.is_dir():
            return []
        compartidos = []
        for rutaMeta in self.directorio.glob("*.json"):
            compartido = self._leerMeta(rutaMeta.stem)
            if compartido is None:
                self._eliminar(rutaMeta.stem)
            else:
                compartidos.append(compartido)
        return compartidos

    def _eliminar(self, idCompartido: str) -> None:
        for ruta in (self.rutaDatos(idCompartido), self._rutaMeta(idCompartido)):
            try:
                ruta.unlink(missing_ok=True)
            except OSError:
                # en Windows no se borra un archivo que se esta enviando: lo retira la
                # siguiente purga, y mientras tanto ya no se entrega porque esta caducado
                log.warning("No se pudo borrar %s; se reintentara en la proxima purga", ruta)

    def _eliminarHuerfanos(self) -> None:
        # un .bin sin .json no lo alcanza ninguna otra limpieza: queda asi si el proceso muere a
        # mitad de una subida o si Windows no dejo borrarlo. Con el cerrojo tomado no hay ninguna
        # subida en curso, asi que todos sobran
        for rutaDatos in self.directorio.glob("*.bin"):
            if not self._rutaMeta(rutaDatos.stem).exists():
                self._eliminar(rutaDatos.stem)

    def _purgarSinCerrojo(self) -> list[Compartido]:
        ahora = self.reloj()
        vigentes = []
        for compartido in self._todos():
            if compartido.caducado(ahora):
                self._eliminar(compartido.id)
            else:
                vigentes.append(compartido)
        self._eliminarHuerfanos()
        return vigentes

    # --- operaciones ----------------------------------------------------------

    def purgar(self) -> int:
        """Borra los compartidos caducados o sin descargas.

        Returns:
            Cuantos compartidos siguen vigentes.
        """
        with self._cerrojo:
            return len(self._purgarSinCerrojo())

    def crear(
        self,
        flujo: BinaryIO,
        segundosVida: int,
        maxDescargas: int | None,
        maxTotalBytes: int,
        maxActivos: int,
    ) -> tuple[Compartido, str]:
        """Guarda un cifrado nuevo.

        El contenido se copia a disco por bloques, sin cargarlo entero en memoria, y se
        comprueba el tope total despues de copiarlo: el tamano real no se conoce hasta leer
        el flujo, y un Content-Length mentiroso no puede servir para saltarse el tope.

        Args:
            flujo: Contenido cifrado tal como lo subio el navegador.
            segundosVida: Segundos hasta que caduca.
            maxDescargas: Descargas permitidas, o None para ilimitadas.
            maxTotalBytes: Tope de bytes de todos los compartidos juntos.
            maxActivos: Tope de compartidos vigentes a la vez.

        Returns:
            Tupla (metadatos, token de borrado en claro). El token solo se devuelve aqui.

        Raises:
            CapacidadAgotada: Si se pasaria de maxActivos o de maxTotalBytes.
            ValueError: Si el contenido es demasiado corto para ser un cifrado AES-GCM.
        """
        with self._cerrojo:
            vigentes = self._purgarSinCerrojo()
            if len(vigentes) >= maxActivos:
                raise CapacidadAgotada(f"Ya hay {maxActivos} archivos compartidos a la vez; espera a que caduque alguno")

            self.directorio.mkdir(parents=True, exist_ok=True)
            idCompartido = secrets.token_urlsafe(BYTES_ID)
            rutaDatos = self.rutaDatos(idCompartido)
            try:
                with open(rutaDatos, "wb") as destino:
                    shutil.copyfileobj(flujo, destino, TAMANO_BLOQUE_COPIA)
            except BaseException:
                # disco lleno o subida cortada: el trozo copiado no puede quedarse ocupando sitio
                rutaDatos.unlink(missing_ok=True)
                raise
            tamano = rutaDatos.stat().st_size

            ocupado = sum(compartido.tamano for compartido in vigentes)
            if tamano < TAMANO_MINIMO_CIFRADO or ocupado + tamano > maxTotalBytes:
                rutaDatos.unlink(missing_ok=True)
                if tamano < TAMANO_MINIMO_CIFRADO:
                    raise ValueError("El archivo recibido no es un cifrado valido")
                raise CapacidadAgotada("No queda espacio para mas archivos compartidos; espera a que caduque alguno")

            token = secrets.token_urlsafe(BYTES_ID)
            ahora = self.reloj()
            compartido = Compartido(
                id=idCompartido,
                tamano=tamano,
                creado=ahora,
                caduca=ahora + segundosVida,
                descargasRestantes=maxDescargas,
                hashTokenBorrado=_hashToken(token),
            )
            self._escribirMeta(compartido)
            log.info("Compartido %s creado (%s bytes, caduca en %s s)", idCompartido, tamano, segundosVida)
            return compartido, token

    def consultar(self, idCompartido: str) -> Compartido:
        """Devuelve los metadatos de un compartido vigente sin gastar descargas.

        Args:
            idCompartido: Id recibido en la URL.

        Returns:
            Sus metadatos.

        Raises:
            CompartidoNoEncontrado: Si el id no es valido, no existe o ya no se entrega.
        """
        with self._cerrojo:
            return self._vigente(idCompartido)

    def _vigente(self, idCompartido: str) -> Compartido:
        if not idValido(idCompartido):
            raise CompartidoNoEncontrado(idCompartido)
        compartido = self._leerMeta(idCompartido)
        if compartido is None or not self.rutaDatos(idCompartido).is_file():
            raise CompartidoNoEncontrado(idCompartido)
        if compartido.caducado(self.reloj()):
            self._eliminar(idCompartido)
            raise CompartidoNoEncontrado(idCompartido)
        return compartido

    def reservarDescarga(self, idCompartido: str) -> tuple[Path, bool]:
        """Descuenta una descarga y dice donde esta el cifrado.

        La descarga se descuenta antes de enviar: si se descontase al terminar, dos
        peticiones simultaneas a un QR de un solo uso se llevarian el archivo las dos.

        Args:
            idCompartido: Id recibido en la URL.

        Returns:
            Tupla (ruta del cifrado, True si era la ultima descarga y hay que borrarlo al
            terminar de enviarlo).

        Raises:
            CompartidoNoEncontrado: Si el id no es valido, no existe o ya no se entrega.
        """
        with self._cerrojo:
            compartido = self._vigente(idCompartido)
            ultima = False
            if compartido.descargasRestantes is not None:
                compartido.descargasRestantes -= 1
                ultima = compartido.descargasRestantes == 0
                self._escribirMeta(compartido)
            return self.rutaDatos(idCompartido), ultima

    def borrar(self, idCompartido: str, token: str) -> bool:
        """Retira un compartido a peticion de quien lo creo.

        Args:
            idCompartido: Id recibido en la URL.
            token: Token de borrado que se dio al crearlo.

        Returns:
            True si existia y se ha borrado; False si no existe o el token no coincide.
        """
        if not idValido(idCompartido) or not token:
            return False
        with self._cerrojo:
            compartido = self._leerMeta(idCompartido)
            if compartido is None or not hmac.compare_digest(_hashToken(token), compartido.hashTokenBorrado):
                return False
            self._eliminar(idCompartido)
            return True

    def retirar(self, idCompartido: str) -> None:
        """Borra un compartido sin token; solo para el servidor, tras la ultima descarga.

        Args:
            idCompartido: Id de un compartido que el propio servidor acaba de entregar.
        """
        if not idValido(idCompartido):
            return
        with self._cerrojo:
            self._eliminar(idCompartido)


almacen = AlmacenCompartidos(DIRECTORIO_COMPARTIDOS)
