"""Usuarios del HTTPS con certificado de cliente (mTLS): CA propia, emision y revocacion.

**Por que una CA propia y no la de Caddy.** La CA interna de Caddy firma certificados de
servidor y su API de admin no emite certificados de cliente. Esta CA solo firma usuarios y
vive en `data/tls/clientes/` (no versionado, clave privada en 0600).

**Que se entrega.** Al crear un usuario se genera su clave, se firma el certificado y se
devuelve un `.p12` protegido con una contrasena aleatoria. La clave del usuario no se guarda:
si pierde el `.p12` se revoca y se crea otro. El servidor solo conserva el certificado publico.

**Revocacion sin CRL.** Caddy no comprueba CRL ni OCSP en `client_auth`. En su lugar se usa
una lista blanca: `verifier leaf` con los certificados vigentes. Revocar quita el certificado de
la lista y la configuracion se recarga en caliente, asi que el efecto es inmediato.

**Certificado de servicio.** Con el certificado exigido, las comprobaciones que hace la propia
app contra el puerto HTTPS (tls.probar, tls.probarPuertoHttps) necesitan presentar uno. Va
siempre en la lista blanca y no aparece entre los usuarios.

**Solo en el HTTPS.** El puerto HTTP sigue en claro sin pedir certificado: es el acceso de
rescate. Si aun asi hace falta, `python -m clientes_tls desactivar` deja de exigirlo.

Este modulo no habla con Caddy: tls.py es quien decide cuando recargar la configuracion.
"""

import argparse
import base64
import json
import logging
import os
import re
import secrets
import ssl
import sys
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

log = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
CLIENTES_DIR = RAIZ / "data" / "tls" / "clientes"

NOMBRE_CA = "WebsTools Usuarios CA"
NOMBRE_SERVICIO = "webstools-servicio"
# La CA no tiene que renovarse: al cambiarla habria que reemitir todos los .p12
DIAS_VALIDEZ_CA = 3650
DIAS_VALIDEZ_SERVICIO = 3650
DIAS_VALIDEZ_USUARIO = 365
# a partir de aqui el panel avisa de que el certificado de un usuario caduca pronto
DIAS_AVISO_CADUCIDAD = 30

LONGITUD_MAXIMA_NOMBRE = 64
MAX_USUARIOS = 100
# Rondas del KDF del .p12: con la contrasena aleatoria de abajo sobra para frenar un ataque
# offline sin que importar el fichero en un movil viejo tarde segundos
RONDAS_P12 = 50000
# Sin 0/O ni 1/l/I: la contrasena se teclea a mano en el movil al importar el .p12
_ALFABETO_PASSWORD = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_GRUPOS_PASSWORD = 4
_LONGITUD_GRUPO = 4

PERMISOS_PRIVADO = 0o600
# letras (tambien acentuadas), digitos, espacio y . _ @ -
_RE_NOMBRE = re.compile(r"^[\w .@-]+$")


class ErrorClientes(ValueError):
    """Nombre no valido, usuario inexistente o limite alcanzado; el usuario puede corregirlo."""


class ErrorClienteNoEncontrado(ErrorClientes):
    """No hay ningun usuario con ese identificador."""


# --- Modelo ------------------------------------------------------------------------------

@dataclass
class UsuarioCliente:
    """Un usuario con su certificado de cliente.

    Attributes:
        id: numero de serie del certificado en hexadecimal; identifica al usuario.
        nombre: lo que se ve en el panel y va en el CN del certificado.
        huella: SHA-256 del certificado, para reconocerlo en el aparato.
        certificado: el certificado en PEM (solo la parte publica).
        creado: fecha ISO de emision.
        caduca: fecha ISO de fin de validez.
        revocado: fecha ISO de revocacion, o None si sigue vigente.
    """

    id: str
    nombre: str
    huella: str
    certificado: str
    creado: str
    caduca: str
    revocado: str | None = None

    def vigente(self, ahora: datetime | None = None) -> bool:
        """True si no esta revocado ni caducado."""
        ahora = ahora or datetime.now(timezone.utc)
        return self.revocado is None and datetime.fromisoformat(self.caduca) > ahora

    def resumen(self, ahora: datetime | None = None) -> dict:
        """Lo que pinta el panel: todo menos el PEM."""
        ahora = ahora or datetime.now(timezone.utc)
        dias = (datetime.fromisoformat(self.caduca) - ahora).days
        return {
            "id": self.id,
            "nombre": self.nombre,
            "huella": self.huella,
            "creado": self.creado,
            "caduca": self.caduca,
            "dias": dias,
            "revocado": self.revocado,
            "vigente": self.vigente(ahora),
            "caducaPronto": self.vigente(ahora) and dias <= DIAS_AVISO_CADUCIDAD,
        }


# --- Escritura de ficheros ---------------------------------------------------------------

def _escribirAtomico(ruta: Path, datos: bytes, privado: bool = False) -> None:
    """Escribe en un temporal y lo renombra: nadie ve nunca un fichero a medias.

    Con `privado` el temporal nace ya en 0600; un chmod despues dejaria una ventana en la que
    la clave es legible para otros usuarios del host.
    """
    ruta.parent.mkdir(parents=True, exist_ok=True)
    temporal = ruta.with_name(f"{ruta.name}.tmp")
    modo = PERMISOS_PRIVADO if privado else 0o644
    descriptor = os.open(temporal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, modo)
    with os.fdopen(descriptor, "wb") as fichero:
        fichero.write(datos)
    temporal.replace(ruta)


# --- Repository de usuarios ----------------------------------------------------------------

class AlmacenClientes:
    """Repository de `clientes.json`: si se exige el certificado y la lista de usuarios.

    Args:
        ruta: fichero JSON donde se guarda.
        cerrojo: el que serializa los cambios; uno propio si no se indica.
    """

    def __init__(self, ruta: Path, cerrojo: "threading.Lock | None" = None):
        self.ruta = ruta
        # las rutas de Flask corren en hilos de gunicorn: dos altas a la vez no pueden pisarse
        self._cerrojo = cerrojo or threading.Lock()

    def _leerBruto(self) -> dict:
        try:
            datos = json.loads(self.ruta.read_text("utf-8"))
        except FileNotFoundError:
            return {"exigir": False, "usuarios": []}
        except (OSError, ValueError) as error:
            # ilegible = no exigir: el estado que nunca deja a nadie fuera del HTTPS
            log.warning("[clientes] clientes.json ilegible (%s); no se exige certificado", error)
            return {"exigir": False, "usuarios": []}
        return datos if isinstance(datos, dict) else {"exigir": False, "usuarios": []}

    def leer(self) -> tuple[bool, list[UsuarioCliente]]:
        """Devuelve si se exige el certificado y los usuarios guardados.

        Nunca lanza: las entradas mal formadas (editadas a mano) se descartan con un aviso.
        """
        datos = self._leerBruto()
        usuarios = []
        for entrada in datos.get("usuarios") or []:
            try:
                usuarios.append(UsuarioCliente(**entrada))
            except TypeError:
                log.warning("[clientes] usuario mal formado en clientes.json, se ignora")
        return bool(datos.get("exigir")), usuarios

    def guardar(self, exigir: bool, usuarios: list[UsuarioCliente]) -> None:
        """Escribe el estado completo de forma atomica."""
        contenido = {"exigir": bool(exigir), "usuarios": [asdict(usuario) for usuario in usuarios]}
        _escribirAtomico(self.ruta, json.dumps(contenido, indent=2, ensure_ascii=False).encode("utf-8"))

    @property
    def cerrojo(self) -> threading.Lock:
        """Cerrojo para leer-modificar-escribir sin carreras."""
        return self._cerrojo


# --- Autoridad de certificacion ------------------------------------------------------------

def _ahora() -> datetime:
    return datetime.now(timezone.utc)


def _clavePem(clave: ec.EllipticCurvePrivateKey) -> bytes:
    return clave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class AutoridadClientes:
    """CA que firma los certificados de cliente y el certificado de servicio.

    Se crea la primera vez que hace falta y despues solo se lee.

    Args:
        directorio: donde viven ca.crt, ca.key, servicio.crt y servicio.key.
        cerrojo: el que serializa su creacion; uno propio si no se indica.
    """

    def __init__(self, directorio: Path, cerrojo: "threading.Lock | None" = None):
        self.directorio = directorio
        self.rutaCertificado = directorio / "ca.crt"
        self.rutaClave = directorio / "ca.key"
        self.rutaServicioCertificado = directorio / "servicio.crt"
        self.rutaServicioClave = directorio / "servicio.key"
        self._cerrojo = cerrojo or threading.Lock()

    def existe(self) -> bool:
        """True si la CA ya se ha creado."""
        return self.rutaCertificado.exists() and self.rutaClave.exists()

    def _crear(self) -> None:
        clave = ec.generate_private_key(ec.SECP256R1())
        nombre = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, NOMBRE_CA),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WebsTools"),
        ])
        ahora = _ahora()
        certificado = (
            x509.CertificateBuilder()
            .subject_name(nombre)
            .issuer_name(nombre)
            .public_key(clave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - timedelta(minutes=5))
            .not_valid_after(ahora + timedelta(days=DIAS_VALIDEZ_CA))
            # path_length=0: esta CA firma usuarios, nunca otras CAs
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(clave.public_key()), critical=False)
            .sign(clave, hashes.SHA256())
        )
        _escribirAtomico(self.rutaClave, _clavePem(clave), privado=True)
        _escribirAtomico(self.rutaCertificado, certificado.public_bytes(serialization.Encoding.PEM))
        log.info("[clientes] CA de usuarios creada en %s", self.directorio)

    def asegurar(self) -> None:
        """Crea la CA si todavia no existe."""
        with self._cerrojo:
            if not self.existe():
                self._crear()

    def certificado(self) -> x509.Certificate:
        """Certificado de la CA (la crea si hace falta)."""
        self.asegurar()
        return x509.load_pem_x509_certificate(self.rutaCertificado.read_bytes())

    def _clave(self) -> ec.EllipticCurvePrivateKey:
        self.asegurar()
        return serialization.load_pem_private_key(self.rutaClave.read_bytes(), password=None)

    def firmar(self, nombre: str, clavePublica, dias: int) -> x509.Certificate:
        """Firma un certificado de cliente para `nombre`.

        Args:
            nombre: CN del certificado.
            clavePublica: clave publica del usuario.
            dias: validez en dias.

        Returns:
            El certificado firmado, valido solo para autenticacion de cliente.
        """
        ca = self.certificado()
        claveCa = self._clave()
        ahora = _ahora()
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, nombre),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WebsTools"),
            ]))
            .issuer_name(ca.subject)
            .public_key(clavePublica)
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - timedelta(minutes=5))
            .not_valid_after(ahora + timedelta(days=dias))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            # solo cliente: aunque alguien lo sacase del movil, no sirve como certificado de servidor
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(clavePublica), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False
            )
            .sign(claveCa, hashes.SHA256())
        )

    def asegurarServicio(self) -> x509.Certificate:
        """Certificado de servicio de la propia app; lo crea si falta o caduca en menos de un mes."""
        with self._cerrojo:
            if self.rutaServicioCertificado.exists() and self.rutaServicioClave.exists():
                actual = x509.load_pem_x509_certificate(self.rutaServicioCertificado.read_bytes())
                if actual.not_valid_after_utc - _ahora() > timedelta(days=DIAS_AVISO_CADUCIDAD):
                    return actual
        clave = ec.generate_private_key(ec.SECP256R1())
        certificado = self.firmar(NOMBRE_SERVICIO, clave.public_key(), DIAS_VALIDEZ_SERVICIO)
        with self._cerrojo:
            _escribirAtomico(self.rutaServicioClave, _clavePem(clave), privado=True)
            _escribirAtomico(self.rutaServicioCertificado, certificado.public_bytes(serialization.Encoding.PEM))
        log.info("[clientes] Certificado de servicio emitido")
        return certificado


# --- Servicio ----------------------------------------------------------------------------

def _generarPassword() -> str:
    """Contrasena del .p12, en grupos para teclearla sin errores (unos 91 bits)."""
    grupos = (
        "".join(secrets.choice(_ALFABETO_PASSWORD) for _ in range(_LONGITUD_GRUPO))
        for _ in range(_GRUPOS_PASSWORD)
    )
    return "-".join(grupos)


def _cifradoP12(password: str) -> serialization.KeySerializationEncryption:
    # PBES1 con 3DES y MAC SHA-1 y no AES: el llavero de macOS y los Android anteriores al 12
    # rechazan los .p12 con PBES2/AES. La proteccion real la da la contrasena aleatoria.
    return (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(RONDAS_P12)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(password.encode("utf-8"))
    )


def validarNombre(nombre) -> str:
    """Limpia y valida el nombre de un usuario.

    Raises:
        ErrorClientes: vacio, demasiado largo o con caracteres no permitidos.

    Example:
        >>> validarNombre("  Movil de Ana ")
        'Movil de Ana'
    """
    limpio = " ".join(str(nombre or "").split())
    if not limpio:
        raise ErrorClientes("Hace falta un nombre para el usuario (por ejemplo, el del aparato).")
    if len(limpio) > LONGITUD_MAXIMA_NOMBRE:
        raise ErrorClientes(f"El nombre no puede pasar de {LONGITUD_MAXIMA_NOMBRE} caracteres.")
    if not _RE_NOMBRE.match(limpio):
        raise ErrorClientes("El nombre solo admite letras, numeros, espacios y los signos . _ @ -")
    return limpio


def _nombreFichero(nombre: str) -> str:
    """Nombre seguro para la descarga del .p12."""
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", nombre).strip("-.") or "usuario"
    return f"WebsTools-{base}.p12"


class GestorClientes:
    """Altas, revocaciones y exigencia del certificado de cliente.

    Recibe el Repository y la CA por inyeccion, para que los tests trabajen en un directorio
    temporal sin tocar `data/`.

    Args:
        almacen: Repository de usuarios.
        autoridad: CA que firma los certificados.
    """

    def __init__(self, almacen: AlmacenClientes, autoridad: AutoridadClientes):
        self.almacen = almacen
        self.autoridad = autoridad

    def usuarios(self) -> list[UsuarioCliente]:
        """Todos los usuarios, revocados incluidos."""
        return self.almacen.leer()[1]

    def vigentes(self) -> list[UsuarioCliente]:
        """Usuarios cuyo certificado se acepta ahora mismo."""
        ahora = _ahora()
        return [usuario for usuario in self.usuarios() if usuario.vigente(ahora)]

    def exigido(self) -> bool:
        """True si el puerto HTTPS debe pedir certificado (y hay a quien dejar entrar)."""
        exigir, usuarios = self.almacen.leer()
        ahora = _ahora()
        # sin ningun vigente, exigirlo cerraria el HTTPS a todo el mundo: se ignora
        return exigir and any(usuario.vigente(ahora) for usuario in usuarios)

    def crear(self, nombre) -> dict:
        """Da de alta un usuario y devuelve su .p12, que no se vuelve a poder descargar.

        Args:
            nombre: nombre tal como llega de la interfaz.

        Returns:
            usuario (resumen), p12 (bytes), password y fichero (nombre de la descarga).

        Raises:
            ErrorClientes: nombre no valido, repetido entre los vigentes o demasiados usuarios.
        """
        limpio = validarNombre(nombre)
        clave = ec.generate_private_key(ec.SECP256R1())
        certificado = self.autoridad.firmar(limpio, clave.public_key(), DIAS_VALIDEZ_USUARIO)

        with self.almacen.cerrojo:
            exigir, usuarios = self.almacen.leer()
            ahora = _ahora()
            if any(u.nombre.lower() == limpio.lower() and u.vigente(ahora) for u in usuarios):
                raise ErrorClientes(f"Ya hay un usuario vigente llamado {limpio}: revocalo o usa otro nombre.")
            if len(usuarios) >= MAX_USUARIOS:
                raise ErrorClientes(
                    f"Hay {MAX_USUARIOS} usuarios guardados: borra los revocados antes de crear mas."
                )
            usuario = UsuarioCliente(
                id=format(certificado.serial_number, "x"),
                nombre=limpio,
                huella=certificado.fingerprint(hashes.SHA256()).hex(":").upper(),
                certificado=certificado.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                creado=certificado.not_valid_before_utc.isoformat(timespec="seconds"),
                caduca=certificado.not_valid_after_utc.isoformat(timespec="seconds"),
            )
            self.almacen.guardar(exigir, [*usuarios, usuario])

        password = _generarPassword()
        p12 = pkcs12.serialize_key_and_certificates(
            limpio.encode("utf-8"), clave, certificado, [self.autoridad.certificado()], _cifradoP12(password)
        )
        log.info("[clientes] Usuario %s creado (certificado %s)", limpio, usuario.id)
        return {"usuario": usuario.resumen(), "p12": p12, "password": password, "fichero": _nombreFichero(limpio)}

    def revocar(self, identificador: str) -> UsuarioCliente:
        """Revoca el certificado de un usuario. No lo borra: queda en la lista como revocado.

        Raises:
            ErrorClienteNoEncontrado: no hay usuario con ese id.
            ErrorClientes: es el ultimo vigente y se esta exigiendo el certificado.
        """
        with self.almacen.cerrojo:
            exigir, usuarios = self.almacen.leer()
            usuario = next((u for u in usuarios if u.id == str(identificador)), None)
            if usuario is None:
                raise ErrorClienteNoEncontrado("No existe ese usuario.")
            if usuario.revocado:
                return usuario
            ahora = _ahora()
            quedan = [u for u in usuarios if u.vigente(ahora) and u.id != usuario.id]
            if exigir and not quedan:
                raise ErrorClientes(
                    "Es el ultimo usuario con certificado valido: deja de exigir el certificado antes de revocarlo."
                )
            usuario.revocado = ahora.isoformat(timespec="seconds")
            self.almacen.guardar(exigir, usuarios)
        log.info("[clientes] Certificado de %s revocado (%s)", usuario.nombre, usuario.id)
        return usuario

    def borrar(self, identificador: str) -> None:
        """Quita de la lista un usuario ya revocado o caducado.

        Raises:
            ErrorClienteNoEncontrado: no hay usuario con ese id.
            ErrorClientes: sigue vigente (hay que revocarlo antes).
        """
        with self.almacen.cerrojo:
            exigir, usuarios = self.almacen.leer()
            usuario = next((u for u in usuarios if u.id == str(identificador)), None)
            if usuario is None:
                raise ErrorClienteNoEncontrado("No existe ese usuario.")
            if usuario.vigente():
                raise ErrorClientes("Revoca el certificado antes de borrar al usuario.")
            self.almacen.guardar(exigir, [u for u in usuarios if u.id != usuario.id])
        log.info("[clientes] Usuario %s borrado de la lista", usuario.nombre)

    def cambiarExigencia(self, exigir: bool) -> None:
        """Guarda si el puerto HTTPS debe pedir certificado.

        Raises:
            ErrorClientes: se pide exigirlo sin ningun usuario vigente.
        """
        with self.almacen.cerrojo:
            _, usuarios = self.almacen.leer()
            ahora = _ahora()
            if exigir and not any(u.vigente(ahora) for u in usuarios):
                raise ErrorClientes(
                    "Crea al menos un usuario e instala su certificado antes de exigirlo: si no, "
                    "nadie podria entrar por HTTPS."
                )
            self.almacen.guardar(exigir, usuarios)
        log.info("[clientes] Certificado de cliente %s", "exigido" if exigir else "no exigido")

    def bloqueClientAuth(self) -> str | None:
        """Bloque `client_auth` del Caddyfile, o None si no se exige.

        Los PEM van en tokens entre comillas, que en el Caddyfile pueden ocupar varias lineas.
        No llevan comillas ni llaves, asi que no pueden cambiar lo que Caddy interpreta.
        """
        if not self.exigido():
            return None
        ca = self.autoridad.certificado()
        servicio = self.autoridad.asegurarServicio()
        caDer = base64.b64encode(ca.public_bytes(serialization.Encoding.DER)).decode("ascii")
        hojas = [usuario.certificado.strip() for usuario in self.vigentes()]
        hojas.append(servicio.public_bytes(serialization.Encoding.PEM).decode("ascii").strip())
        pems = " ".join(f'"{pem}"' for pem in hojas)
        return (
            "\t\tclient_auth {\n"
            "\t\t\tmode require_and_verify\n"
            "\t\t\ttrust_pool inline {\n"
            f"\t\t\t\ttrust_der {caDer}\n"
            "\t\t\t}\n"
            f"\t\t\tverifier leaf pem {pems}\n"
            "\t\t}\n"
        )

    def cargarCertificadoServicio(self, contexto: ssl.SSLContext) -> None:
        """Hace que `contexto` presente el certificado de servicio si el HTTPS lo pide."""
        # sin regenerar: el que vale es el que se metio en la lista blanca al cargar la
        # configuracion (bloqueClientAuth), y uno nuevo no estaria en ella hasta recargar
        rutas = (self.autoridad.rutaServicioCertificado, self.autoridad.rutaServicioClave)
        if not self.exigido() or not all(ruta.exists() for ruta in rutas):
            return
        contexto.load_cert_chain(
            str(self.autoridad.rutaServicioCertificado), str(self.autoridad.rutaServicioClave)
        )

    def estadoPublico(self) -> dict:
        """Lo que necesita el panel: si se exige y la lista de usuarios, sin PEM."""
        exigir, usuarios = self.almacen.leer()
        ahora = _ahora()
        resumenes = [usuario.resumen(ahora) for usuario in usuarios]
        return {
            "exigir": exigir,
            "exigido": exigir and any(r["vigente"] for r in resumenes),
            "vigentes": sum(1 for r in resumenes if r["vigente"]),
            "usuarios": resumenes,
        }


# gestor() crea objetos nuevos en cada peticion: con un cerrojo por objeto, dos a la vez no se
# esperarian y una revocacion podria perderse. Dos y no uno: cada uno protege archivos distintos
_cerrojoAlmacen = threading.Lock()
_cerrojoAutoridad = threading.Lock()


def gestor() -> GestorClientes:
    """Factory del gestor sobre `CLIENTES_DIR`, leido en cada llamada para que los tests lo cambien."""
    return GestorClientes(
        AlmacenClientes(CLIENTES_DIR / "clientes.json", _cerrojoAlmacen),
        AutoridadClientes(CLIENTES_DIR, _cerrojoAutoridad),
    )


# --- Rescate desde la linea de comandos ----------------------------------------------------

def main(argumentos: list[str] | None = None) -> int:
    """Rescate: deja de exigir el certificado y recarga Caddy.

    Uso: `docker exec webtools python -m clientes_tls desactivar`

    Returns:
        Codigo de salida del proceso.
    """
    parser = argparse.ArgumentParser(prog="python -m clientes_tls", description=main.__doc__)
    parser.add_argument("accion", choices=["desactivar", "estado"])
    opciones = parser.parse_args(argumentos)

    if opciones.accion == "estado":
        # es la salida de datos del comando, no un mensaje de log
        sys.stdout.write(json.dumps(gestor().estadoPublico(), indent=2, ensure_ascii=False) + "\n")
        return 0

    gestor().cambiarExigencia(False)
    # import tardio: tls importa este modulo y el rescate es lo unico que va en sentido contrario
    import tls

    try:
        tls.reaplicar()
    except tls.ErrorTls as error:
        log.error("Guardado, pero no se pudo recargar el proxy: %s", error.mensaje)
        return 1
    log.info("El HTTPS ya no exige certificado de cliente.")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
