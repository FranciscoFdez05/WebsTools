"""Auditor de configuraciones: fallos de seguridad en sshd_config, Dockerfile, Compose y nginx.

Lee el texto pegado y no toca el servidor. Son comprobaciones de un archivo suelto: no sabe que
hay en los archivos incluidos ni que otras protecciones tiene la maquina.
"""

import re
from collections.abc import Iterator
from typing import NamedTuple

import yaml

from categories.json_prog.logic import _SinAliasExcesivos

ALTA, MEDIA, BAJA = "alta", "media", "baja"
_ORDEN_SEVERIDAD = {ALTA: 0, MEDIA: 1, BAJA: 2}
MAX_HALLAZGOS = 200
MAX_CARACTERES = 1_000_000


class Hallazgo(NamedTuple):
    """Un problema, donde esta y como arreglarlo."""

    severidad: str
    donde: str
    problema: str
    solucion: str


_NOMBRE_SECRETO = re.compile(r"pass(?:word|wd)?|secret|token|api_?key|private_?key|contrasena|credential", re.IGNORECASE)
# NOMBRE_FILE apunta a un archivo y no lleva el secreto dentro
_NOMBRE_NO_SECRETO = re.compile(r"_(?:FILE|PATH|URL|LENGTH|TTL|EXPIRE\w*)$", re.IGNORECASE)


def _esSecretoLiteral(nombre: str, valor: object) -> bool:
    """Indica si una variable lleva un secreto escrito y no una referencia ($VAR, ${VAR})."""
    texto = str(valor if valor is not None else "").strip().strip("\"'")
    return bool(texto) and "$" not in texto and bool(_NOMBRE_SECRETO.search(nombre)) and not _NOMBRE_NO_SECRETO.search(nombre)


def _imagenSinFijar(imagen: str) -> bool:
    """Indica si una imagen usa latest o no lleva etiqueta; con variables no se puede saber."""
    if "$" in imagen or "@sha256:" in imagen:
        return False
    etiqueta = imagen.rsplit("/", 1)[-1].partition(":")[2]
    return etiqueta in ("", "latest")


# --- sshd_config -----------------------------------------------------------------------------------

_SI, _NO = "yes", "no"
# directiva: (valores inseguros, valor por defecto de OpenSSH, severidad, problema, solucion)
REGLAS_SSHD = {
    "permitrootlogin": ({_SI}, "prohibit-password", ALTA, "root puede entrar con contrasena", "PermitRootLogin no (o prohibit-password)"),
    "permitemptypasswords": ({_SI}, _NO, ALTA, "Se admiten cuentas sin contrasena", "PermitEmptyPasswords no"),
    "passwordauthentication": ({_SI}, _SI, MEDIA, "Se puede entrar con contrasena: permite la fuerza bruta",
                               "PasswordAuthentication no, tras comprobar que entras con clave"),
    "hostbasedauthentication": ({_SI}, _NO, ALTA, "Se confia en otros equipos sin pedir credenciales", "HostbasedAuthentication no"),
    "ignorerhosts": ({_NO}, _SI, MEDIA, "Se leen los archivos .rhosts de los usuarios", "IgnoreRhosts yes"),
    "strictmodes": ({_NO}, _SI, MEDIA, "No se comprueban los permisos de las claves de los usuarios", "StrictModes yes"),
    "permituserenvironment": ({_SI}, _NO, MEDIA, "Los usuarios pueden cambiar el entorno y saltarse restricciones", "PermitUserEnvironment no"),
    "x11forwarding": ({_SI}, _NO, BAJA, "El reenvio de X11 expone la pantalla del cliente", "X11Forwarding no"),
    "gatewayports": ({_SI}, _NO, MEDIA, "Los tuneles quedan abiertos a toda la red", "GatewayPorts no"),
    "permittunnel": ({_SI}, _NO, BAJA, "Se pueden crear tuneles de red completos", "PermitTunnel no"),
    "loglevel": ({"quiet", "fatal", "error"}, "info", MEDIA, "No quedan registrados los accesos", "LogLevel VERBOSE"),
}
ALGORITMOS_DEBILES_SSH = {
    "ciphers": re.compile(r"-cbc|3des|arcfour|blowfish|cast128", re.IGNORECASE),
    "macs": re.compile(r"md5|hmac-sha1|umac-64|ripemd", re.IGNORECASE),
    "kexalgorithms": re.compile(r"-sha1$|group1-", re.IGNORECASE),
    "hostkeyalgorithms": re.compile(r"^ssh-(?:rsa|dss)", re.IGNORECASE),
    "pubkeyacceptedalgorithms": re.compile(r"^ssh-(?:rsa|dss)", re.IGNORECASE),
    "pubkeyacceptedkeytypes": re.compile(r"^ssh-(?:rsa|dss)", re.IGNORECASE),
}


def _segundosSsh(valor: str) -> int | None:
    """Convierte un tiempo de sshd (30, 2m, 1h30m) a segundos."""
    partes = re.findall(r"(\d{1,9})([smhdw]?)", valor.lower())
    if not partes or "".join(numero + unidad for numero, unidad in partes) != valor.lower():
        return None
    return sum(int(numero) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unidad] for numero, unidad in partes)


def _directivasSshd(texto: str) -> Iterator[tuple[int, str, str, str]]:
    """Linea, bloque Match (vacio si es global), directiva en minusculas y valor."""
    bloque = ""
    for numero, linea in enumerate(texto.splitlines(), start=1):
        partes = re.split(r"[\s=]+", linea.split("#", 1)[0].strip(), maxsplit=1)
        if not partes[0]:
            continue
        directiva, valor = partes[0].lower(), partes[1].strip().strip('"') if len(partes) > 1 else ""
        if directiva == "match":
            bloque = "" if valor.lower() == "all" else valor
            continue
        yield numero, bloque, directiva, valor


def _revisarValorSshd(directiva: str, valor: str, donde: str) -> Iterator[Hallazgo]:
    if directiva in REGLAS_SSHD:
        inseguros, _, severidad, problema, solucion = REGLAS_SSHD[directiva]
        if valor.lower() in inseguros:
            yield Hallazgo(severidad, donde, problema, solucion)
    elif directiva in ALGORITMOS_DEBILES_SSH and not valor.startswith("-"):
        # con "-" delante la lista quita algoritmos en vez de admitirlos
        debiles = [algoritmo for algoritmo in valor.lstrip("+^").split(",") if ALGORITMOS_DEBILES_SSH[directiva].search(algoritmo.strip())]
        if debiles:
            yield Hallazgo(MEDIA, donde, f"Algoritmos debiles: {', '.join(debiles[:8])}", "Quitalos de la lista o borra la linea para usar los de OpenSSH")
    elif directiva == "protocol" and "1" in valor.split(","):
        yield Hallazgo(ALTA, donde, "Admite el protocolo SSH 1, roto desde hace anos", "Borra la linea: OpenSSH actual solo usa el 2")
    elif directiva == "maxauthtries" and valor.isdecimal() and int(valor[:9]) > 6:
        yield Hallazgo(BAJA, donde, f"Permite {valor[:9]} intentos por conexion", "MaxAuthTries 3")
    elif directiva == "logingracetime" and (segundos := _segundosSsh(valor)) is not None and (segundos == 0 or segundos > 120):
        yield Hallazgo(BAJA, donde, "Las conexiones sin autenticar duran demasiado", "LoginGraceTime 30")


def _auditarSshd(texto: str) -> Iterator[Hallazgo]:
    vistas = set()
    incluye = False
    for numero, bloque, directiva, valor in _directivasSshd(texto):
        if directiva == "include":
            incluye = True
        # sshd se queda con el primer valor de cada directiva: los siguientes no cuentan
        if (bloque, directiva) in vistas:
            continue
        vistas.add((bloque, directiva))
        donde = f"linea {numero}" + (f" (Match {bloque[:60]})" if bloque else "")
        yield from _revisarValorSshd(directiva, valor, donde)
    globales = {directiva for bloque, directiva in vistas if not bloque}
    if incluye:
        yield Hallazgo(BAJA, "Include", "Hay archivos incluidos que pueden cambiar estos valores", "Audita la configuracion efectiva: sudo sshd -T")
    else:
        for directiva, (inseguros, porDefecto, severidad, problema, solucion) in REGLAS_SSHD.items():
            if porDefecto in inseguros and directiva not in globales:
                yield Hallazgo(severidad, "sin definir", f"{problema} (es el valor por defecto)", solucion)
    if not globales & {"allowusers", "allowgroups"}:
        yield Hallazgo(BAJA, "sin definir", "Cualquier usuario del sistema puede intentar entrar", "AllowUsers o AllowGroups con quien deba entrar")


# --- Dockerfile ------------------------------------------------------------------------------------

_DESCARGA_A_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&]{0,500}\|\s{0,5}(?:sudo\s{1,5})?(?:ba|z|da)?sh\b")
_SIN_VERIFICAR_TLS = re.compile(r"\bcurl\b[^|;&]{0,300}\s(?:-k|--insecure)\b|--no-check-certificate|--trusted-host|--allow-unauthenticated")


def _instruccionesDocker(texto: str) -> Iterator[tuple[int, str, str]]:
    """Linea, instruccion y argumentos, con las continuaciones unidas."""
    pendiente: list[str] = []
    inicio = 0
    for numero, linea in enumerate(texto.splitlines(), start=1):
        limpia = linea.strip()
        if not limpia or limpia.startswith("#"):
            continue
        inicio = inicio if pendiente else numero
        pendiente.append(limpia.rstrip("\\").strip())
        if limpia.endswith("\\"):
            continue
        instruccion, _, argumentos = " ".join(pendiente).partition(" ")
        pendiente = []
        yield inicio, instruccion.upper(), argumentos.strip()
    if pendiente:
        instruccion, _, argumentos = " ".join(pendiente).partition(" ")
        yield inicio, instruccion.upper(), argumentos.strip()


def _variablesDocker(argumentos: str) -> list[tuple[str, str]]:
    parejas = re.findall(r"([A-Za-z_]\w{0,200})=(\"[^\"]*\"|'[^']*'|\S*)", argumentos)
    if parejas:
        return parejas
    # forma antigua: ENV NOMBRE valor
    nombre, _, valor = argumentos.partition(" ")
    return [(nombre, valor)]


def _revisarRun(argumentos: str, donde: str) -> Iterator[Hallazgo]:
    if _DESCARGA_A_SHELL.search(argumentos):
        yield Hallazgo(MEDIA, donde, "Ejecuta un script descargado sin comprobarlo", "Descargalo, verifica su hash y ejecutalo despues")
    if _SIN_VERIFICAR_TLS.search(argumentos):
        yield Hallazgo(ALTA, donde, "Descarga sin comprobar el certificado o la firma", "Quita la opcion y anade la CA que falte")
    if re.search(r"\bchmod\s{1,5}(?:-R\s{1,5})?(?:0?777|a\+rwx)\b", argumentos):
        yield Hallazgo(MEDIA, donde, "Da permiso de escritura a todos (777)", "Usa chown o COPY --chown y permisos minimos")
    if re.search(r"(?:^|[;&|]\s{0,5})sudo\b", argumentos):
        yield Hallazgo(BAJA, donde, "Usa sudo dentro de la imagen", "Ejecuta esos pasos antes de cambiar de usuario con USER")


def _auditarDockerfile(texto: str) -> Iterator[Hallazgo]:
    etapas: set[str] = set()
    usuario: tuple[str, str] | None = None
    healthcheck = False
    for numero, instruccion, argumentos in _instruccionesDocker(texto):
        donde = f"linea {numero}"
        if instruccion == "FROM":
            # cada FROM empieza una etapa: solo cuenta el usuario de la ultima
            usuario, healthcheck = None, False
            partes = [parte for parte in argumentos.split() if not parte.startswith("--")]
            imagen = partes[0] if partes else ""
            if imagen and imagen != "scratch" and imagen.lower() not in etapas and _imagenSinFijar(imagen):
                yield Hallazgo(MEDIA, donde, f"La imagen {imagen[:100]} no fija una version", "Usa una etiqueta concreta o un digest @sha256")
            if len(partes) >= 3 and partes[1].lower() == "as":
                etapas.add(partes[2].lower())
        elif instruccion == "USER":
            usuario = (argumentos, donde)
        elif instruccion == "HEALTHCHECK":
            healthcheck = True
        elif instruccion in ("ENV", "ARG"):
            for nombre, valor in _variablesDocker(argumentos):
                if _esSecretoLiteral(nombre, valor):
                    yield Hallazgo(ALTA, donde, f"{nombre[:60]} deja un secreto grabado en la imagen", "Pasalo al arrancar o con RUN --mount=type=secret")
        elif instruccion == "ADD" and re.search(r"https?://", argumentos) and "--checksum" not in argumentos:
            yield Hallazgo(MEDIA, donde, "ADD descarga de una URL sin comprobar el contenido", "Usa ADD --checksum=sha256:... o descargalo con RUN y verificalo")
        elif instruccion == "COPY" and re.match(r"(?:--\S+\s+)*\.\s", argumentos) and "--from" not in argumentos:
            yield Hallazgo(BAJA, donde, "Copia todo el directorio: puede incluir .env, .git o claves", "Comprueba que .dockerignore los excluye")
        elif instruccion == "EXPOSE" and re.search(r"(?:^|\s)22(?:/tcp)?(?:\s|$)", argumentos):
            yield Hallazgo(BAJA, donde, "Expone SSH en el contenedor", "Usa docker exec en vez de un servidor SSH")
        elif instruccion == "RUN":
            yield from _revisarRun(argumentos, donde)
    if usuario is None:
        yield Hallazgo(MEDIA, "etapa final", "No define USER: el contenedor corre como root salvo que lo cambie la imagen base o el entrypoint",
                       "Crea un usuario sin privilegios y anade USER")
    elif usuario[0].split(":")[0] in ("root", "0"):
        yield Hallazgo(MEDIA, usuario[1], "El contenedor corre como root", "Termina con un USER sin privilegios")
    if not healthcheck:
        yield Hallazgo(BAJA, "etapa final", "Sin HEALTHCHECK no se detecta un servicio colgado", "Anade HEALTHCHECK aqui o en Compose")


# --- docker-compose --------------------------------------------------------------------------------

CAPACIDADES_PELIGROSAS = frozenset({"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_RAWIO"})
PUERTOS_INTERNOS = {
    "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch", "11211": "Memcached",
    "5672": "RabbitMQ", "2375": "la API de Docker", "1433": "SQL Server", "5984": "CouchDB",
}
RUTAS_SENSIBLES = ("/etc", "/root", "/boot", "/proc", "/sys", "/var/lib/docker")


def _lista(valor: object) -> list:
    return valor if isinstance(valor, list) else []


def _variablesCompose(entorno: object) -> Iterator[tuple[str, object]]:
    if isinstance(entorno, dict):
        yield from ((str(nombre), valor) for nombre, valor in entorno.items())
    for entrada in _lista(entorno):
        nombre, separador, valor = str(entrada).partition("=")
        if separador:
            yield nombre, valor


def _revisarVolumen(volumen: object, donde: str) -> Iterator[Hallazgo]:
    if isinstance(volumen, dict):
        origen, soloLectura = str(volumen.get("source") or ""), volumen.get("read_only") is True
    else:
        partes = str(volumen).split(":")
        origen, soloLectura = partes[0] if len(partes) > 1 else "", "ro" in partes[-1].split(",")
    if origen.endswith("docker.sock"):
        # con :ro se sigue pudiendo hablar con la API
        yield Hallazgo(ALTA, donde, "Monta docker.sock: quien controle el contenedor controla el servidor", "Quitalo o usa un proxy que limite la API")
    elif origen == "/":
        yield Hallazgo(ALTA, donde, "Monta todo el disco del servidor", "Monta solo la carpeta que necesita")
    elif not soloLectura and any(origen == ruta or origen.startswith(ruta + "/") for ruta in RUTAS_SENSIBLES) and origen != "/etc/localtime":
        yield Hallazgo(ALTA, donde, f"Puede escribir en {origen[:100]} del servidor", "Anade :ro o monta otra carpeta")


def _revisarPuerto(puerto: object, donde: str) -> Iterator[Hallazgo]:
    if isinstance(puerto, dict):
        interno, abierto = str(puerto.get("target")), str(puerto.get("host_ip") or "0.0.0.0") in ("0.0.0.0", "::")
    else:
        partes = re.split(r":(?![^\[]*\])", str(puerto).split("/")[0])
        interno = partes[-1]
        abierto = len(partes) < 3 or partes[0] in ("0.0.0.0", "[::]")
    if abierto and interno in PUERTOS_INTERNOS:
        yield Hallazgo(ALTA, donde, f"Publica {PUERTOS_INTERNOS[interno]} ({interno}) en todas las interfaces, por delante de ufw",
                       f'Usa "127.0.0.1:{interno}:{interno}" o quita ports: entre servicios no hace falta')


def _revisarServicio(nombre: str, servicio: dict) -> Iterator[Hallazgo]:
    donde = f"servicio {nombre[:60]}"
    if servicio.get("privileged") is True:
        yield Hallazgo(ALTA, donde, "privileged: true quita el aislamiento con el servidor", "Quitalo y anade solo las capacidades necesarias")
    for clave, descripcion in (("network_mode", "la red"), ("pid", "los procesos"), ("ipc", "la memoria compartida")):
        if servicio.get(clave) == "host":
            yield Hallazgo(MEDIA, donde, f"{clave}: host comparte {descripcion} del servidor", "Quitalo si no es imprescindible")
    capacidades = {str(capacidad).upper().removeprefix("CAP_") for capacidad in _lista(servicio.get("cap_add"))}
    if peligrosas := sorted(capacidades & CAPACIDADES_PELIGROSAS):
        yield Hallazgo(ALTA if capacidades & {"ALL", "SYS_ADMIN", "SYS_MODULE"} else MEDIA, donde,
                       f"Anade capacidades peligrosas: {', '.join(peligrosas)}", "Deja solo las que use el servicio")
    opciones = [str(opcion).replace("=", ":").replace(" ", "") for opcion in _lista(servicio.get("security_opt"))]
    if any(opcion.endswith(":unconfined") for opcion in opciones):
        yield Hallazgo(ALTA, donde, "Desactiva seccomp o AppArmor (unconfined)", "Quita esa opcion de security_opt")
    if not any(opcion.startswith("no-new-privileges") for opcion in opciones):
        yield Hallazgo(BAJA, donde, "Un proceso puede ganar privilegios con binarios setuid", "security_opt: [no-new-privileges:true]")
    imagen = servicio.get("image")
    if isinstance(imagen, str) and "build" not in servicio and _imagenSinFijar(imagen):
        yield Hallazgo(MEDIA, donde, f"La imagen {imagen[:100]} no fija una version", "Usa una etiqueta concreta o un digest @sha256")
    if str(servicio.get("user", "")).split(":")[0] in ("root", "0"):
        yield Hallazgo(MEDIA, donde, "Corre como root", "Usa un user sin privilegios")
    for variable, valor in _variablesCompose(servicio.get("environment")):
        if _esSecretoLiteral(variable, valor):
            yield Hallazgo(ALTA, donde, f"{variable[:60]} lleva el secreto escrito en el archivo", "Usa ${VARIABLE} con un .env fuera de git, o secrets")
    for volumen in _lista(servicio.get("volumes")):
        yield from _revisarVolumen(volumen, donde)
    for puerto in _lista(servicio.get("ports")):
        yield from _revisarPuerto(puerto, donde)


class _CargadorCompose(_SinAliasExcesivos):
    """YAML seguro que ademas acepta las etiquetas propias de Compose (!reset, !override)."""


def _sinEtiqueta(cargador: _CargadorCompose, _: str, nodo: yaml.Node) -> object:
    if isinstance(nodo, yaml.MappingNode):
        return cargador.construct_mapping(nodo, deep=True)
    if isinstance(nodo, yaml.SequenceNode):
        return cargador.construct_sequence(nodo, deep=True)
    return cargador.construct_scalar(nodo)


_CargadorCompose.add_multi_constructor("!", _sinEtiqueta)


def _auditarCompose(texto: str) -> Iterator[Hallazgo]:
    try:
        documento = yaml.load(texto, Loader=_CargadorCompose)
    except (yaml.YAMLError, RecursionError, TypeError) as error:
        raise ValueError(f"El YAML no es valido: {str(error)[:300]}") from error
    servicios = documento.get("services") if isinstance(documento, dict) else None
    if not isinstance(servicios, dict) or not servicios:
        raise ValueError("No es un docker-compose.yml: falta el bloque services")
    for nombre, servicio in servicios.items():
        if isinstance(servicio, dict):
            yield from _revisarServicio(str(nombre), servicio)


# --- nginx -----------------------------------------------------------------------------------------

_FICHA_NGINX = re.compile(r"""\#[^\n]*|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[{};]|(?:\$\{\w{1,100}\}|\\.|[^\s{};"'\\])+|\n|["'\\]""")
MAX_PROFUNDIDAD_NGINX = 50


class DirectivaNginx:
    """Una directiva con sus argumentos y, si abre un bloque, las que contiene."""

    __slots__ = ("nombre", "argumentos", "linea", "hijas")

    def __init__(self, nombre: str, argumentos: list[str], linea: int) -> None:
        self.nombre = nombre
        self.argumentos = argumentos
        self.linea = linea
        self.hijas: list[DirectivaNginx] = []

    def buscar(self, nombre: str) -> "DirectivaNginx | None":
        """La primera hija directa con ese nombre."""
        return next((hija for hija in self.hijas if hija.nombre == nombre), None)


def _leerNginx(texto: str) -> DirectivaNginx:
    """Arbol de directivas de una configuracion de nginx.

    Raises:
        ValueError: Si las llaves no cuadran o hay demasiados niveles.
    """
    raiz = DirectivaNginx("", [], 0)
    pila = [raiz]
    actual: list[str] = []
    linea = lineaDirectiva = 1
    for coincidencia in _FICHA_NGINX.finditer(texto):
        ficha = coincidencia[0]
        if ficha == "\n" or ficha.startswith("#"):
            linea += ficha == "\n"
        elif ficha in ("{", ";"):
            if actual:
                directiva = DirectivaNginx(actual[0].lower(), actual[1:], lineaDirectiva)
                pila[-1].hijas.append(directiva)
                if ficha == "{":
                    if len(pila) > MAX_PROFUNDIDAD_NGINX:
                        raise ValueError("La configuracion tiene demasiados bloques anidados")
                    pila.append(directiva)
            elif ficha == "{":
                raise ValueError(f"Hay una llave sin directiva en la linea {linea}")
            actual = []
        elif ficha == "}":
            if len(pila) == 1:
                raise ValueError(f"Sobra una llave de cierre en la linea {linea}")
            pila.pop()
            actual = []
        else:
            if not actual:
                lineaDirectiva = linea
            actual.append(ficha.strip("\"'"))
            linea += ficha.count("\n")
    if len(pila) > 1:
        raise ValueError(f"El bloque {pila[-1].nombre} de la linea {pila[-1].linea} no se cierra")
    return raiz


def _recorrerNginx(directiva: DirectivaNginx, bloques: tuple[DirectivaNginx, ...] = ()) -> Iterator[tuple[DirectivaNginx, tuple[DirectivaNginx, ...]]]:
    for hija in directiva.hijas:
        yield hija, bloques
        yield from _recorrerNginx(hija, (*bloques, hija))


def _revisarDirectivaNginx(directiva: DirectivaNginx, bloques: tuple[DirectivaNginx, ...]) -> Iterator[Hallazgo]:
    donde = f"linea {directiva.linea}"
    argumentos = directiva.argumentos
    valor = argumentos[0] if argumentos else ""
    location = next((bloque for bloque in reversed(bloques) if bloque.nombre == "location"), None)
    if directiva.nombre == "autoindex" and valor == "on":
        yield Hallazgo(MEDIA, donde, "Muestra el listado de las carpetas", "autoindex off")
    elif directiva.nombre == "server_tokens" and valor == "on":
        yield Hallazgo(BAJA, donde, "Anuncia la version de nginx", "server_tokens off")
    elif directiva.nombre == "ssl_protocols":
        if viejos := [version for version in argumentos if version.lower() in ("sslv2", "sslv3", "tlsv1", "tlsv1.1")]:
            yield Hallazgo(ALTA, donde, f"Admite versiones obsoletas: {', '.join(viejos)}", "ssl_protocols TLSv1.2 TLSv1.3")
    elif directiva.nombre == "ssl_ciphers":
        debiles = [cifrado for cifrado in valor.split(":") if not cifrado.startswith(("!", "-")) and re.search(r"RC4|3?DES|MD5|NULL|EXP|\bLOW\b", cifrado, re.IGNORECASE)]
        if debiles:
            yield Hallazgo(ALTA, donde, f"Admite cifrados debiles: {', '.join(debiles[:6])}", "Usa la lista intermedia de ssl-config.mozilla.org")
    elif directiva.nombre in ("return", "rewrite") and re.search(r"\$(?:uri|document_uri)\b", " ".join(argumentos)):
        yield Hallazgo(ALTA, donde, "$uri va decodificado: permite inyectar cabeceras (CRLF)", "Usa $request_uri")
    elif directiva.nombre == "alias" and location and location.argumentos:
        prefijo = location.argumentos[-1]
        esPrefijo = location.argumentos[0] not in ("=", "~", "~*")
        if esPrefijo and not prefijo.endswith("/") and valor.endswith("/"):
            yield Hallazgo(ALTA, f"linea {location.linea}", f"location {prefijo[:60]} con alias permite salir de la carpeta (..)", f"location {prefijo[:60]}/")
    elif directiva.nombre == "proxy_pass" and re.search(r"\$(?:arg_|http_|cookie_|host\b|uri\b|request_uri\b)", valor.split("://", 1)[-1].split("/", 1)[0]):
        yield Hallazgo(ALTA, donde, "El visitante elige a que servidor se reenvia (SSRF)", "Usa un destino fijo o un map con los permitidos")
    elif directiva.nombre == "root" and valor.rstrip("/") in ("", "/etc", "/root", "/home", "/var"):
        yield Hallazgo(ALTA, donde, f"Publica {valor or '/'} entero", "Apunta root a la carpeta de la web")
    elif directiva.nombre == "stub_status" and location and not (location.buscar("allow") or location.buscar("auth_basic")):
        yield Hallazgo(MEDIA, donde, "Las estadisticas de nginx son publicas", "allow 127.0.0.1; deny all;")
    elif directiva.nombre == "client_max_body_size" and valor == "0":
        yield Hallazgo(BAJA, donde, "Acepta subidas de cualquier tamano", "Pon un maximo, por ejemplo 20m")
    elif directiva.nombre == "proxy_ssl_verify" and valor == "off":
        yield Hallazgo(MEDIA, donde, "No comprueba el certificado del servidor de destino", "proxy_ssl_verify on con proxy_ssl_trusted_certificate")


def _escucha(servidor: DirectivaNginx) -> tuple[bool, bool]:
    """Si un bloque server atiende HTTPS y si atiende HTTP."""
    escuchas = [hija.argumentos for hija in servidor.hijas if hija.nombre == "listen"] or [["80"]]
    cifradas = [("ssl" in argumentos or "quic" in argumentos) for argumentos in escuchas]
    return any(cifradas), not all(cifradas)


def _auditarNginx(texto: str) -> Iterator[Hallazgo]:
    raiz = _leerNginx(texto)
    directivas = list(_recorrerNginx(raiz))
    if not directivas:
        raise ValueError("No se encontro ninguna directiva de nginx")
    for directiva, bloques in directivas:
        yield from _revisarDirectivaNginx(directiva, bloques)
    nombres = {directiva.nombre for directiva, _ in directivas}
    cabeceras = {directiva.argumentos[0].lower() for directiva, _ in directivas if directiva.nombre == "add_header" and directiva.argumentos}
    if "server_tokens" not in nombres:
        yield Hallazgo(BAJA, "sin definir", "Anuncia la version de nginx (es el valor por defecto)", "server_tokens off en el bloque http")
    servidores = [directiva for directiva, _ in directivas if directiva.nombre == "server" and directiva.hijas]
    for servidor in servidores:
        cifrado, claro = _escucha(servidor)
        donde = f"server de la linea {servidor.linea}"
        if claro and not cifrado and not any(hija.nombre in ("return", "rewrite") and "https://" in " ".join(hija.argumentos) for hija, _ in _recorrerNginx(servidor)):
            yield Hallazgo(MEDIA, donde, "Sirve por HTTP sin redirigir a HTTPS", "return 301 https://$host$request_uri;")
        if cifrado and "strict-transport-security" not in cabeceras:
            yield Hallazgo(BAJA, donde, "Sin HSTS el navegador puede volver a HTTP", 'add_header Strict-Transport-Security "max-age=31536000" always;')
    if servidores:
        for cabecera, solucion in (("x-content-type-options", "nosniff"), ("content-security-policy", "\"default-src 'self'\"")):
            if cabecera not in cabeceras:
                yield Hallazgo(BAJA, "sin definir", f"No envia la cabecera {cabecera}", f"add_header {cabecera} {solucion} always; (si no la envia ya la aplicacion)")


# --- Entrada ---------------------------------------------------------------------------------------

AUTODETECTAR = "Detectar automaticamente"
AUDITORES = {
    "sshd_config": _auditarSshd,
    "Dockerfile": _auditarDockerfile,
    "docker-compose": _auditarCompose,
    "nginx": _auditarNginx,
}
TIPOS_CONFIGURACION = (AUTODETECTAR, *AUDITORES)
_PISTAS = (
    ("Dockerfile", re.compile(r"^[ \t]{0,20}FROM[ \t]+\S", re.IGNORECASE | re.MULTILINE)),
    ("docker-compose", re.compile(r"^services[ \t]{0,20}:", re.MULTILINE)),
    ("nginx", re.compile(r"^[ \t]{0,200}(?:server|http|events|location[ \t][^\n{]{1,200}|upstream[ \t][^\n{]{1,200})[ \t]{0,20}\{", re.MULTILINE)),
    ("sshd_config", re.compile(
        r"^[ \t]{0,20}(?:PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AuthorizedKeysFile|Port|ListenAddress|Match|UsePAM|"
        r"Subsystem|X11Forwarding|Ciphers|AllowUsers|AllowGroups|KbdInteractiveAuthentication)[ \t=]", re.IGNORECASE | re.MULTILINE)),
)


def auditarConfiguracion(texto: str, tipo: str = AUTODETECTAR) -> dict:
    """Busca fallos de seguridad en un archivo de configuracion.

    Args:
        texto: Contenido del archivo.
        tipo: Uno de ``TIPOS_CONFIGURACION``.

    Returns:
        El tipo revisado, el recuento por severidad y los hallazgos, primero los graves.

    Raises:
        ValueError: Si esta vacio, es demasiado largo, no se reconoce o no se puede leer.
    """
    texto = (texto or "").lstrip("\ufeff")
    if not texto.strip():
        raise ValueError("Sube o pega el archivo de configuracion")
    if len(texto) > MAX_CARACTERES:
        raise ValueError(f"El archivo supera el maximo de {MAX_CARACTERES} caracteres")
    if tipo not in TIPOS_CONFIGURACION:
        raise ValueError(f"Tipo no valido: elige {', '.join(TIPOS_CONFIGURACION)}")
    if tipo == AUTODETECTAR:
        tipo = next((nombre for nombre, pista in _PISTAS if pista.search(texto)), None)
        if tipo is None:
            raise ValueError("No se reconoce el archivo: elige su tipo en la lista")
    hallazgos = sorted(AUDITORES[tipo](texto), key=lambda hallazgo: _ORDEN_SEVERIDAD[hallazgo.severidad])
    recuento = {severidad: sum(1 for hallazgo in hallazgos if hallazgo.severidad == severidad) for severidad in _ORDEN_SEVERIDAD}
    resultado = {
        "tipo": tipo,
        "gravedadAlta": recuento[ALTA],
        "gravedadMedia": recuento[MEDIA],
        "gravedadBaja": recuento[BAJA],
        "hallazgos": [hallazgo._asdict() for hallazgo in hallazgos[:MAX_HALLAZGOS]],
        "nota": "Solo revisa este archivo: no ve los archivos incluidos ni otras protecciones del servidor.",
    }
    if len(hallazgos) > MAX_HALLAZGOS:
        resultado["hallazgosSinMostrar"] = len(hallazgos) - MAX_HALLAZGOS
    return resultado
