"""Utilidades de administracion de sistemas Linux.

Herramientas que ayudan con tareas habituales de un servidor: entender una linea de cron y
cuando se ejecutara, traducir permisos entre octal y simbolico, pasar un ``docker run`` a
docker-compose, generar entradas de ``.htpasswd`` y resumir los accesos SSH de un auth.log.

Todo es calculo local: ninguna funcion toca la red ni el sistema del servidor.
"""

import collections
import datetime
import re
import shlex

import bcrypt
import yaml

# --- Cron ------------------------------------------------------------------------------------

MAX_EJECUCIONES_CRON = 50
EJECUCIONES_CRON_POR_DEFECTO = 10
# limite de la busqueda de proximas ejecuciones: "30 de febrero" nunca ocurre y no debe colgar
MAX_ANIOS_BUSQUEDA_CRON = 5
MACROS_CRON = {
    "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
}
NOMBRES_MES = {nombre: numero for numero, nombre in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1)}
NOMBRES_DIA = {nombre: numero for numero, nombre in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))}
MESES_ES = ("", "enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto",
            "septiembre", "octubre", "noviembre", "diciembre")
DIAS_ES = ("domingo", "lunes", "martes", "miercoles", "jueves", "viernes", "sabado")


class CampoCron:
    """Un campo de cron ya interpretado: los valores que admite y si era ``*``."""

    def __init__(self, nombre: str, minimo: int, maximo: int, nombres: dict[str, int] | None = None):
        self.nombre = nombre
        self.minimo = minimo
        self.maximo = maximo
        self.nombres = nombres or {}

    def _valor(self, texto: str) -> int:
        texto = texto.lower()
        if texto in self.nombres:
            return self.nombres[texto]
        if not texto.isdigit():
            raise ValueError(f"Valor no valido en {self.nombre}: {texto!r}")
        valor = int(texto)
        # en el dia de la semana 7 tambien es domingo
        limite = 7 if self.nombre == "dia de la semana" else self.maximo
        if not self.minimo <= valor <= limite:
            raise ValueError(f"{self.nombre} fuera de rango ({self.minimo}-{self.maximo}): {valor}")
        return 0 if self.nombre == "dia de la semana" and valor == 7 else valor

    def parsear(self, texto: str) -> set[int]:
        """Convierte el texto del campo (``*``, ``*/5``, ``1-5``, ``1,3``, ``mon-fri``) en valores.

        Raises:
            ValueError: Si alguna parte no es valida.
        """
        valores = set()
        for parte in texto.split(","):
            rango, _, paso = parte.partition("/")
            if paso and (not paso.isdigit() or int(paso) == 0):
                raise ValueError(f"Paso no valido en {self.nombre}: {parte!r}")
            if rango == "*":
                inicio, fin = self.minimo, self.maximo
            elif "-" in rango:
                textoInicio, _, textoFin = rango.partition("-")
                inicio, fin = self._valor(textoInicio), self._valor(textoFin)
                if self.nombre == "dia de la semana" and textoFin == "7":
                    # "1-7" llega hasta el domingo, que _valor ha convertido en 0
                    fin = 6
                    valores.add(0)
                if inicio > fin:
                    raise ValueError(f"Rango invertido en {self.nombre}: {parte!r}")
            else:
                inicio = self._valor(rango)
                fin = self.maximo if paso else inicio
            valores.update(range(inicio, fin + 1, int(paso) if paso else 1))
        return valores


CAMPOS_CRON = (
    CampoCron("minuto", 0, 59),
    CampoCron("hora", 0, 23),
    CampoCron("dia del mes", 1, 31),
    CampoCron("mes", 1, 12, NOMBRES_MES),
    CampoCron("dia de la semana", 0, 6, NOMBRES_DIA),
)


def _describirCampo(texto: str, valores: set[int], campo: CampoCron, nombresLegibles: tuple | None = None) -> str:
    if texto == "*":
        return f"cualquier {campo.nombre}"
    if texto.startswith("*/"):
        return f"cada {texto[2:]} ({campo.nombre})"
    legibles = [nombresLegibles[valor] if nombresLegibles else str(valor) for valor in sorted(valores)]
    return f"{campo.nombre}: {', '.join(legibles)}"


def _proximasEjecuciones(valores: list[set[int]], restringeDiaMes: bool, restringeDiaSemana: bool,
                         desde: datetime.datetime, cantidad: int) -> list[str]:
    """Calcula las proximas fechas recorriendo dias, no minutos.

    Para cada dia que cumple mes y dia se generan directamente sus horas y minutos, asi el
    coste depende de los dias examinados (como mucho unos pocos miles) y no de los minutos.
    """
    minutos, horas, diasMes, meses, diasSemana = valores
    inicio = desde.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    dia = inicio.date()
    limite = dia + datetime.timedelta(days=366 * MAX_ANIOS_BUSQUEDA_CRON)
    resultado = []
    while dia <= limite and len(resultado) < cantidad:
        coincideMes = dia.day in diasMes
        # isoweekday: lunes=1..domingo=7; cron: domingo=0
        coincideSemana = dia.isoweekday() % 7 in diasSemana
        # regla de cron: si se restringen ambos dias basta con que coincida uno de los dos
        if restringeDiaMes and restringeDiaSemana:
            diaValido = coincideMes or coincideSemana
        else:
            diaValido = coincideMes and coincideSemana
        if dia.month in meses and diaValido:
            for hora in sorted(horas):
                for minuto in sorted(minutos):
                    momento = datetime.datetime.combine(dia, datetime.time(hora, minuto))
                    if momento >= inicio:
                        resultado.append(momento.strftime("%Y-%m-%d %H:%M (%a)"))
                        if len(resultado) == cantidad:
                            return resultado
        dia += datetime.timedelta(days=1)
    return resultado


def analizarCron(expresion: str, cantidad: object = EJECUCIONES_CRON_POR_DEFECTO,
                 desde: datetime.datetime | None = None) -> dict:
    """Explica una linea de cron y calcula sus proximas ejecuciones.

    Args:
        expresion: Los cinco campos de cron o una macro (@daily, @hourly...). Si la linea trae
            un comando detras de los cinco campos, se separa y se muestra aparte.
        cantidad: Cuantas ejecuciones calcular (1-50).
        desde: Momento de referencia; por defecto, la hora local del servidor.

    Returns:
        Los campos interpretados, una descripcion en castellano y las proximas ejecuciones.

    Raises:
        ValueError: Si la expresion o la cantidad no son validas.

    Example:
        >>> analizarCron("0 3 * * sun")["campos"]["dia de la semana"]
        [0]
    """
    try:
        cantidad = int(str(cantidad).strip() or EJECUCIONES_CRON_POR_DEFECTO)
    except ValueError:
        raise ValueError("La cantidad debe ser un numero")
    if not 1 <= cantidad <= MAX_EJECUCIONES_CRON:
        raise ValueError(f"La cantidad debe estar entre 1 y {MAX_EJECUCIONES_CRON}")

    partes = (expresion or "").split()
    if not partes:
        raise ValueError("Escribe una expresion de cron (ej. */5 * * * *)")
    if partes[0].lower() == "@reboot":
        return {"expresion": "@reboot", "descripcion": "al arrancar el sistema", "proximasEjecuciones": [], "comando": " ".join(partes[1:]) or None}
    if partes[0].lower() in MACROS_CRON:
        comando = " ".join(partes[1:]) or None
        partes = MACROS_CRON[partes[0].lower()].split()
    else:
        if len(partes) < 5:
            raise ValueError("Una expresion de cron necesita 5 campos: minuto hora dia-mes mes dia-semana")
        comando = " ".join(partes[5:]) or None
        partes = partes[:5]

    valores = [campo.parsear(texto) for campo, texto in zip(CAMPOS_CRON, partes)]
    nombresLegibles = (None, None, None, MESES_ES, DIAS_ES)
    descripcion = "; ".join(
        _describirCampo(texto, conjunto, campo, legibles)
        for texto, conjunto, campo, legibles in zip(partes, valores, CAMPOS_CRON, nombresLegibles)
    )
    proximas = _proximasEjecuciones(valores, partes[2] != "*", partes[4] != "*", desde or datetime.datetime.now(), cantidad)
    resultado = {
        "expresion": " ".join(partes),
        "campos": {campo.nombre: sorted(conjunto) for campo, conjunto in zip(CAMPOS_CRON, valores)},
        "descripcion": descripcion,
        "proximasEjecuciones": proximas,
        "comando": comando,
    }
    if not proximas:
        resultado["aviso"] = f"No se ejecuta en los proximos {MAX_ANIOS_BUSQUEDA_CRON} anos (puede ser una fecha imposible, como el 31 de febrero)"
    return resultado


# --- chmod -----------------------------------------------------------------------------------

_PERMISOS_SIMBOLICOS = re.compile(r"^[-dlcbps]?([r-][w-][xsS-])([r-][w-][xsS-])([r-][w-][xtT-])$")
CLASES_PERMISO = ("propietario", "grupo", "otros")


def _tripletaDesdeOctal(digito: int) -> str:
    return ("r" if digito & 4 else "-") + ("w" if digito & 2 else "-") + ("x" if digito & 1 else "-")


def _aplicarEspecial(tripleta: str, activo: bool, letra: str) -> str:
    if not activo:
        return tripleta
    return tripleta[:2] + (letra if tripleta[2] == "x" else letra.upper())


def _permisosDesdeOctal(texto: str) -> tuple[int, int]:
    if not re.fullmatch(r"[0-7]{3,4}", texto):
        raise ValueError("Permisos no validos: usa octal (755, 0644, 4755) o simbolico (rwxr-xr-x)")
    numero = int(texto, 8)
    return numero >> 9, numero & 0o777


def _permisosDesdeSimbolico(texto: str) -> tuple[int, int]:
    coincidencia = _PERMISOS_SIMBOLICOS.match(texto)
    if not coincidencia:
        raise ValueError("Permisos no validos: usa octal (755, 0644, 4755) o simbolico (rwxr-xr-x)")
    especiales = 0
    basicos = 0
    for indice, tripleta in enumerate(coincidencia.groups()):
        valor = (4 if tripleta[0] == "r" else 0) + (2 if tripleta[1] == "w" else 0)
        # s/t: bit especial con ejecucion; S/T: bit especial sin ejecucion
        if tripleta[2] in "xst":
            valor += 1
        if tripleta[2] in "sStT":
            especiales |= 4 >> indice
        basicos = basicos << 3 | valor
    return especiales, basicos


def convertirPermisos(texto: str) -> dict:
    """Traduce permisos de Unix entre notacion octal y simbolica.

    Args:
        texto: Octal (755, 0644, 4755) o simbolico como lo muestra ``ls -l`` (rwxr-xr-x,
            -rwsr-xr-x, drwxrwxrwt).

    Returns:
        Octal, simbolico, comandos chmod equivalentes y el detalle por clase y bits especiales.

    Raises:
        ValueError: Si el texto no es ninguna de las dos notaciones.
    """
    texto = (texto or "").strip()
    especiales, basicos = _permisosDesdeOctal(texto) if texto[:1].isdigit() else _permisosDesdeSimbolico(texto)
    digitos = [(basicos >> desplazamiento) & 7 for desplazamiento in (6, 3, 0)]
    tripletas = [_tripletaDesdeOctal(digito) for digito in digitos]
    tripletas[0] = _aplicarEspecial(tripletas[0], bool(especiales & 4), "s")
    tripletas[1] = _aplicarEspecial(tripletas[1], bool(especiales & 2), "s")
    tripletas[2] = _aplicarEspecial(tripletas[2], bool(especiales & 1), "t")
    octal = f"{especiales}{digitos[0]}{digitos[1]}{digitos[2]}" if especiales else "".join(map(str, digitos))
    simbolicoChmod = ",".join(
        f"{clase}={''.join(letra for letra, bit in zip('rwx', (4, 2, 1)) if digito & bit)}"
        for clase, digito in zip("ugo", digitos)
    )
    resultado = {
        "octal": octal,
        "simbolico": "".join(tripletas),
        "comandoOctal": f"chmod {octal} archivo",
        "comandoSimbolico": f"chmod {simbolicoChmod} archivo",
        "clases": [
            {"clase": clase, "lectura": bool(digito & 4), "escritura": bool(digito & 2), "ejecucion": bool(digito & 1)}
            for clase, digito in zip(CLASES_PERMISO, digitos)
        ],
        "setuid": bool(especiales & 4),
        "setgid": bool(especiales & 2),
        "sticky": bool(especiales & 1),
    }
    avisos = []
    if digitos[2] & 2:
        avisos.append("Cualquier usuario puede escribir (otros con w): rara vez es lo que se quiere")
    if especiales & 4:
        avisos.append("setuid: el programa se ejecuta con los permisos de su propietario; revisalo si es de root")
    if avisos:
        resultado["avisos"] = avisos
    return resultado


# --- docker run -> docker-compose ------------------------------------------------------------

# opcion de docker run -> (clave de compose, tipo). Tipos: "lista" acumula, "valor" sustituye,
# "bandera" no lleva argumento. Las opciones que no estan aqui se avisan en vez de perderse
OPCIONES_DOCKER = {
    "--name": ("container_name", "valor"), "-p": ("ports", "lista"), "--publish": ("ports", "lista"),
    "-v": ("volumes", "lista"), "--volume": ("volumes", "lista"), "-e": ("environment", "lista"),
    "--env": ("environment", "lista"), "--env-file": ("env_file", "lista"), "--restart": ("restart", "valor"),
    "--network": ("networks", "lista"), "--net": ("networks", "lista"), "-w": ("working_dir", "valor"),
    "--workdir": ("working_dir", "valor"), "-u": ("user", "valor"), "--user": ("user", "valor"),
    "-h": ("hostname", "valor"), "--hostname": ("hostname", "valor"), "--entrypoint": ("entrypoint", "valor"),
    "--cap-add": ("cap_add", "lista"), "--cap-drop": ("cap_drop", "lista"), "--device": ("devices", "lista"),
    "-l": ("labels", "lista"), "--label": ("labels", "lista"), "-m": ("mem_limit", "valor"),
    "--memory": ("mem_limit", "valor"), "--cpus": ("cpus", "valor"), "--add-host": ("extra_hosts", "lista"),
    "--dns": ("dns", "lista"), "--tmpfs": ("tmpfs", "lista"), "--security-opt": ("security_opt", "lista"),
    "--shm-size": ("shm_size", "valor"), "--pid": ("pid", "valor"), "--ipc": ("ipc", "valor"),
    "--log-driver": ("logging.driver", "valor"), "--log-opt": ("logging.options", "lista"),
    "--pids-limit": ("pids_limit", "valor"), "--expose": ("expose", "lista"), "--sysctl": ("sysctls", "lista"),
    "--ulimit": ("ulimits", "lista"), "--platform": ("platform", "valor"), "--stop-signal": ("stop_signal", "valor"),
    "--health-cmd": ("healthcheck.test", "valor"), "--health-interval": ("healthcheck.interval", "valor"),
    "--health-timeout": ("healthcheck.timeout", "valor"), "--health-retries": ("healthcheck.retries", "valor"),
    "--privileged": ("privileged", "bandera"), "--read-only": ("read_only", "bandera"), "--init": ("init", "bandera"),
    "-t": ("tty", "bandera"), "--tty": ("tty", "bandera"), "-i": ("stdin_open", "bandera"),
    "--interactive": ("stdin_open", "bandera"),
}
# no tienen equivalente en el servicio de compose o compose ya lo hace por su cuenta
OPCIONES_DOCKER_IGNORADAS = {"-d": "bandera", "--detach": "bandera", "--rm": "bandera", "--pull": "valor"}
# opciones con valor que no se traducen: hay que saber que llevan valor para no tomarlo por la
# imagen ("--gpus all nginx" dejaria "all" como imagen)
OPCIONES_DOCKER_SIN_TRADUCCION_CON_VALOR = frozenset({
    "--gpus", "--mount", "--network-alias", "--mac-address", "--ip", "--ip6", "--cgroupns", "--runtime",
    "--memory-swap", "--memory-reservation", "--cpu-shares", "-c", "--cpuset-cpus", "--group-add",
    "--volumes-from", "--link", "--storage-opt", "--userns", "--uts", "--label-file", "--cidfile",
    "-a", "--attach", "--device-cgroup-rule", "--blkio-weight", "--oom-score-adj", "--stop-timeout",
    "--health-start-period", "--domainname", "--dns-search", "--dns-option", "--isolation", "--volume-driver",
})
CLAVES_DOCKER_A_DICCIONARIO = {"environment", "labels", "sysctls", "logging.options"}
# shlex concatena cada token caracter a caracter y es cuadratico con un token muy largo (1 MB
# tardaba 25 s); un docker run real no pasa de unos pocos KB
MAX_CARACTERES_DOCKER_RUN = 20_000


def _leerOpcionesDocker(argumentos: list[str]) -> tuple[list[tuple[str, str | None]], list[str], list[str]]:
    """Separa las opciones de docker run de la imagen y el comando.

    Returns:
        (opciones como (nombre, valor), resto desde la imagen, opciones desconocidas).
    """
    opciones = []
    desconocidas = []
    indice = 0
    while indice < len(argumentos):
        argumento = argumentos[indice]
        if not argumento.startswith("-") or argumento == "-":
            break
        if argumento == "--":
            indice += 1
            break
        nombre, igual, valor = argumento.partition("=")
        if not nombre.startswith("--") and len(nombre) > 2:
            # "-dit" son varias banderas cortas; "-p8080:80" es -p con su valor pegado
            if nombre[:2] in OPCIONES_DOCKER and OPCIONES_DOCKER[nombre[:2]][1] != "bandera":
                nombre, igual, valor = nombre[:2], "=", argumento[2:]
            else:
                argumentos[indice + 1:indice + 1] = [f"-{letra}" for letra in nombre[2:]]
                nombre = nombre[:2]
        tipo = OPCIONES_DOCKER.get(nombre, (None, OPCIONES_DOCKER_IGNORADAS.get(nombre)))[1]
        if tipo is None and nombre in OPCIONES_DOCKER_SIN_TRADUCCION_CON_VALOR and not igual:
            if indice + 1 >= len(argumentos):
                raise ValueError(f"Falta el valor de {nombre}")
            indice += 1
            desconocidas.append(f"{nombre} {argumentos[indice]}")
        elif tipo is None:
            desconocidas.append(argumento)
        elif tipo == "bandera":
            opciones.append((nombre, None))
        elif igual:
            opciones.append((nombre, valor))
        else:
            if indice + 1 >= len(argumentos):
                raise ValueError(f"Falta el valor de {nombre}")
            indice += 1
            opciones.append((nombre, argumentos[indice]))
        indice += 1
    return opciones, argumentos[indice:], desconocidas


def _anadirAlServicio(servicio: dict, clave: str, tipo: str, valor: str | None) -> None:
    padre = servicio
    if "." in clave:
        # logging.driver, healthcheck.test: subclaves de un mismo bloque
        bloque, clave = clave.split(".", 1)
        padre = servicio.setdefault(bloque, {})
    if tipo == "bandera":
        padre[clave] = True
    elif tipo == "lista":
        padre.setdefault(clave, []).append(valor)
    elif clave == "test":
        padre[clave] = ["CMD-SHELL", valor]
    elif clave == "retries":
        padre[clave] = int(valor) if valor.isdigit() else valor
    else:
        padre[clave] = valor


def _listaADiccionario(elementos: list[str]) -> dict[str, str | None]:
    resultado = {}
    for elemento in elementos:
        clave, igual, valor = elemento.partition("=")
        # "-e VARIABLE" sin valor toma el del host; en compose eso se escribe como null
        resultado[clave] = valor if igual else None
    return resultado


def dockerRunACompose(comando: str, nombreServicio: str = "") -> dict:
    """Convierte un comando ``docker run`` en un servicio de docker-compose.

    Args:
        comando: La linea de ``docker run`` (admite saltos con barra invertida).
        nombreServicio: Nombre del servicio; por defecto, el --name o el de la imagen.

    Returns:
        El YAML de compose y la lista de opciones que no se han podido traducir.

    Raises:
        ValueError: Si el comando no se puede leer o no lleva imagen.
    """
    if len(comando or "") > MAX_CARACTERES_DOCKER_RUN:
        raise ValueError(f"El comando supera los {MAX_CARACTERES_DOCKER_RUN} caracteres")
    texto = re.sub(r"\\\r?\n", " ", comando or "").strip()
    try:
        argumentos = shlex.split(texto)
    except ValueError as error:
        raise ValueError(f"No se pudo leer el comando: {error}")
    if argumentos[:1] == ["sudo"]:
        argumentos = argumentos[1:]
    if argumentos[:2] == ["docker", "run"]:
        argumentos = argumentos[2:]
    elif argumentos[:3] == ["docker", "container", "run"]:
        argumentos = argumentos[3:]
    if not argumentos:
        raise ValueError("Pega un comando docker run con al menos la imagen")

    opciones, resto, desconocidas = _leerOpcionesDocker(argumentos)
    if not resto:
        raise ValueError("No se encontro la imagen: debe ir despues de las opciones")
    servicio = {"image": resto[0]}
    ignoradas = []
    for nombre, valor in opciones:
        if nombre in OPCIONES_DOCKER:
            clave, tipo = OPCIONES_DOCKER[nombre]
            _anadirAlServicio(servicio, clave, tipo, valor)
        elif nombre in OPCIONES_DOCKER_IGNORADAS:
            ignoradas.append(nombre)
    if len(resto) > 1:
        servicio["command"] = resto[1:]
    for clave in CLAVES_DOCKER_A_DICCIONARIO:
        bloque, _, subclave = clave.partition(".")
        contenedor = servicio.get(bloque, {}) if subclave else servicio
        if (subclave or bloque) in contenedor:
            contenedor[subclave or bloque] = _listaADiccionario(contenedor[subclave or bloque])

    nombre = (nombreServicio or "").strip() or servicio.get("container_name") or re.sub(r"[^a-z0-9_-]", "-", resto[0].split("/")[-1].split(":")[0].lower())
    documento = {"services": {nombre: servicio}}
    redes = [red for red in servicio.get("networks", []) if red not in ("host", "bridge", "none")]
    if servicio.get("networks") and len(servicio["networks"]) == 1 and servicio["networks"][0] in ("host", "none"):
        # en compose el modo host no es una red declarada sino network_mode
        servicio["network_mode"] = servicio.pop("networks")[0]
    if redes:
        documento["networks"] = {red: {"external": True} for red in redes}

    resultado = {"compose": yaml.safe_dump(documento, allow_unicode=True, sort_keys=False, default_flow_style=False)}
    if desconocidas:
        resultado["opcionesSinTraducir"] = desconocidas
    if ignoradas:
        resultado["opcionesIgnoradas"] = sorted(set(ignoradas))
        resultado["nota"] = "-d, --rm y --pull no tienen equivalente en el servicio: compose los gestiona con 'up -d', 'down' y 'pull'."
    return resultado


# --- .htpasswd -------------------------------------------------------------------------------

COSTE_BCRYPT_POR_DEFECTO = 10
COSTE_BCRYPT_MINIMO = 4
# cada punto duplica el tiempo: 14 ya ronda el segundo y medio en un servidor modesto
COSTE_BCRYPT_MAXIMO = 14


def generarHtpasswd(usuario: str, contrasena: str, coste: object = COSTE_BCRYPT_POR_DEFECTO) -> dict:
    """Genera una linea de ``.htpasswd`` con hash bcrypt.

    bcrypt es el formato que aceptan a la vez Apache, nginx (con libc moderna) y Caddy; los
    antiguos (MD5 apr1, SHA1, crypt) se rompen en segundos con una GPU y no se ofrecen.

    Args:
        usuario: Nombre de usuario (sin ``:`` ni saltos de linea).
        contrasena: Contrasena en claro.
        coste: Factor de coste de bcrypt (4-14).

    Returns:
        La linea ``usuario:hash`` y ejemplos de uso en Apache, nginx y Caddy.

    Raises:
        ValueError: Si el usuario, la contrasena o el coste no son validos.
    """
    usuario = (usuario or "").strip()
    if not usuario or ":" in usuario or any(caracter in usuario for caracter in "\r\n"):
        raise ValueError("El usuario no puede estar vacio ni contener ':' o saltos de linea")
    if not contrasena:
        raise ValueError("La contrasena no puede estar vacia")
    if len(contrasena.encode("utf-8")) > 72:
        # bcrypt ignora en silencio lo que pase de 72 bytes; mejor avisar que truncar
        raise ValueError("bcrypt solo usa los primeros 72 bytes de la contrasena: usa una mas corta")
    try:
        coste = int(str(coste).strip() or COSTE_BCRYPT_POR_DEFECTO)
    except ValueError:
        raise ValueError("El coste debe ser un numero")
    if not COSTE_BCRYPT_MINIMO <= coste <= COSTE_BCRYPT_MAXIMO:
        raise ValueError(f"El coste debe estar entre {COSTE_BCRYPT_MINIMO} y {COSTE_BCRYPT_MAXIMO}")

    # $2y$ es el prefijo que espera Apache; para bcrypt es identico a $2b$
    hashBcrypt = bcrypt.hashpw(contrasena.encode("utf-8"), bcrypt.gensalt(rounds=coste)).decode("ascii").replace("$2b$", "$2y$", 1)
    return {
        "linea": f"{usuario}:{hashBcrypt}",
        "algoritmo": "bcrypt",
        "coste": coste,
        "apache": "AuthType Basic\nAuthName \"Restringido\"\nAuthUserFile /etc/apache2/.htpasswd\nRequire valid-user",
        "nginx": "auth_basic \"Restringido\";\nauth_basic_user_file /etc/nginx/.htpasswd;",
        "caddy": f"basic_auth {{\n    {usuario} {hashBcrypt.replace('$2y$', '$2a$', 1)}\n}}",
    }


# --- auth.log --------------------------------------------------------------------------------

MAX_FILAS_RESUMEN_AUTH = 50
_IP = r"(?P<ip>[0-9A-Fa-f:.]{3,45})"
EXPRESIONES_AUTH = {
    "fallo": re.compile(rf"Failed (?P<metodo>\S+) for (?:invalid user )?(?P<usuario>\S*) from {_IP}"),
    "exito": re.compile(rf"Accepted (?P<metodo>\S+) for (?P<usuario>\S+) from {_IP}"),
    "usuarioInvalido": re.compile(rf"[Ii]nvalid user (?P<usuario>\S*) from {_IP}"),
    "sudo": re.compile(r"sudo(?:\[\d+\])?:\s+(?P<usuario>\S+) : .*?COMMAND=(?P<comando>.{1,500})$"),
}
_FECHA_SYSLOG = re.compile(r"^(?P<fecha>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]+(?:[+-]\d{2}:?\d{2}|Z)?)")


def _contadorATabla(contador: collections.Counter, clave: str) -> list[dict]:
    return [{clave: valor, "intentos": total} for valor, total in contador.most_common(MAX_FILAS_RESUMEN_AUTH)]


def analizarAuthLog(texto: str) -> dict:
    """Resume los accesos SSH y el uso de sudo de un auth.log (o de ``journalctl -u ssh``).

    Args:
        texto: Contenido del log.

    Returns:
        Totales, IPs y usuarios con mas fallos, accesos correctos, IPs que fallaron y luego
        entraron (posible fuerza bruta con exito) y comandos ejecutados con sudo.

    Raises:
        ValueError: Si el texto esta vacio o no contiene ninguna linea reconocible.
    """
    if not (texto or "").strip():
        raise ValueError("Sube o pega el contenido de un auth.log")
    fallosPorIp = collections.Counter()
    fallosPorUsuario = collections.Counter()
    usuariosInexistentes = collections.Counter()
    accesos = []
    sudo = []
    lineas = 0
    reconocidas = 0
    for linea in texto.splitlines():
        lineas += 1
        fecha = _FECHA_SYSLOG.match(linea)
        momento = fecha.group("fecha") if fecha else None
        if coincidencia := EXPRESIONES_AUTH["fallo"].search(linea):
            fallosPorIp[coincidencia["ip"]] += 1
            fallosPorUsuario[coincidencia["usuario"]] += 1
        elif coincidencia := EXPRESIONES_AUTH["exito"].search(linea):
            accesos.append({"fecha": momento, "usuario": coincidencia["usuario"], "ip": coincidencia["ip"], "metodo": coincidencia["metodo"]})
        elif coincidencia := EXPRESIONES_AUTH["usuarioInvalido"].search(linea):
            usuariosInexistentes[coincidencia["usuario"]] += 1
        elif coincidencia := EXPRESIONES_AUTH["sudo"].search(linea):
            sudo.append({"fecha": momento, "usuario": coincidencia["usuario"], "comando": coincidencia["comando"].strip()})
        else:
            continue
        reconocidas += 1
    if not reconocidas:
        raise ValueError("No se encontro ninguna linea de SSH ni de sudo: comprueba que sea un auth.log o un journalctl de sshd")

    usuariosPorIp = collections.defaultdict(set)
    for acceso in accesos:
        usuariosPorIp[acceso["ip"]].add(acceso["usuario"])
    sospechosas = sorted(
        ({"ip": ip, "fallos": fallosPorIp[ip], "usuarios": sorted(usuarios)}
         for ip, usuarios in usuariosPorIp.items() if fallosPorIp[ip]),
        key=lambda fila: fila["fallos"], reverse=True,
    )
    return {
        "lineas": lineas,
        "lineasReconocidas": reconocidas,
        "totalFallos": sum(fallosPorIp.values()),
        "ipsDistintasConFallos": len(fallosPorIp),
        "totalAccesos": len(accesos),
        "fallosConAccesoPosterior": sospechosas,
        "ipsConMasFallos": _contadorATabla(fallosPorIp, "ip"),
        "usuariosMasProbados": _contadorATabla(fallosPorUsuario, "usuario"),
        "usuariosInexistentes": _contadorATabla(usuariosInexistentes, "usuario"),
        "accesos": accesos[-MAX_FILAS_RESUMEN_AUTH:],
        "sudo": sudo[-MAX_FILAS_RESUMEN_AUTH:],
    }
