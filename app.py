import ipaddress
import os
import platform
import sys
import time
import urllib.parse
from datetime import timedelta

from flask import Flask, Response, jsonify, redirect, render_template, request, url_for
from flask_limiter import Limiter
from werkzeug.exceptions import HTTPException, InternalServerError

import acceso_ajustes
from catalogo import (
    CATEGORIAS,
    nombreCategoria,
    normalizarCampos,
    obtenerCatalogo,
    obtenerHerramientas,
    recargarHerramientas,
)
from config import Config, claveEsInsegura
from entrada import EntradaInvalida
from version import VERSION


def _advertirSiWindows():
    # WebsTools esta pensado para correr en Linux (Docker); en Windows faltan por defecto
    # libmagic, libzbar, exiftool y wget, de los que dependen deteccion de tipo, lectura de QR,
    # metadatos de imagenes y el descargador de paginas web
    if platform.system() == "Windows":
        print(
            "ADVERTENCIA: WebsTools se esta ejecutando en Windows. Funcionalidad limitada: "
            "deteccion de tipo de archivo (libmagic), lectura de codigos QR (zbar), metadatos "
            "de imagenes (exiftool), conversion de video/audio (ffmpeg) y descarga de paginas "
            "web (wget) requieren dependencias nativas que no vienen instaladas por defecto en "
            "Windows. Se recomienda ejecutar en Linux (o via Docker) para funcionalidad completa.",
            file=sys.stderr,
        )


def _advertirSiClaveInsegura():
    # docker-up.sh genera una SECRET_KEY real en el .env; arrancar a mano saltandose el script
    # deja la del repositorio, que es publica: con ella cualquiera puede firmar sesiones validas
    if claveEsInsegura():
        print(
            "ADVERTENCIA: WebsTools esta usando la SECRET_KEY de ejemplo, que es publica en el "
            "repositorio. Genera una propia antes de exponer la aplicacion: en Docker la crea "
            "./docker-up.sh, y a mano vale "
            "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))').",
            file=sys.stderr,
        )


_advertirSiWindows()
_advertirSiClaveInsegura()
from actualizador import aplicarActualizacion, comprobarActualizacion, panelActualizacion, solicitarActualizacion
from categories.archivos.routes import archivosBp
from categories.criptografia.routes import criptografiaBp
from categories.osint.routes import osintBp
from categories.texto.routes import textoBp
from categories.redes.routes import redesBp
from categories.utilidades.routes import utilidadesBp
from categories.descargas.routes import descargasBp
from categories.json_prog.routes import jsonProgBp
from tls import convergerEnSegundoPlano, leerEstado, normalizarNombres
from tls_routes import VISTAS_TLS, tlsBp
from estado_routes import VISTAS_ESTADO_SIN_LIMITE, estadoBp

# mensajes propios para lo que mas se ve desde el navegador: los de Werkzeug son genericos y en ingles
MENSAJES_ERROR = {
    400: "La peticion no es valida: revisa los datos introducidos.",
    404: "La ruta de esta herramienta no existe. Si acabas de anadirla, reinicia la aplicacion.",
    405: "Metodo no permitido en esta ruta.",
    413: (
        f"El archivo supera el tamano maximo permitido "
        f"({Config.maxContentLength // (1024 * 1024)} MB, ajustable en config.ini con [app] maxUploadMb)."
    ),
    500: "Error interno de la herramienta. Revisa los logs del servidor.",
}


def _obtenerIpCliente():
    forwardedFor = request.headers.get("X-Forwarded-For", "") if Config.confiarXForwardedFor else ""
    # el ultimo elemento es el que anade el proxy de confianza; el primero lo escribe el cliente
    # y cambiandolo en cada llamada evitaria el limite de peticiones
    ultimo = forwardedFor.split(",")[-1].strip()
    return ultimo or request.remote_addr


# Vistas que solo se abren con la contrasena de ajustes: la pagina, las acciones que cambian
# el servidor y el panel de estado de la actualizacion completa (expone la salida de
# docker-update.sh / install.sh --actualizar, que no es para cualquiera). La consulta de
# version se queda fuera a proposito, porque solo devuelve un numero y la usa el aviso de
# actualizacion de la cabecera en todas las paginas.
VISTAS_PROTEGIDAS = {
    "ajustes", "apiActualizarHerramientas", "apiActualizarApp",
    "apiActualizarAppCompleta", "apiActualizacionEstado", "apiCambiarPassword",
} | VISTAS_TLS

# formularios de entrar y salir de Ajustes: no cuelgan de /api/ (son paginas con <form>), pero
# cambian algo y pasan igualmente por la comprobacion de CSRF
VISTAS_ACCESO = frozenset({"accesoAjustes", "salirAjustes"})


SEGUNDOS_CACHE_ESTATICOS = 365 * 24 * 3600
# dentro de static/; la rellena tools/generar_iconos_herramientas.py
CARPETA_ICONOS_HERRAMIENTA = "img/herramientas"

# metodos que cambian algo: solo estos se protegen frente a CSRF
METODOS_SEGUROS = frozenset({"GET", "HEAD", "OPTIONS"})
# Sec-Fetch-Site lo pone el navegador y una web no puede falsificarlo; "none" es la barra de
# direcciones o un marcador
ORIGENES_FETCH_PERMITIDOS = frozenset({"same-origin", "none"})
HOSTS_SIEMPRE_PERMITIDOS = frozenset({"localhost"})

# Content-Security-Policy: todo el JS y el CSS son archivos propios (no hay inline), las
# descargas y vistas previas usan blob:, y la app no se puede incrustar en otra web
CABECERAS_SEGURIDAD = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _urlEstatico(nombreArchivo: str) -> str:
    """URL de un archivo de static/ con su fecha de modificacion como version.

    Con la version de la app bastaria en produccion, pero un CSS o JS cambiado sin subir la
    version quedaria un ano en la cache del navegador. La fecha cambia con cada edicion o pull.

    Args:
        nombreArchivo: Ruta relativa a static/, p. ej. "css/style.css".

    Returns:
        URL con ?v=<marca> para usar en las plantillas.
    """
    try:
        marca = int(os.stat(os.path.join(app.static_folder, nombreArchivo)).st_mtime)
    except OSError:
        marca = VERSION
    return url_for("static", filename=nombreArchivo, v=marca)


def _urlIconoHerramienta(categoriaSlug: str, toolSlug: str) -> str:
    """URL del icono SVG de una herramienta, o del icono por defecto si no se ha generado.

    Los iconos los genera tools/generar_iconos_herramientas.py a partir del ``icono`` de cada
    TOOLS. Una herramienta recien anadida sin volver a lanzar el script cae al icono por
    defecto en lugar de mostrar una imagen rota.

    Args:
        categoriaSlug: Slug de la categoria, p. ej. "json-prog".
        toolSlug: Slug de la herramienta, p. ej. "verificar-hash".

    Returns:
        URL versionada del SVG dentro de static/img/herramientas.
    """
    nombreArchivo = f"{CARPETA_ICONOS_HERRAMIENTA}/{categoriaSlug}/{toolSlug}.svg"
    if not os.path.isfile(os.path.join(app.static_folder, nombreArchivo)):
        nombreArchivo = f"{CARPETA_ICONOS_HERRAMIENTA}/_defecto.svg"
    return _urlEstatico(nombreArchivo)


def _nombreDeHost(cabeceraHost: str) -> str:
    """Quita el puerto (y los corchetes de IPv6) de una cabecera Host.

    Args:
        cabeceraHost: Valor de la cabecera, p. ej. "192.168.1.5:8580" o "[::1]:8580".

    Returns:
        El nombre o IP en minusculas y sin punto final.
    """
    nombre = urllib.parse.urlsplit(f"//{cabeceraHost}").hostname or ""
    return nombre.lower().rstrip(".")


def _esIp(nombre: str) -> bool:
    try:
        ipaddress.ip_address(nombre)
    except ValueError:
        return False
    return True


def _hostPermitido(cabeceraHost: str) -> bool:
    """Indica si la app debe responder a una peticion con esta cabecera Host (DNS rebinding).

    Un ataque de rebinding hace que el dominio del atacante apunte a la IP del servidor: el
    navegador de la victima trata entonces la app como del mismo origen que la web atacante.
    Esas peticiones llevan el dominio del atacante en Host, asi que basta con aceptar IPs,
    localhost, el nombre interno de Docker y los nombres configurados.

    Args:
        cabeceraHost: Valor de la cabecera Host.

    Returns:
        True si el nombre esta permitido.
    """
    nombre = _nombreDeHost(cabeceraHost)
    if not nombre:
        return False
    if _esIp(nombre) or nombre in HOSTS_SIEMPRE_PERMITIDOS or nombre in Config.hostsPermitidos:
        return True
    if nombre == Config.caddyUpstreamHost.lower():
        return True
    return _cubiertoPorCertificado(nombre, normalizarNombres(leerEstado()["nombres"]))


def _cubiertoPorCertificado(nombre: str, nombresCertificado: list[str]) -> bool:
    """Indica si un nombre coincide con los del certificado HTTPS, comodines incluidos.

    Args:
        nombre: Nombre de host sin puerto, en minusculas.
        nombresCertificado: Nombres normalizados de Ajustes > HTTPS ("*.casa.lan" vale para un
            unico nivel, como en los certificados).

    Returns:
        True si alguno lo cubre.
    """
    for patron in nombresCertificado:
        if patron == nombre:
            return True
        if patron.startswith("*.") and nombre.endswith(patron[1:]) and "." not in nombre[: -len(patron) + 1]:
            return True
    return False


def _peticionCrossSite() -> bool:
    """Indica si una peticion que cambia algo viene de otra web (CSRF).

    Los clientes que no son navegador (curl, scripts) no envian ni Sec-Fetch-Site ni Origin
    y se dejan pasar: el CSRF solo existe cuando es el navegador de la victima quien envia.

    Returns:
        True si el navegador declara un origen distinto al de la app.
    """
    sitio = request.headers.get("Sec-Fetch-Site")
    if sitio is not None:
        return sitio not in ORIGENES_FETCH_PERMITIDOS
    origen = request.headers.get("Origin")
    if not origen or origen == "null":
        return origen == "null"
    return _nombreDeHost(urllib.parse.urlsplit(origen).netloc) != _nombreDeHost(request.host)


def _esPeticionLocal() -> bool:
    """True si la peticion llega desde la propia maquina y no a traves de un proxy."""
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


def _accesoAjustesConcedido() -> bool:
    """True si esta peticion pasaria la comprobacion de contrasena de Ajustes.

    Misma regla que pedirPasswordDeAjustes: sin contrasena creada solo vale la propia
    maquina; con ella, una sesion valida o la contrasena por HTTP Basic.

    Returns:
        Si el navegador que pregunta puede usar las acciones protegidas de Ajustes.
    """
    if not acceso_ajustes.hayPassword():
        return _esPeticionLocal()
    return acceso_ajustes.peticionAutenticada()


def _destinoSeguro(destino: str | None) -> str:
    """Ruta a la que volver tras entrar en Ajustes, solo si es de esta misma app.

    Args:
        destino: Valor de ?siguiente= o del formulario.

    Returns:
        La ruta si es local ("/algo", nunca "//otro.host" ni "/\\otro.host"), o /ajustes.
    """
    if destino and destino.startswith("/") and not destino.startswith("//") and "\\" not in destino:
        return destino
    return url_for("ajustes")


def _esRutaApi():
    # convencion del proyecto: todo lo que ejecuta una herramienta cuelga de /api/
    return "/api/" in request.path


# vistas fuera de /api/ que si pasan por el limitador: el stream de VLC lo abre el reproductor
# (no fetch) pero cada apertura lanza yt-dlp y ffmpeg; el acceso a Ajustes, para frenar a
# quien pruebe contrasenas o codigos
VISTAS_LIMITADAS_FUERA_DE_API = frozenset({"descargas.streamVlc", "accesoAjustes"})


# limite global por IP para todas las herramientas; OSINT usa un limite mas estricto por ser mas sensible a abuso
limiter = Limiter(
    key_func=_obtenerIpCliente,
    default_limits=[Config.rateLimitDefecto],
    storage_uri=Config.rateLimitStorageUri,
)


@limiter.request_filter
def _navegarNoGastaCupo():
    """Deja fuera del limitador todo lo que no ejecuta una herramienta.

    Los limites cuentan peticiones por IP, asi que aplicarlos tambien a las paginas hacia que
    veinte clics por el catalogo dejasen al usuario fuera de la app con un 429; y detras de un
    proxy inverso o de un NAT ese cupo lo comparten todos los equipos de la red.
    """
    return not _esRutaApi() and request.endpoint not in VISTAS_LIMITADAS_FUERA_DE_API


def _segundosHastaElReintento():
    """Cuanto falta para que se libere el limite que se acaba de agotar."""
    limiteActual = getattr(limiter, "current_limit", None)
    if limiteActual is None:
        return 60
    return max(int(limiteActual.reset_at - time.time()), 1)


def createApp():
    app = Flask(__name__)
    # Flask solo lee de un objeto los atributos en MAYUSCULAS y los de Config son camelCase:
    # hay que pasarle sus claves a mano o el limite de subida y la clave secreta no se aplican
    app.config["SECRET_KEY"] = Config.secretKey
    app.config["MAX_CONTENT_LENGTH"] = Config.maxContentLength
    # los estaticos llevan ?v=<fecha de modificacion> en la URL (ver urlEstatico): pueden
    # cachearse un ano sin revalidar, porque al cambiar el archivo cambia la URL
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = SEGUNDOS_CACHE_ESTATICOS
    app.jinja_env.globals["urlEstatico"] = _urlEstatico
    app.jinja_env.globals["urlIconoHerramienta"] = _urlIconoHerramienta
    # cabeceras X-RateLimit-* y Retry-After en las respuestas de las herramientas
    app.config["RATELIMIT_HEADERS_ENABLED"] = True
    # la cookie de Ajustes: dura dias y se renueva con cada visita. Lax para que un enlace
    # desde otra web abra Ajustes con la sesion, pero un POST desde ella no la lleve. Sin
    # Secure: el puerto HTTP en claro sigue siendo el acceso de rescate
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=Config.ajustesSesionDias)
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_HTTPONLY"] = True

    # ayudantes del catalogo que usan las plantillas: campos normalizados del formulario de
    # herramienta y nombre legible de la categoria a la que pertenece
    app.jinja_env.filters["normalizarCampos"] = normalizarCampos
    app.jinja_env.globals["nombreCategoria"] = nombreCategoria

    limiter.init_app(app)
    limiter.limit(Config.rateLimitOsint)(osintBp)

    app.register_blueprint(archivosBp)
    app.register_blueprint(criptografiaBp)
    app.register_blueprint(osintBp)
    app.register_blueprint(textoBp)
    app.register_blueprint(redesBp)
    app.register_blueprint(utilidadesBp)
    app.register_blueprint(descargasBp)
    app.register_blueprint(jsonProgBp)

    # el panel HTTPS hace varias consultas al abrir Ajustes y al probar; limite propio para
    # no gastar el cupo de las herramientas
    limiter.limit("30 per minute")(tlsBp)
    app.register_blueprint(tlsBp)

    # metricas de la cabecera: las consultas se refrescan solas en cada pestana abierta y no
    # gastan cupo; la prueba de velocidad mueve decenas de MB y tiene limite propio (ademas de
    # la espera minima entre pruebas que impone estado_servidor)
    app.register_blueprint(estadoBp)
    for vistaEstado in VISTAS_ESTADO_SIN_LIMITE:
        limiter.exempt(app.view_functions[vistaEstado])
    limiter.limit("3 per minute")(app.view_functions["estado.apiMedirVelocidad"])

    # descargas de video/audio y de paginas web son costosas en CPU/red/disco; limite mas
    # estricto que el resto de utilidades
    for vistaDescarga in ("descargas.apiDescargadorVideo", "descargas.apiDescargadorPaginasWeb", "descargas.streamVlc"):
        limiter.limit("6 per minute")(app.view_functions[vistaDescarga])

    # cada una de estas lanza cientos de conexiones por ejecucion (400 sitios, 120 servicios,
    # hasta 1024 puertos, 250 variantes de dominio, 254 equipos) o un proceso de hasta un minuto
    # (traceroute, macros): pocas por minuto bastan para usarlas y evitan que una sola IP tenga
    # al servidor ocupado en eso todo el rato
    for vista in (
        "osint.apiBuscarUsuario", "osint.apiComprobarEmail", "osint.apiEscanerPuertos", "osint.apiTyposquatting",
        "redes.apiTraceroute", "redes.apiBarridoLan", "archivos.apiAnalizarMacros",
    ):
        limiter.limit(Config.rateLimitPesadas)(app.view_functions[vista])

    # Las herramientas se consumen por fetch desde el navegador y esperan JSON. Sin esto, un
    # 429 del limitador, una subida demasiado grande o un fallo inesperado llegaban como la
    # pagina HTML de error de Flask y el front solo podia dar un mensaje generico.
    @app.errorhandler(HTTPException)
    def manejarErrorHttp(error):
        if not _esRutaApi():
            return error

        if error.code == 429:
            segundos = _segundosHastaElReintento()
            mensaje = f"Limite de peticiones alcanzado ({error.description}). Reintenta en {segundos} s."
        else:
            mensaje = MENSAJES_ERROR.get(error.code, error.description)

        respuesta = jsonify({"error": mensaje, "codigo": error.code})
        respuesta.status_code = error.code
        if error.code == 429:
            respuesta.headers["Retry-After"] = str(segundos)
        return respuesta

    @app.errorhandler(EntradaInvalida)
    def manejarEntradaInvalida(error):
        # cuerpo JSON que no es un objeto, valores que no son texto o campos demasiado largos:
        # es culpa de quien llama y se corrige, no un fallo de la herramienta
        return jsonify({"error": str(error), "codigo": 400}), 400

    @app.errorhandler(Exception)
    def manejarErrorInesperado(error):
        # las rutas convierten en 400 lo que el usuario puede corregir (ValueError); lo que
        # llega aqui es un fallo de la herramienta y merece quedar en el log del servidor
        app.logger.exception("Fallo no controlado en %s", request.path)
        if not _esRutaApi():
            return InternalServerError()
        return jsonify({"error": MENSAJES_ERROR[500], "codigo": 500}), 500

    @app.context_processor
    def injectClientIp():
        return {"clientIp": _obtenerIpCliente(), "version": VERSION}

    @app.before_request
    def rechazarHostDesconocido():
        if _hostPermitido(request.host):
            return None
        mensaje = (
            "Nombre de host no permitido. Si es tuyo, anadelo en config.ini: "
            "[server] hostsPermitidos."
        )
        if _esRutaApi():
            return jsonify({"error": mensaje, "codigo": 400}), 400
        return Response(mensaje, 400, mimetype="text/plain")

    @app.before_request
    def rechazarPeticionesCrossSite():
        protegida = _esRutaApi() or request.endpoint in VISTAS_ACCESO
        if request.method in METODOS_SEGUROS or not protegida or not _peticionCrossSite():
            return None
        return jsonify({"error": "Peticion rechazada: viene de otra web.", "codigo": 403}), 403

    @app.after_request
    def anadirCabecerasSeguridad(respuesta):
        for nombre, valor in CABECERAS_SEGURIDAD.items():
            respuesta.headers.setdefault(nombre, valor)
        return respuesta

    @app.before_request
    def pedirPasswordDeAjustes():
        if request.endpoint not in VISTAS_PROTEGIDAS:
            return None
        if not acceso_ajustes.hayPassword():
            # sin contrasena solo desde la propia maquina: abierto a la red, cualquiera podia
            # actualizar el codigo, recargar modulos o cambiar los puertos. Desde la red se
            # crea en /ajustes/acceso con el codigo de un solo uso del log
            if _esPeticionLocal():
                return None
            if _esRutaApi():
                mensaje = (
                    "Ajustes no tiene contrasena todavia: abre Ajustes y creala con el codigo del "
                    "log del servidor, o define AJUSTES_PASSWORD en .env y reinicia."
                )
                return jsonify({"error": mensaje, "codigo": 403}), 403
            return redirect(url_for("accesoAjustes", siguiente=request.path))
        if acceso_ajustes.peticionAutenticada():
            return None

        # sin WWW-Authenticate a proposito: con ella el navegador abre su dialogo de usuario y
        # contrasena en vez de dejar que la pantalla mande a /ajustes/acceso
        if _esRutaApi():
            mensaje = "Ajustes protegido por contrasena: inicia sesion en Ajustes y vuelve a intentarlo."
            return jsonify({"error": mensaje, "codigo": 401}), 401
        return redirect(url_for("accesoAjustes", siguiente=request.path))

    # Lo consultan el healthcheck de docker-compose y docker-update.sh. No se limita a decir
    # que el proceso responde: cuenta las herramientas del catalogo y devuelve 503 si no hay
    # ninguna, que es como se manifiesta una actualizacion con un modulo de categoria roto.
    # Sin esto, "el contenedor esta arriba" y "la aplicacion sirve" eran lo mismo, y no lo son.
    # No cuelga de /api/, asi que no gasta cupo del limitador aunque se llame cada pocos segundos
    @app.route("/healthz")
    def healthz():
        try:
            herramientas = len(obtenerHerramientas())
        except Exception:
            app.logger.exception("El catalogo no se pudo leer al comprobar la salud")
            herramientas = 0

        estado = {"estado": "ok" if herramientas else "error", "version": VERSION, "herramientas": herramientas}
        return jsonify(estado), 200 if herramientas else 503

    @app.route("/")
    def index():
        return render_template("index.html", categorias=CATEGORIAS, herramientas=obtenerHerramientas())

    @app.route("/ajustes")
    def ajustes():
        return render_template(
            "ajustes.html", catalogo=obtenerCatalogo(), repoGithub=Config.repoGithub,
            tienePassword=acceso_ajustes.hayPassword(),
        )

    def _paginaAcceso(crear: bool, siguiente: str, error: str | None) -> str:
        return render_template(
            "acceso.html", crear=crear, siguiente=siguiente, error=error, diasSesion=Config.ajustesSesionDias,
        )

    # entrar en Ajustes (o crear la primera contrasena con el codigo del log). Formulario HTML
    # y no fetch: funciona sin JS y el navegador puede ofrecer guardar la contrasena
    @app.route("/ajustes/acceso", methods=["GET", "POST"])
    @limiter.limit("10 per minute", methods=["POST"])
    def accesoAjustes():
        siguiente = _destinoSeguro(request.values.get("siguiente"))
        crear = not acceso_ajustes.hayPassword()
        if crear:
            # garantiza que haya codigo en el log aunque la contrasena se borrase en marcha
            acceso_ajustes.codigoConfiguracion()
        elif acceso_ajustes.sesionValida():
            return redirect(siguiente)

        if request.method == "GET":
            return _paginaAcceso(crear, siguiente, None)

        try:
            if crear:
                acceso_ajustes.crearPasswordInicial(
                    request.form.get("codigo", ""), request.form.get("password", ""), request.form.get("repetida", ""),
                )
            elif not acceso_ajustes.passwordCorrecta(request.form.get("password")):
                raise acceso_ajustes.ErrorPassword("Contrasena incorrecta.")
        except acceso_ajustes.ErrorPassword as error:
            return _paginaAcceso(crear, siguiente, str(error)), 401

        acceso_ajustes.iniciarSesion()
        return redirect(siguiente)

    @app.route("/ajustes/salir", methods=["POST"])
    def salirAjustes():
        acceso_ajustes.cerrarSesion()
        return redirect(url_for("index"))

    @app.route("/api/ajustes/password", methods=["POST"])
    @limiter.limit("6 per minute")
    def apiCambiarPassword():
        datos = request.get_json(silent=True)
        if not isinstance(datos, dict):
            return jsonify({"error": "Se esperaba un objeto JSON.", "codigo": 400}), 400
        campos = {clave: datos.get(clave, "") for clave in ("actual", "nueva", "repetida")}
        if not all(isinstance(valor, str) for valor in campos.values()):
            return jsonify({"error": "Las contrasenas deben ser texto.", "codigo": 400}), 400
        try:
            acceso_ajustes.cambiarPassword(campos["actual"], campos["nueva"], campos["repetida"])
        except acceso_ajustes.ErrorPassword as error:
            return jsonify({"error": str(error), "codigo": 400}), 400
        # este navegador sigue dentro; los demas tienen la huella vieja y tendran que entrar
        acceso_ajustes.iniciarSesion()
        return jsonify({"mensaje": "Contrasena guardada. Los demas navegadores tendran que volver a entrar."})

    # recargar el catalogo relee y reejecuta los modulos de cada categoria: mas caro que
    # una herramienta normal, asi que lleva un limite mas estricto
    @app.route("/api/ajustes/actualizar-herramientas", methods=["POST"])
    @limiter.limit("6 per minute")
    def apiActualizarHerramientas():
        resultado = recargarHerramientas()
        return jsonify(resultado), 500 if resultado["errores"] else 200

    # consultar GitHub cuesta una peticion de red por llamada: limite propio para que refrescar
    # la pagina de ajustes no gaste el cupo de las herramientas ni castigue a la API de GitHub
    @app.route("/api/ajustes/version")
    @limiter.limit("10 per minute")
    def apiVersion():
        # ?forzar=1 lo manda "Comprobar versiones": salta la cache de version_remota
        info = comprobarActualizacion(forzar=request.args.get("forzar") == "1")
        # la ventana de actualizar de la cabecera habilita el boton con esto: la actualizacion
        # completa la hace el vigilante y no depende de permitirAplicar (que es el git pull
        # dentro del proceso), solo de tener sesion en Ajustes
        return jsonify({**info, "sesionAjustes": _accesoAjustesConcedido()})

    # traer y ejecutar codigo nuevo es lo mas sensible que hace la app: limite muy estricto
    @app.route("/api/ajustes/actualizar-app", methods=["POST"])
    @limiter.limit("2 per minute")
    def apiActualizarApp():
        try:
            resultado = aplicarActualizacion()
        except ValueError as error:
            # aqui no se puede actualizar (sin git, con cambios locales, desactivado en config)
            return jsonify({"error": str(error), "codigo": 400}), 400
        return jsonify(resultado), 500 if resultado["error"] else 200

    # deja la senial para el vigilante del host (ver actualizador.solicitarActualizacion):
    # esta ruta nunca hace pull ni reconstruye nada ella misma
    @app.route("/api/ajustes/actualizar-app-completa", methods=["POST"])
    @limiter.limit("2 per minute")
    def apiActualizarAppCompleta():
        resultado = solicitarActualizacion()
        return jsonify(resultado), 200 if resultado["aceptada"] else 409

    # la consulta el panel de ajustes con polling mientras la actualizacion completa esta en
    # marcha; sin limite propio, hereda el global (20/min sobra para un polling cada 3-4s)
    @app.route("/api/ajustes/actualizacion-estado")
    def apiActualizacionEstado():
        return jsonify(panelActualizacion())

    return app


app = createApp()
# sin contrasena, deja en el log el codigo para crearla desde la red (ver acceso_ajustes)
acceso_ajustes.anunciarCodigoSiHaceFalta()
# reaplica en Caddy el HTTPS guardado (solo con Docker); en un hilo para no retrasar el arranque
convergerEnSegundoPlano()

if __name__ == "__main__":
    app.run(host=Config.host, port=Config.port, debug=Config.debug)
