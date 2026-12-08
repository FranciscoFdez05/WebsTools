import mimetypes
import os
from urllib.parse import quote

from flask import Blueprint, Response, jsonify, render_template, request

from . import logic

archivosBp = Blueprint("archivos", __name__, url_prefix="/archivos")

TOOLS = {
    "verificar-hash": {
        "nombre": "Verificar Hash",
        "descripcion": "Comprueba si el hash de un archivo coincide con el esperado",
        "detalle": "Calcula el hash del archivo con el algoritmo elegido y lo compara con el valor que indicas. Si coinciden, el archivo es identico bit a bit al original; si no, se ha corrompido o alterado.",
        "casosUso": [
            "Comprobar una ISO o un instalador contra el hash publicado por el fabricante",
            "Confirmar que una copia o transferencia no ha danado el archivo",
            "Detectar si un binario de un repositorio ha sido manipulado",
        ],
        "icono": '<path d="M13 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h5"/><path d="M13 3l5 5v3"/><path d="M13 3v5h5"/><path d="M9 10.5l-.8 5M11.6 10.5l-.8 5M7.5 12h4.5M7.2 14h4.5"/><path d="M14 18.5l2 2 4.5-4.5"/>',
        "campos": [
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo"},
            {"nombre": "hashEsperado", "tipo": "text", "etiqueta": "Hash esperado"},
            {"nombre": "algoritmo", "tipo": "select", "etiqueta": "Algoritmo", "opciones": list(logic.ALGORITMOS_HASH)},
        ],
    },
    "generar-hashes": {
        "nombre": "Generar Hashes",
        "descripcion": "Calcula MD5, SHA1, SHA256 y SHA512 de un archivo",
        "detalle": "Lee el archivo una sola vez y devuelve a la vez sus huellas MD5, SHA1, SHA256 y SHA512, listas para copiar.",
        "casosUso": [
            "Publicar los hashes de un archivo que vas a distribuir",
            "Buscar una muestra en VirusTotal u otras bases de datos por su SHA256",
            "Inventariar evidencias en un analisis forense",
        ],
        "icono": '<path d="M10 3L7 21M17 3l-3 18M4 8.5h17M3 15.5h17"/>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo"}],
    },
    "detectar-tipo": {
        "nombre": "Detectar Tipo Real",
        "descripcion": "Detecta el tipo real de un archivo a partir de su contenido, no de la extension",
        "detalle": "Identifica el formato real del archivo leyendo sus bytes iniciales (magic numbers) en lugar de fiarse de la extension, que se puede cambiar a mano.",
        "casosUso": [
            "Descubrir un ejecutable disfrazado de PDF o de imagen",
            "Abrir archivos recuperados o descargados sin extension",
            "Validar que un archivo subido es realmente del tipo esperado",
        ],
        "icono": '<path d="M12 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h4"/><path d="M12 3l5 5v2"/><path d="M12 3v5h5"/><circle cx="15.5" cy="15.5" r="3.5"/><path d="M18 18l3 3"/>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo"}],
    },
    "calcular-entropia": {
        "nombre": "Calcular Entropia",
        "descripcion": "Calcula la entropia de Shannon de un archivo para detectar cifrado o empaquetado",
        "detalle": "Mide la entropia de Shannon de los bytes del archivo, de 0 a 8 bits por byte. Valores cercanos a 8 indican datos cifrados, comprimidos o empaquetados; valores bajos, texto o datos estructurados.",
        "casosUso": [
            "Detectar malware empaquetado o ofuscado",
            "Saber si un archivo desconocido esta cifrado o comprimido",
            "Encontrar contenedores cifrados ocultos entre archivos normales",
        ],
        "icono": '<rect x="3" y="3" width="18" height="18" rx="2"/><g fill="currentColor" stroke="none"><circle cx="7" cy="7.5" r="1.1"/><circle cx="12.5" cy="6.5" r="1.1"/><circle cx="17" cy="9" r="1.1"/><circle cx="9" cy="12" r="1.1"/><circle cx="15" cy="13.5" r="1.1"/><circle cx="6.5" cy="16.5" r="1.1"/><circle cx="11.5" cy="17" r="1.1"/><circle cx="17.5" cy="17.5" r="1.1"/></g>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo"}],
    },
    "ver-metadatos": {
        "nombre": "Ver Metadatos",
        "descripcion": "Muestra los metadatos EXIF de una imagen o de un PDF",
        "detalle": "Muestra la informacion incrustada en una imagen (EXIF: camara, fecha, coordenadas GPS, software) o en un PDF (autor, aplicacion creadora, fechas).",
        "casosUso": [
            "Ver donde y cuando se hizo una foto",
            "Averiguar quien creo un documento y con que programa",
            "Revisar que datos personales expones antes de publicar un archivo",
        ],
        "icono": '<rect x="3" y="3" width="14" height="13" rx="1.5"/><path d="M3 13l4-4 4 4 2-2 4 4"/><circle cx="12.5" cy="7" r="1"/><path d="M12.5 19.5s1.9-3 4.75-3 4.75 3 4.75 3-1.9 3-4.75 3-4.75-3-4.75-3z"/><circle cx="17.25" cy="19.5" r="1"/>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo (imagen o PDF)"}],
    },
    "eliminar-metadatos": {
        "nombre": "Eliminar Metadatos",
        "descripcion": "Elimina los metadatos de una imagen o de un PDF y descarga el archivo limpio",
        "detalle": "Quita los metadatos de una imagen o de un PDF y te devuelve una copia limpia, sin GPS, nombre de autor ni datos del dispositivo.",
        "casosUso": [
            "Compartir fotos sin revelar tu ubicacion",
            "Anonimizar documentos antes de enviarlos o publicarlos",
            "Cumplir requisitos de privacidad al subir archivos",
        ],
        "icono": '<rect x="3" y="3" width="14" height="13" rx="1.5"/><path d="M3 13l4-4 4 4 2-2 4 4"/><circle cx="12.5" cy="7" r="1"/><path d="M15.5 16.5l5 5M20.5 16.5l-5 5"/>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo (imagen o PDF)"}],
    },
    "editar-metadatos": {
        "nombre": "Editar Metadatos",
        "descripcion": "Edita etiquetas EXIF de una imagen y descarga el archivo modificado",
        "detalle": "Cambia o anade etiquetas EXIF de una imagen a partir de un JSON etiqueta:valor y descarga el archivo modificado, sin tocar los pixeles.",
        "casosUso": [
            "Poner tu nombre y copyright en las fotos",
            "Corregir la fecha o la descripcion de una imagen",
            "Preparar imagenes de prueba con metadatos concretos",
        ],
        "icono": '<rect x="3" y="3" width="14" height="13" rx="1.5"/><path d="M3 13l4-4 4 4 2-2 4 4"/><circle cx="12.5" cy="7" r="1"/><path d="M14 21l.7-2.8 5-5 2.1 2.1-5 5z"/>',
        "campos": [
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Imagen"},
            {"nombre": "metadatosJson", "tipo": "textarea", "etiqueta": "Metadatos a establecer, JSON etiqueta:valor (ej. {\"Artist\": \"nombre\"})"},
        ],
    },
    "extraer-strings": {
        "nombre": "Extraer Strings",
        "descripcion": "Extrae cadenas de texto imprimibles de un archivo (equivalente a strings)",
        "detalle": "Recorre el archivo y lista las cadenas de texto legibles a partir de la longitud minima indicada, igual que el comando strings de Unix.",
        "casosUso": [
            "Buscar URLs, IPs o rutas dentro de un ejecutable sospechoso",
            "Encontrar mensajes de error o versiones en un binario",
            "Recuperar texto de un archivo danado o de formato desconocido",
        ],
        "icono": '<path d="M4 9V7a3 3 0 0 1 3-3M4 9h3v3H4z"/><path d="M10 9V7a3 3 0 0 1 3-3M10 9h3v3h-3z"/><path d="M4 16h16M4 20h11M16 8h4M16 12h4"/>',
        "campos": [
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo"},
            {"nombre": "longitudMinima", "tipo": "text", "etiqueta": "Longitud minima (por defecto 4)"},
        ],
    },
    "visor-bd": {
        "nombre": "Visor de Base de Datos",
        "descripcion": "Explora una base de datos SQLite: tablas, vistas, esquema y contenido de sus filas",
        "detalle": "Abre una base de datos SQLite en solo lectura y muestra sus tablas y vistas, el esquema de cada una y sus filas paginadas.",
        "casosUso": [
            "Revisar la base de datos de una aplicacion sin instalar nada",
            "Inspeccionar bases SQLite de navegadores o apps moviles en un analisis",
            "Comprobar el resultado de una migracion",
        ],
        "icono": '<ellipse cx="11" cy="5.5" rx="7" ry="2.5"/><path d="M4 5.5v12c0 1.4 3.1 2.5 7 2.5M18 5.5V11"/><path d="M4 11.5c0 1.4 3.1 2.5 7 2.5"/><circle cx="17" cy="16" r="3"/><path d="M19.2 18.2l2.3 2.3"/>',
        "campos": [
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Base de datos (.db, .sqlite, .sqlite3)"},
            {"nombre": "tabla", "tipo": "text", "etiqueta": "Tabla o vista a mostrar (vacio para listar las disponibles)"},
            {"nombre": "limite", "tipo": "text", "etiqueta": f"Filas a mostrar (por defecto {logic.FILAS_POR_DEFECTO_BD}, maximo {logic.FILAS_MAXIMAS_BD})"},
            {"nombre": "desplazamiento", "tipo": "text", "etiqueta": "Desplazamiento, filas a saltar (por defecto 0)"},
        ],
    },
    "analizar-firma": {
        "nombre": "Analizar Firma Digital",
        "descripcion": "Comprueba si un ejecutable PE de Windows tiene una firma Authenticode",
        "detalle": "Examina la tabla de seguridad de un ejecutable PE de Windows (.exe, .dll) para saber si lleva una firma Authenticode incrustada y cuanto ocupa.",
        "casosUso": [
            "Comprobar si un instalador esta firmado antes de ejecutarlo",
            "Detectar ejecutables sin firmar que dicen ser de un fabricante conocido",
            "Revisar binarios en un analisis de malware",
        ],
        "icono": '<path d="M12 3l7 3v5c0 5-3.2 8.6-7 10-3.8-1.4-7-5-7-10V6z"/><path d="M8 13.5c1-2 2-3 2.5-2s-.5 3 .5 3 1.5-2.5 2.5-2.5.5 2 1.5 2 1-1 1-1"/>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Ejecutable"}],
    },
    "ocultar-en-imagen": {
        "nombre": "Ocultar Archivo en Imagen",
        "descripcion": "Esteganografia LSB: oculta una imagen o cualquier archivo dentro de otra imagen y descarga el PNG resultante",
        "detalle": "Esconde un archivo cualquiera dentro de los bits menos significativos de los pixeles de una imagen. El PNG resultante se ve igual que el original.",
        "casosUso": [
            "Enviar un archivo de forma discreta dentro de una foto",
            "Marcar una imagen con datos propios invisibles",
            "Preparar retos de esteganografia para un CTF",
        ],
        "icono": '<rect x="3" y="3" width="18" height="18" rx="2"/><rect x="7.5" y="7.5" width="9" height="9" rx="1" stroke-dasharray="2 1.6"/><path d="M12 4.5v7M9.5 9L12 11.5 14.5 9"/>',
        "campos": [
            {"nombre": "imagen", "tipo": "file", "etiqueta": "Imagen portadora (PNG, JPG, BMP...; se entrega en PNG)"},
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo a ocultar (imagen o cualquier otro)", "requerido": False},
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "O texto a ocultar (si no eliges archivo; se guarda como mensaje.txt)"},
            {"nombre": "contrasena", "tipo": "password", "etiqueta": "Contrasena (opcional, cifra con AES-GCM)"},
        ],
    },
    "extraer-de-imagen": {
        "nombre": "Extraer Archivo de Imagen",
        "descripcion": "Esteganografia LSB: recupera el archivo oculto en una imagen con su nombre original",
        "detalle": "Recupera el archivo escondido con Ocultar Archivo en Imagen y lo descarga con su nombre original.",
        "casosUso": [
            "Leer el archivo recibido dentro de una imagen",
            "Comprobar que la ocultacion ha funcionado",
            "Resolver retos de esteganografia LSB",
        ],
        "icono": '<rect x="3" y="3" width="18" height="18" rx="2"/><rect x="7.5" y="7.5" width="9" height="9" rx="1" stroke-dasharray="2 1.6"/><path d="M12 14V4.5M9.5 7L12 4.5 14.5 7"/>',
        "campos": [
            {"nombre": "imagen", "tipo": "file", "etiqueta": "Imagen con el archivo oculto (PNG)"},
            {"nombre": "contrasena", "tipo": "password", "etiqueta": "Contrasena (si se uso al ocultarlo)"},
        ],
    },
}


def _respuestaDescarga(contenido, nombreArchivo, mimetype="application/octet-stream"):
    # filename* primero para conservar acentos y demas; filename en ASCII para clientes antiguos
    nombreAscii = nombreArchivo.encode("ascii", "replace").decode("ascii").replace("?", "_")
    return Response(
        contenido,
        mimetype=mimetype,
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(nombreArchivo)}; filename=\"{nombreAscii}\""},
    )


@archivosBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="archivos", categoriaNombre="Analisis Archivos", tools=TOOLS)


@archivosBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="archivos", categoriaNombre="Analisis Archivos", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="archivos", toolSlug=toolSlug, tool=tool)


@archivosBp.route("/api/verificar-hash", methods=["POST"])
def apiVerificarHash():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.verificarHash(archivo.read(), request.form.get("hashEsperado", ""), request.form.get("algoritmo", "sha256"))
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/generar-hashes", methods=["POST"])
def apiGenerarHashes():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.generarHashes(archivo.read())
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/detectar-tipo", methods=["POST"])
def apiDetectarTipo():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.detectarTipoArchivo(archivo.read(), archivo.filename or "")
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/calcular-entropia", methods=["POST"])
def apiCalcularEntropia():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.calcularEntropia(archivo.read())
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/ver-metadatos", methods=["POST"])
def apiVerMetadatos():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.verMetadatos(archivo.read(), archivo.filename or "")
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/eliminar-metadatos", methods=["POST"])
def apiEliminarMetadatos():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        archivoLimpio, extension = logic.eliminarMetadatos(archivo.read(), archivo.filename or "")
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    nombreSalida = f"sin-metadatos.{extension}"
    return Response(
        archivoLimpio,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{nombreSalida}"'},
    )


@archivosBp.route("/api/editar-metadatos", methods=["POST"])
def apiEditarMetadatos():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        archivoEditado, extension = logic.editarMetadatosImagen(archivo.read(), request.form.get("metadatosJson", ""), archivo.filename or "")
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    nombreSalida = f"metadatos-editados.{extension}"
    return Response(
        archivoEditado,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{nombreSalida}"'},
    )


@archivosBp.route("/api/extraer-strings", methods=["POST"])
def apiExtraerStrings():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.extraerStrings(archivo.read(), request.form.get("longitudMinima", 4))
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/visor-bd", methods=["POST"])
def apiVisorBd():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.explorarBaseDatos(
            archivo.read(),
            request.form.get("tabla", ""),
            request.form.get("limite", logic.FILAS_POR_DEFECTO_BD),
            request.form.get("desplazamiento", 0),
        )
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/analizar-firma", methods=["POST"])
def apiAnalizarFirma():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        resultado = logic.analizarFirmaDigital(archivo.read(), archivo.filename or "")
        return jsonify(resultado)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@archivosBp.route("/api/ocultar-en-imagen", methods=["POST"])
def apiOcultarEnImagen():
    imagen = request.files.get("imagen")
    archivo = request.files.get("archivo")
    if imagen is None:
        return jsonify({"error": "Falta la imagen portadora"}), 400
    texto = request.form.get("texto", "")
    if archivo is None and not texto.strip():
        return jsonify({"error": "Elige un archivo a ocultar o escribe un texto"}), 400
    if archivo is not None:
        secreto, nombreSecreto = archivo.read(), archivo.filename or ""
    else:
        secreto, nombreSecreto = texto.encode("utf-8"), "mensaje.txt"
    try:
        imagenOculta = logic.ocultarArchivoEnImagen(imagen.read(), secreto, nombreSecreto, request.form.get("contrasena", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    base = os.path.splitext(os.path.basename(imagen.filename or ""))[0] or "imagen"
    return _respuestaDescarga(imagenOculta, f"{base}-oculto.png", "image/png")


@archivosBp.route("/api/extraer-de-imagen", methods=["POST"])
def apiExtraerDeImagen():
    imagen = request.files.get("imagen")
    if imagen is None:
        return jsonify({"error": "Falta la imagen"}), 400
    try:
        nombre, datos = logic.extraerArchivoDeImagen(imagen.read(), request.form.get("contrasena", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    # con el tipo real la pagina previsualiza el archivo si es una imagen
    return _respuestaDescarga(datos, nombre, mimetypes.guess_type(nombre)[0] or "application/octet-stream")
