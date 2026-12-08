from flask import Blueprint, jsonify, render_template

from entrada import leerDatos

from . import logic

jsonProgBp = Blueprint("json_prog", __name__, url_prefix="/json-prog")

TOOLS = {
    "formatear": {
        "nombre": "Formatear JSON",
        "descripcion": "Indenta y da formato legible a un JSON",
        "detalle": "Indenta un JSON y lo ordena en lineas para que se pueda leer y revisar comodamente.",
        "casosUso": [
            "Leer la respuesta de una API",
            "Revisar archivos de configuracion JSON",
            "Preparar JSON para documentacion",
        ],
        "icono": '<path d="M7 4c-2 0-2.5 1-2.5 3v3L3 12l1.5 2v3c0 2 .5 3 2.5 3"/><path d="M17 4c2 0 2.5 1 2.5 3v3l1.5 2-1.5 2v3c0 2-.5 3-2.5 3"/><path d="M8.5 8.5h5M10.5 12h5M10.5 15.5h4"/>',
        "campos": [{"nombre": "textoJson", "tipo": "textarea", "etiqueta": "JSON"}],
    },
    "validar": {
        "nombre": "Validar JSON",
        "descripcion": "Comprueba si un texto es JSON valido",
        "detalle": "Comprueba si un texto es JSON valido y, si no lo es, indica el error y su posicion.",
        "casosUso": [
            "Encontrar la coma o comilla que rompe un archivo",
            "Verificar un JSON antes de enviarlo a una API",
            "Revisar configuraciones antes de desplegar",
        ],
        "icono": '<path d="M7 4c-2 0-2.5 1-2.5 3v3L3 12l1.5 2v3c0 2 .5 3 2.5 3"/><path d="M17 4c2 0 2.5 1 2.5 3v3l1.5 2-1.5 2v3c0 2-.5 3-2.5 3"/><path d="M8.5 12l2.5 2.5 4.5-4.5"/>',
        "campos": [{"nombre": "textoJson", "tipo": "textarea", "etiqueta": "JSON"}],
    },
    "minificar": {
        "nombre": "Minificar JSON",
        "descripcion": "Elimina espacios y saltos de linea innecesarios de un JSON",
        "detalle": "Elimina espacios y saltos de linea de un JSON para que ocupe lo minimo sin cambiar su contenido.",
        "casosUso": [
            "Reducir el tamano de una carga o de una respuesta",
            "Pegar un JSON en una sola linea (variables de entorno, CLI)",
            "Comparar JSON ignorando el formato",
        ],
        "icono": '<path d="M3 12h6M6.5 9.5L9 12l-2.5 2.5M21 12h-6M17.5 9.5L15 12l2.5 2.5M12 6v12"/>',
        "campos": [{"nombre": "textoJson", "tipo": "textarea", "etiqueta": "JSON"}],
    },
    "beautify-xml": {
        "nombre": "Beautify XML",
        "descripcion": "Indenta y da formato legible a un XML",
        "detalle": "Indenta un documento XML segun su jerarquia de nodos para leerlo con facilidad.",
        "casosUso": [
            "Leer respuestas SOAP o feeds RSS",
            "Revisar archivos de configuracion XML",
            "Inspeccionar sitemaps",
        ],
        "icono": '<rect x="9" y="3" width="6" height="4" rx="1"/><path d="M12 7v3M6 10h12M6 10v3M18 10v3"/><rect x="3" y="13" width="6" height="4" rx="1"/><rect x="15" y="13" width="6" height="4" rx="1"/><path d="M6 17v3h3"/>',
        "campos": [{"nombre": "textoXml", "tipo": "textarea", "etiqueta": "XML"}],
    },
    "beautify-html": {
        "nombre": "Beautify HTML",
        "descripcion": "Indenta y da formato legible a un HTML",
        "detalle": "Indenta un HTML siguiendo el anidamiento de sus etiquetas para ver clara su estructura.",
        "casosUso": [
            "Leer el codigo fuente de una pagina",
            "Depurar plantillas o correos HTML",
            "Revisar HTML generado por otra herramienta",
        ],
        "icono": '<path d="M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16"/>',
        "campos": [{"nombre": "textoHtml", "tipo": "textarea", "etiqueta": "HTML"}],
    },
    "beautify-css": {
        "nombre": "Beautify CSS",
        "descripcion": "Indenta y da formato legible a un CSS",
        "detalle": "Da formato a una hoja de estilos CSS con indentacion y una regla por linea.",
        "casosUso": [
            "Leer el CSS minificado de una web",
            "Ordenar estilos antes de editarlos",
            "Revisar el CSS de una plantilla",
        ],
        "icono": '<path d="M12 3a9 9 0 1 0 0 18c1 0 1.5-.8 1.5-1.5 0-1-.8-1.3-.8-2.2 0-.8.6-1.3 1.4-1.3H16a5 5 0 0 0 5-5c0-4.4-4-8-9-8z"/><g fill="currentColor" stroke="none"><circle cx="7.5" cy="11" r="1.2"/><circle cx="10" cy="7" r="1.2"/><circle cx="14.5" cy="7" r="1.2"/></g>',
        "campos": [{"nombre": "textoCss", "tipo": "textarea", "etiqueta": "CSS"}],
    },
    "beautify-js": {
        "nombre": "Beautify JavaScript",
        "descripcion": "Indenta y da formato legible a un JavaScript",
        "detalle": "Da formato legible a codigo JavaScript minificado o mal indentado.",
        "casosUso": [
            "Estudiar el JavaScript de una web",
            "Analizar scripts sospechosos",
            "Depurar codigo empaquetado",
        ],
        "icono": '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M11 9v6a2 2 0 0 1-3.5 1.3"/><path d="M18 10a2 2 0 0 0-2-1c-1.1 0-2 .7-2 1.5 0 2 4 1 4 3.2 0 .9-.9 1.8-2 1.8a2.3 2.3 0 0 1-2.2-1.2"/>',
        "campos": [{"nombre": "textoJs", "tipo": "textarea", "etiqueta": "JavaScript"}],
    },
    "ofuscar-js": {
        "nombre": "Ofuscar JavaScript",
        "descripcion": "Ofusca codigo JavaScript para dificultar su lectura manteniendolo ejecutable",
        "detalle": "Transforma codigo JavaScript para que sea dificil de leer y entender, manteniendo el mismo comportamiento.",
        "casosUso": [
            "Dificultar la copia de logica en el cliente",
            "Proteger codigo de demostracion",
            "Ver como queda un script ofuscado para analizar otros",
        ],
        "icono": '<path d="M3 12s3.5-6 9-6 9 6 9 6-3.5 6-9 6-9-6-9-6z"/><circle cx="12" cy="12" r="2.5"/><path d="M4 20L20 4"/>',
        "campos": [
            {"nombre": "textoJs", "tipo": "textarea", "etiqueta": "JavaScript"},
            {"nombre": "tecnica", "tipo": "select", "etiqueta": "Tecnica", "opciones": list(logic.TECNICAS_OFUSCACION_JS)},
        ],
    },
}


@jsonProgBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="json-prog", categoriaNombre="JSON y Programacion", tools=TOOLS)


@jsonProgBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="json-prog", categoriaNombre="JSON y Programacion", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="json-prog", toolSlug=toolSlug, tool=tool)


@jsonProgBp.route("/api/formatear", methods=["POST"])
def apiFormatear():
    datos = leerDatos()
    try:
        return jsonify(logic.formatearJson(datos.get("textoJson", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@jsonProgBp.route("/api/validar", methods=["POST"])
def apiValidar():
    datos = leerDatos()
    return jsonify(logic.validarJson(datos.get("textoJson", "")))


@jsonProgBp.route("/api/minificar", methods=["POST"])
def apiMinificar():
    datos = leerDatos()
    try:
        return jsonify(logic.minificarJson(datos.get("textoJson", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@jsonProgBp.route("/api/beautify-xml", methods=["POST"])
def apiBeautifyXml():
    datos = leerDatos()
    try:
        return jsonify(logic.beautifyXml(datos.get("textoXml", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@jsonProgBp.route("/api/beautify-html", methods=["POST"])
def apiBeautifyHtml():
    datos = leerDatos()
    try:
        return jsonify(logic.beautifyHtml(datos.get("textoHtml", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@jsonProgBp.route("/api/beautify-css", methods=["POST"])
def apiBeautifyCss():
    datos = leerDatos()
    try:
        return jsonify(logic.beautifyCss(datos.get("textoCss", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@jsonProgBp.route("/api/beautify-js", methods=["POST"])
def apiBeautifyJs():
    datos = leerDatos()
    try:
        return jsonify(logic.beautifyJavascript(datos.get("textoJs", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@jsonProgBp.route("/api/ofuscar-js", methods=["POST"])
def apiOfuscarJs():
    datos = leerDatos()
    try:
        return jsonify(logic.ofuscarJavascript(datos.get("textoJs", ""), datos.get("tecnica", "charcode")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
