import importlib
import re
import sys
from datetime import datetime

# registro central de categorias, usado por la pantalla principal y por los ajustes
# imagen: ilustracion propia de la categoria dentro de static/, la pinta la portada
CATEGORIAS = [
    {"slug": "archivos", "blueprint": "archivos", "nombre": "Analisis Archivos", "descripcion": "Hashes, metadatos, entropia y tipo real de archivo", "imagen": "img/categorias/archivos.svg"},
    {"slug": "criptografia", "blueprint": "criptografia", "nombre": "Criptografia", "descripcion": "Claves RSA/AES, cifrado, JWT, certificados", "imagen": "img/categorias/criptografia.svg"},
    {"slug": "osint", "blueprint": "osint", "nombre": "OSINT", "descripcion": "WHOIS, DNS, geolocalizacion, subdominios", "imagen": "img/categorias/osint.svg"},
    {"slug": "redes", "blueprint": "redes", "nombre": "Redes", "descripcion": "Subredes, CIDR, validacion IP, direcciones MAC", "imagen": "img/categorias/redes.svg"},
    {"slug": "utilidades", "blueprint": "utilidades", "nombre": "Utilidades", "descripcion": "Conversores, generadores y herramientas varias", "imagen": "img/categorias/utilidades.svg"},
    {"slug": "descargas", "blueprint": "descargas", "nombre": "Descargas", "descripcion": "Video y audio, stream para VLC, archivos y paginas web", "imagen": "img/categorias/descargas.svg"},
    {"slug": "texto", "blueprint": "texto", "nombre": "Texto", "descripcion": "Codificacion, generadores y comparador de texto", "imagen": "img/categorias/texto.svg"},
    {"slug": "json-prog", "blueprint": "json_prog", "nombre": "JSON y Programacion", "descripcion": "Formateo y validacion de JSON, XML, HTML, CSS, JS", "imagen": "img/categorias/json-prog.svg"},
]


def _modulo(categoria, sufijo):
    return importlib.import_module(f"categories.{categoria['blueprint']}.{sufijo}")


def _modulosDeCategoria(categoria):
    """Sufijos de los modulos ya importados de una categoria, en el orden en que hay que recargarlos.

    logic va primero y routes el ultimo porque el TOOLS de routes se construye con constantes de
    los demas; entre medias, cualquier otro modulo de logica que tenga la categoria (osint/recon).
    """
    prefijo = f"categories.{categoria['blueprint']}."
    otros = sorted(nombre[len(prefijo):] for nombre in sys.modules if nombre.startswith(prefijo) and "." not in nombre[len(prefijo):])
    return ["logic"] + [sufijo for sufijo in otros if sufijo not in ("logic", "routes")] + ["routes"]


def obtenerCatalogo():
    """Herramientas registradas ahora mismo por categoria, leyendo el TOOLS de cada modulo."""
    catalogo = []
    for categoria in CATEGORIAS:
        tools = getattr(_modulo(categoria, "routes"), "TOOLS", {})
        catalogo.append({
            "slug": categoria["slug"],
            "nombre": categoria["nombre"],
            "herramientas": len(tools),
            "slugs": sorted(tools),
        })
    return catalogo


def nombreCategoria(slug):
    """Nombre legible de una categoria a partir de su slug, para cabeceras y enlaces."""
    for categoria in CATEGORIAS:
        if categoria["slug"] == slug:
            return categoria["nombre"]
    return slug


def obtenerHerramientas():
    """Todas las herramientas de todas las categorias en una lista plana.

    La usa el buscador de la pantalla principal, que necesita nombre, descripcion y a que
    categoria pertenece cada herramienta para poder filtrarlas y enlazarlas.
    """
    herramientas = []
    for categoria in CATEGORIAS:
        tools = getattr(_modulo(categoria, "routes"), "TOOLS", {})
        for slug, tool in sorted(tools.items(), key=lambda par: par[1]["nombre"].lower()):
            herramientas.append({
                "slug": slug,
                "nombre": tool["nombre"],
                "descripcion": tool["descripcion"],
                # opcionales: la tarjeta cae a la descripcion corta y a un icono generico si faltan
                "detalle": tool.get("detalle", ""),
                "casosUso": tool.get("casosUso", []),
                "icono": tool.get("icono", ""),
                "categoriaSlug": categoria["slug"],
                "categoriaNombre": categoria["nombre"],
                "blueprint": categoria["blueprint"],
            })
    return herramientas


def recargarHerramientas():
    """Relee desde disco el TOOLS de cada categoria sin reiniciar el servidor.

    importlib.reload reutiliza el diccionario de globales del modulo, asi que las vistas
    que Flask ya tiene registradas ven el TOOLS nuevo: editar nombres, descripciones o
    campos de una herramienta se refleja al instante. Anadir una herramienta con una ruta
    API nueva si exige reiniciar, porque Flask no admite registrar vistas despues de arrancar.
    """
    anterior = {entrada["slug"]: set(entrada["slugs"]) for entrada in obtenerCatalogo()}
    errores = []

    for categoria in CATEGORIAS:
        for sufijo in _modulosDeCategoria(categoria):
            try:
                importlib.reload(_modulo(categoria, sufijo))
            except Exception as error:
                # recargar modulos ejecuta codigo arbitrario del disco: se informa del fallo
                # y se sigue con el resto de categorias en vez de tumbar la peticion
                errores.append({
                    "categoria": categoria["slug"],
                    "modulo": sufijo,
                    "error": f"{type(error).__name__}: {error}",
                })
                break

    catalogo = obtenerCatalogo()
    for entrada in catalogo:
        previas = anterior.get(entrada["slug"], set())
        actuales = set(entrada["slugs"])
        entrada["nuevas"] = sorted(actuales - previas)
        entrada["eliminadas"] = sorted(previas - actuales)

    return {
        "actualizado": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "totalHerramientas": sum(entrada["herramientas"] for entrada in catalogo),
        "categorias": catalogo,
        "errores": errores,
    }


# pista entre parentesis al final de una etiqueta: "CIDR (ej. 192.168.1.0/24)", "Longitud (4-128)"
_PISTA_ETIQUETA = re.compile(r"^(?P<etiqueta>.+?)\s*\((?P<pista>[^()]+)\)\s*$")
_MARCA_EJEMPLO = re.compile(r"^(ej\.|ej:|ejemplo:?)\s*", re.IGNORECASE)


def normalizarCampos(campos):
    """Completa los campos de una herramienta con lo que necesita el formulario.

    Cada herramienta declara lo minimo (nombre, tipo, etiqueta) y suele meter la pista dentro
    de la propia etiqueta. Aqui se separa: los ejemplos pasan a placeholder y el resto a texto
    de ayuda bajo el campo, para que la etiqueta quede corta y legible. Una herramienta de un
    solo campo lo marca obligatorio, igual que cualquier campo de archivo; los demas pueden
    declararlo con "requerido": True. Lo que declara la herramienta manda sobre lo deducido.
    """
    normalizados = []
    for campo in campos:
        normalizado = dict(campo)
        etiqueta = normalizado.get("etiqueta", normalizado["nombre"])

        coincidencia = _PISTA_ETIQUETA.match(etiqueta)
        if coincidencia:
            pista = coincidencia.group("pista").strip()
            if _MARCA_EJEMPLO.match(pista):
                normalizado.setdefault("placeholder", _MARCA_EJEMPLO.sub("", pista))
            else:
                normalizado.setdefault("ayuda", pista)
            etiqueta = coincidencia.group("etiqueta").strip()

        normalizado["etiqueta"] = etiqueta
        # un archivo siempre hace falta (las rutas responden "Falta el archivo" si no llega) y
        # una herramienta de un solo campo no puede ejecutarse vacia
        normalizado.setdefault("requerido", len(campos) == 1 or normalizado.get("tipo") == "file")
        normalizados.append(normalizado)
    return normalizados
