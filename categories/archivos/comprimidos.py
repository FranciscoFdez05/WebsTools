"""Inspeccion de archivos ZIP y TAR sin extraerlos.

Lista el contenido y avisa de lo que un descompresor ingenuo convertiria en un problema:
rutas que salen del directorio de destino (path traversal, "Zip Slip"), enlaces simbolicos,
bombas de descompresion, contenido cifrado y ejecutables o scripts escondidos, que es como
llega el malware por correo.

Nunca se escribe nada en disco ni se descomprime el contenido de las entradas ZIP: solo se
leen sus cabeceras. Un TAR comprimido si hay que descomprimirlo para recorrerlo, y por eso se
corta al llegar a un tope de bytes.
"""

import io
import posixpath
import stat
import tarfile
import zipfile

MAX_ENTRADAS_LISTADAS = 2_000
# ratio de compresion de una entrada a partir del cual se marca como sospechosa: un texto muy
# repetitivo comprime 10-20 veces; las bombas, miles
RATIO_SOSPECHOSO = 100
# tamano total descomprimido a partir del cual se avisa de posible bomba
BYTES_DESCOMPRIMIDOS_SOSPECHOSOS = 1024 ** 3
# recorrer un tar.gz obliga a descomprimirlo: se deja de leer al pasar este tope
MAX_BYTES_RECORRIDOS_TAR = 512 * 1024 ** 2
EXTENSIONES_PELIGROSAS = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "lnk", "msi", "msp", "dll", "cpl", "jar", "iso", "img", "vhd", "vhdx", "docm", "xlsm", "pptm",
    "one", "reg", "sh", "elf", "apk", "appx", "msix",
})
EXTENSIONES_COMPRIMIDAS = frozenset({"zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "tar", "cab", "zst"})


def _extension(nombre: str) -> str:
    base = posixpath.basename(nombre.rstrip("/"))
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def _rutaInsegura(nombre: str) -> bool:
    """La ruta saldria del directorio de destino al extraerla (absoluta, unidad o ``..``)."""
    normalizada = nombre.replace("\\", "/")
    if normalizada.startswith("/") or (len(normalizada) > 1 and normalizada[1] == ":"):
        return True
    return ".." in normalizada.split("/")


def _avisosDeNombre(nombre: str) -> list[str]:
    avisos = []
    if _rutaInsegura(nombre):
        avisos.append("ruta fuera del destino (path traversal)")
    extension = _extension(nombre)
    if extension in EXTENSIONES_PELIGROSAS:
        avisos.append(f"ejecutable o script (.{extension})")
    elif extension in EXTENSIONES_COMPRIMIDAS:
        avisos.append("archivo comprimido anidado")
    base = posixpath.basename(nombre.replace("\\", "/"))
    # "factura.pdf.exe" o "foto.jpg   .scr": la doble extension engana al ver solo el principio
    if base.count(".") >= 2 and extension in EXTENSIONES_PELIGROSAS:
        avisos.append("doble extension")
    return avisos


def _inspeccionarZip(datos: bytes) -> dict:
    try:
        archivo = zipfile.ZipFile(io.BytesIO(datos))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError) as error:
        raise ValueError(f"ZIP no valido: {error}")
    entradas = []
    vistos = set()
    totalComprimido = totalDescomprimido = 0
    resumen = {"rutasInseguras": 0, "enlacesSimbolicos": 0, "cifradas": 0, "ejecutables": 0, "duplicadas": 0, "ratioSospechoso": 0}
    with archivo:
        informacion = archivo.infolist()
        for entrada in informacion:
            totalComprimido += entrada.compress_size
            totalDescomprimido += entrada.file_size
            avisos = _avisosDeNombre(entrada.filename)
            modoUnix = entrada.external_attr >> 16
            if stat.S_ISLNK(modoUnix):
                avisos.append("enlace simbolico")
                resumen["enlacesSimbolicos"] += 1
            cifrada = bool(entrada.flag_bits & 0x1)
            if cifrada:
                resumen["cifradas"] += 1
            ratio = round(entrada.file_size / entrada.compress_size, 1) if entrada.compress_size else None
            if ratio and ratio >= RATIO_SOSPECHOSO:
                avisos.append(f"ratio de compresion {ratio}:1")
                resumen["ratioSospechoso"] += 1
            if entrada.filename in vistos:
                # dos entradas con el mismo nombre: cada herramienta extrae una distinta
                avisos.append("nombre duplicado")
                resumen["duplicadas"] += 1
            vistos.add(entrada.filename)
            resumen["rutasInseguras"] += _rutaInsegura(entrada.filename)
            resumen["ejecutables"] += _extension(entrada.filename) in EXTENSIONES_PELIGROSAS
            if len(entradas) < MAX_ENTRADAS_LISTADAS:
                entradas.append({
                    "nombre": entrada.filename,
                    "directorio": entrada.is_dir(),
                    "tamano": entrada.file_size,
                    "comprimido": entrada.compress_size,
                    "ratio": ratio,
                    "cifrada": cifrada,
                    "fecha": "%04d-%02d-%02d %02d:%02d:%02d" % entrada.date_time,
                    "avisos": avisos,
                })
    return {
        "formato": "ZIP",
        "totalEntradas": len(informacion),
        "tamanoTotalDescomprimido": totalDescomprimido,
        "tamanoTotalComprimido": totalComprimido,
        "comentario": archivo.comment.decode("utf-8", errors="replace") or None,
        **resumen,
        "entradas": entradas,
    }


def _tipoEntradaTar(miembro: tarfile.TarInfo) -> str:
    if miembro.issym():
        return "enlace simbolico"
    if miembro.islnk():
        return "enlace duro"
    if miembro.isdir():
        return "directorio"
    if miembro.isdev():
        return "dispositivo"
    return "archivo"


def _avisosMiembroTar(miembro: tarfile.TarInfo) -> list[str]:
    avisos = _avisosDeNombre(miembro.name)
    if miembro.issym() or miembro.islnk():
        destino = miembro.linkname
        # el destino de un enlace se resuelve desde su propio directorio
        resuelto = destino if destino.startswith("/") else posixpath.join(posixpath.dirname(miembro.name), destino)
        if _rutaInsegura(posixpath.normpath(resuelto)) or destino.startswith("/"):
            avisos.append(f"enlace que apunta fuera del destino ({destino})")
        else:
            avisos.append(f"enlace a {destino}")
    if miembro.isdev():
        avisos.append("archivo de dispositivo")
    if miembro.mode & (stat.S_ISUID | stat.S_ISGID):
        avisos.append("bit setuid/setgid")
    return avisos


def _inspeccionarTar(datos: bytes) -> dict:
    entradas = []
    total = 0
    totalDescomprimido = 0
    resumen = {"rutasInseguras": 0, "enlacesSimbolicos": 0, "ejecutables": 0, "setuid": 0}
    truncado = False
    try:
        # modo de flujo ("|"): lee de forma secuencial y deja saber cuanto lleva descomprimido
        with tarfile.open(fileobj=io.BytesIO(datos), mode="r|*") as archivo:
            for miembro in archivo:
                total += 1
                totalDescomprimido += miembro.size
                avisos = _avisosMiembroTar(miembro)
                resumen["rutasInseguras"] += _rutaInsegura(miembro.name)
                resumen["enlacesSimbolicos"] += miembro.issym() or miembro.islnk()
                resumen["ejecutables"] += _extension(miembro.name) in EXTENSIONES_PELIGROSAS
                resumen["setuid"] += bool(miembro.mode & (stat.S_ISUID | stat.S_ISGID))
                if len(entradas) < MAX_ENTRADAS_LISTADAS:
                    entradas.append({
                        "nombre": miembro.name,
                        "tipo": _tipoEntradaTar(miembro),
                        "tamano": miembro.size,
                        "permisos": stat.filemode(miembro.mode | stat.S_IFREG)[1:],
                        "propietario": f"{miembro.uname or miembro.uid}:{miembro.gname or miembro.gid}",
                        "avisos": avisos,
                    })
                if archivo.offset > MAX_BYTES_RECORRIDOS_TAR:
                    truncado = True
                    break
    except (tarfile.TarError, EOFError, OSError) as error:
        if not total:
            raise ValueError(f"TAR no valido: {error}")
        truncado = True
    return {
        "formato": "TAR",
        "totalEntradas": total,
        "tamanoTotalDescomprimido": totalDescomprimido,
        "recorridoIncompleto": truncado,
        **resumen,
        "entradas": entradas,
    }


def inspeccionarComprimido(datos: bytes) -> dict:
    """Lista el contenido de un ZIP o TAR (tambien .tar.gz, .tar.bz2 y .tar.xz) sin extraerlo.

    Args:
        datos: Bytes del archivo comprimido.

    Returns:
        Totales, recuento de cada tipo de riesgo, una valoracion global y las entradas con
        sus avisos (hasta MAX_ENTRADAS_LISTADAS).

    Raises:
        ValueError: Si esta vacio o no es ZIP ni TAR.
    """
    if not datos:
        raise ValueError("El archivo esta vacio")
    # los ZIP llevan el directorio central al final; PK\x03\x04 es la cabecera habitual
    if zipfile.is_zipfile(io.BytesIO(datos)):
        resultado = _inspeccionarZip(datos)
    else:
        resultado = _inspeccionarTar(datos)

    riesgos = []
    if resultado.get("rutasInseguras"):
        riesgos.append("Contiene rutas que escriben fuera del directorio de destino (Zip Slip)")
    if resultado.get("enlacesSimbolicos"):
        riesgos.append("Contiene enlaces: al extraer pueden apuntar a archivos del sistema")
    if resultado.get("ratioSospechoso") or resultado["tamanoTotalDescomprimido"] >= BYTES_DESCOMPRIMIDOS_SOSPECHOSOS:
        riesgos.append("Tamano descomprimido o ratio propios de una bomba de descompresion")
    if resultado.get("ejecutables"):
        riesgos.append("Incluye ejecutables o scripts: no los abras sin analizarlos")
    if resultado.get("cifradas"):
        riesgos.append("Hay entradas cifradas: los antivirus no pueden revisar su contenido")
    if resultado.get("setuid"):
        riesgos.append("Hay archivos con setuid/setgid")
    return {**resultado, "riesgos": riesgos, "seguro": not riesgos}
