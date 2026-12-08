"""Mide el tiempo de las herramientas locales con entradas normales y grandes (test client de Flask).

Uso: python perf/medirHerramientas.py [grupo ...]   grupos: texto json cripto redes archivos util osint
Con PYTHONPATH apuntando a la raiz del proyecto. No usa red.
"""
import ctypes
import io
import json
import os
import random
import sqlite3
import statistics
import sys
import tempfile
import time
import zlib

from ctypes import wintypes

from app import app, limiter
from config import Config

limiter.enabled = False
cliente = app.test_client()
random.seed(1234)


def picoMemoriaMb():
    """Pico de working set del proceso (Windows), en MB."""
    class Contadores(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
    c = Contadores()
    c.cb = ctypes.sizeof(c)
    ctypes.windll.kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Contadores), wintypes.DWORD]
    ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb)
    return c.PeakWorkingSetSize / 1048576


def pct(valores, p):
    o = sorted(valores)
    return o[min(len(o) - 1, int(len(o) * p))]


def medir(nombre, peticion, reps=5, calentar=1):
    """peticion() -> respuesta del test client. Devuelve y imprime mediana, p95, max."""
    for _ in range(calentar):
        peticion()
    tiempos = []
    for _ in range(reps):
        t = time.perf_counter()
        r = peticion()
        tiempos.append((time.perf_counter() - t) * 1000)
    n = len(r.data)
    print(f"{nombre};{r.status_code};resp={n};reps={reps};p50={statistics.median(tiempos):.2f}ms;p95={pct(tiempos, .95):.2f}ms;max={max(tiempos):.2f}ms", flush=True)
    return statistics.median(tiempos), r


def post(url, **datos):
    return lambda: cliente.post(url, json=datos)


def archivo(url, campos, **form):
    def f():
        d = dict(form)
        for k, (b, n) in campos.items():
            d[k] = (io.BytesIO(b), n)
        return cliente.post(url, data=d, content_type="multipart/form-data")
    return f


def textoAleatorio(n):
    palabras = ["alfa", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota", "kappa"]
    partes, total = [], 0
    while total < n:
        linea = " ".join(random.choice(palabras) for _ in range(random.randint(5, 15)))
        partes.append(linea)
        total += len(linea) + 1
    return "\n".join(partes)[:n]


def grupoTexto():
    print("## texto")
    for fmt in ("base64", "url", "html", "hex", "binario", "ascii"):
        medir(f"texto/codificar/{fmt}/1KB", post("/texto/api/codificar", texto=textoAleatorio(1000), formato=fmt), 7)
        medir(f"texto/codificar/{fmt}/1M", post("/texto/api/codificar", texto=textoAleatorio(1_000_000), formato=fmt), 5)
    for fmt in ("base64", "url", "html", "hex", "binario", "ascii"):
        t = textoAleatorio(100_000)
        cod = cliente.post("/texto/api/codificar", json={"texto": t, "formato": fmt}).get_json()["resultado"][:1_000_000]
        medir(f"texto/decodificar/{fmt}/{len(cod)//1000}K", post("/texto/api/decodificar", texto=cod, formato=fmt), 5)
    # limite de entrada: 2M caracteres debe rechazarse
    medir("texto/codificar/2M(sobre el limite)", post("/texto/api/codificar", texto="a" * 2_000_000, formato="base64"), 3)
    medir("texto/codificar/payload 6MB json", post("/texto/api/codificar", texto="a" * 1000, formato="base64", relleno=None, x="a" * 900_000), 3)
    import base64
    tok = lambda n: ".".join([base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("="), base64.urlsafe_b64encode(json.dumps({"d": "x" * n}).encode()).decode().rstrip("="), "sig"])
    medir("texto/jwt-decoder/1KB", post("/texto/api/jwt-decoder", token=tok(500)), 7)
    medir("texto/jwt-decoder/~1M", post("/texto/api/jwt-decoder", token=tok(700_000)), 5)
    medir("texto/generar-uuid", post("/texto/api/generar-uuid", version="4"), 7)
    medir("texto/generar-contrasena/128", post("/texto/api/generar-contrasena", longitud=128, incluirSimbolos="si"), 7)
    medir("texto/generar-passphrase/12", post("/texto/api/generar-passphrase", numPalabras=12), 7)
    medir("texto/comprobar-fortaleza/normal", post("/texto/api/comprobar-fortaleza", contrasena="Tr0ub4dor&3 correcto"), 7)
    medir("texto/comprobar-fortaleza/aaaa*100", post("/texto/api/comprobar-fortaleza", contrasena="a" * 100), 5)
    medir("texto/comprobar-fortaleza/1M(trunca a 100)", post("/texto/api/comprobar-fortaleza", contrasena="password123" * 90000), 5)
    medir("texto/comprobar-fortaleza/palabras100", post("/texto/api/comprobar-fortaleza", contrasena=("correcthorse" * 9)[:100]), 5)
    # comparador: escalado
    base = textoAleatorio(1_000_000)
    for n in (1_000, 10_000, 100_000, 300_000, 1_000_000):
        a = base[:n]
        lineas = a.split("\n")
        b = "\n".join(l if i % 50 else l + " X" for i, l in enumerate(lineas))
        t0 = time.perf_counter()
        medir(f"texto/comparar-textos/{n//1000}K(similares)", post("/texto/api/comparar-textos", textoA=a, textoB=b), 3 if n <= 100_000 else 1, 0)
        if time.perf_counter() - t0 > 20:
            print("   (se detiene el escalado: >20 s)")
            break
    a, b = textoAleatorio(100_000), textoAleatorio(100_000)
    medir("texto/comparar-textos/100K(distintos)", post("/texto/api/comparar-textos", textoA=a, textoB=b), 1, 0)


def grupoJson():
    print("## json_prog")
    ancho = json.dumps({"k%d" % i: [i, i * 2, "valor%d" % i] for i in range(25_000)})[:1_000_000]
    ancho = json.dumps([{"id": i, "nombre": "item%d" % i, "tags": ["a", "b"]} for i in range(12_000)])
    print(f"# json ancho {len(ancho)} chars")
    for ruta in ("formatear", "validar", "minificar"):
        medir(f"json/{ruta}/1KB", post(f"/json-prog/api/{ruta}", textoJson='{"a":[1,2,3]}'), 7)
        medir(f"json/{ruta}/{len(ancho)//1000}K ancho", post(f"/json-prog/api/{ruta}", textoJson=ancho), 5)
    for prof in (100, 900, 5000, 100_000):
        prof_json = "[" * prof + "]" * prof
        for ruta in ("formatear", "validar", "minificar"):
            medir(f"json/{ruta}/profundo {prof}", post(f"/json-prog/api/{ruta}", textoJson=prof_json), 3, 0)
    xmlAncho = "<r>" + "".join(f"<i id='{i}'><n>x{i}</n></i>" for i in range(20_000)) + "</r>"
    medir("xml/beautify/1KB", post("/json-prog/api/beautify-xml", textoXml="<a><b>1</b></a>"), 7)
    medir(f"xml/beautify/{len(xmlAncho)//1000}K ancho", post("/json-prog/api/beautify-xml", textoXml=xmlAncho), 3, 0)
    for prof in (200, 2000, 50_000):
        medir(f"xml/beautify/profundo {prof}", post("/json-prog/api/beautify-xml", textoXml="<a>" * prof + "</a>" * prof), 3, 0)
    htmlAncho = "<html><body>" + "".join(f"<div class='c{i}'><p>texto {i}</p></div>" for i in range(20_000)) + "</body></html>"
    medir("html/beautify/1KB", post("/json-prog/api/beautify-html", textoHtml="<div><p>hola</p></div>"), 7)
    medir(f"html/beautify/{len(htmlAncho)//1000}K ancho", post("/json-prog/api/beautify-html", textoHtml=htmlAncho), 3, 0)
    for prof in (200, 2000, 20_000):
        medir(f"html/beautify/profundo {prof}", post("/json-prog/api/beautify-html", textoHtml="<div>" * prof + "</div>" * prof), 3, 0)
    css = "".join(f".c{i} {{ color: red; margin: {i}px; }}\n" for i in range(25_000))
    medir("css/beautify/1KB", post("/json-prog/api/beautify-css", textoCss=".a{color:red}"), 7)
    medir(f"css/beautify/{len(css)//1000}K", post("/json-prog/api/beautify-css", textoCss=css), 3, 0)
    js = "".join(f"function f{i}(a,b){{var x=a+b*{i};if(x>3){{return x}}return [1,2,3].map(function(y){{return y*x}})}}\n" for i in range(9_000))
    medir("js/beautify/1KB", post("/json-prog/api/beautify-js", textoJs="function f(){return 1}"), 7)
    medir(f"js/beautify/{len(js)//1000}K", post("/json-prog/api/beautify-js", textoJs=js), 3, 0)
    for t in ("charcode", "base64", "hexadecimal"):
        medir(f"js/ofuscar/{t}/1KB", post("/json-prog/api/ofuscar-js", textoJs="alert(1);" * 100, tecnica=t), 7)
        medir(f"js/ofuscar/{t}/1M", post("/json-prog/api/ofuscar-js", textoJs="alert(1);" * 111_000, tecnica=t), 5)


def grupoCripto():
    print("## criptografia")
    for tam in (2048, 3072, 4096):
        medir(f"cripto/generar-rsa/{tam}", post("/criptografia/api/generar-rsa", tamano=tam), 5 if tam < 4096 else 5, 1)
    medir("cripto/generar-aes/256", post("/criptografia/api/generar-aes", tamano=256), 7)
    clave = cliente.post("/criptografia/api/generar-aes", json={"tamano": 256}).get_json()["claveBase64"]
    medir("cripto/aes-cifrar/1KB", post("/criptografia/api/aes-cifrar", texto="x" * 1000, claveBase64=clave), 7)
    medir("cripto/aes-cifrar/1M", post("/criptografia/api/aes-cifrar", texto="x" * 1_000_000, claveBase64=clave), 5)
    r = cliente.post("/criptografia/api/aes-cifrar", json={"texto": "x" * 700_000, "claveBase64": clave}).get_json()
    medir("cripto/aes-descifrar/~700K", post("/criptografia/api/aes-descifrar", claveBase64=clave, nonceBase64=r["nonceBase64"], textoCifradoBase64=r["textoCifradoBase64"]), 5)
    rsa = cliente.post("/criptografia/api/generar-rsa", json={"tamano": 2048}).get_json()
    medir("cripto/rsa-cifrar/100B", post("/criptografia/api/rsa-cifrar", texto="x" * 100, clavePublicaPem=rsa["clavePublica"]), 7)
    c = cliente.post("/criptografia/api/rsa-cifrar", json={"texto": "x" * 100, "clavePublicaPem": rsa["clavePublica"]}).get_json()["textoCifradoBase64"]
    medir("cripto/rsa-descifrar/2048", post("/criptografia/api/rsa-descifrar", textoCifradoBase64=c, clavePrivadaPem=rsa["clavePrivada"]), 7)
    for alg in ("sha256", "sha512"):
        medir(f"cripto/hmac/{alg}/1M", post("/criptografia/api/generar-hmac", texto="x" * 1_000_000, claveSecreta="k", algoritmo=alg), 5)
    import base64, hmac, hashlib
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    cab, cue = b64(b'{"alg":"HS256","typ":"JWT"}'), b64(json.dumps({"d": "x" * 700_000}).encode())
    firma = b64(hmac.new(b"secreto", f"{cab}.{cue}".encode(), hashlib.sha256).digest())
    medir("cripto/jwt-inspector/~1M", post("/criptografia/api/jwt-inspector", token=f"{cab}.{cue}.{firma}", secretoOClavePublica="secreto"), 5)
    for tam in (2048, 3072, 4096):
        medir(f"cripto/generar-certificado/{tam}", post("/criptografia/api/generar-certificado", nombreComun="ejemplo.local", diasValidez=365, tamanoClave=tam), 5)
    for pal, cant, pas in ((12, 1, ""), (24, 1, ""), (24, 10, ""), (24, 10, "p" * 100)):
        medir(f"cripto/bip39/{pal}pal x{cant} pass={len(pas)}", post("/criptografia/api/generar-bip39", numeroPalabras=pal, cantidad=cant, idioma="espanol", passphrase=pas), 5)
    medir("cripto/leer-puntos-bip39/12pal", post("/criptografia/api/leer-puntos-bip39", numeros="1 2 3 4 5 6 7 8 9 10 11 12", idioma="espanol"), 7)
    medir("cripto/leer-puntos-bip39/1M chars", post("/criptografia/api/leer-puntos-bip39", numeros="1 " * 500_000, idioma="espanol"), 5)
    medir("cripto/bip39-palabras/espanol (GET)", lambda: cliente.get("/criptografia/bip39-palabras/espanol"), 7)
    r = cliente.get("/criptografia/bip39-palabras/espanol")
    print("# bip39-palabras headers:", {k: v for k, v in r.headers.items() if k.lower() in ("cache-control", "etag", "content-length")})


def grupoRedes():
    print("## redes")
    medir("redes/cidr/192.168.1.0/24", post("/redes/api/cidr", cidr="192.168.1.0/24"), 7)
    medir("redes/subredes/10.0.0.0/8", post("/redes/api/subredes", cidr="10.0.0.0/8"), 7)
    medir("redes/subredes/::/0", post("/redes/api/subredes", cidr="::/0"), 7)
    medir("redes/wildcard/::/0", post("/redes/api/wildcard", cidr="::/0"), 7)
    medir("redes/validar-ip/1M chars", post("/redes/api/validar-ip", ip="1" * 1_000_000), 5)
    medir("redes/ip-decimal/1M digitos", post("/redes/api/ip-decimal", decimal="9" * 1_000_000), 5)
    medir("redes/cidr/1M chars", post("/redes/api/cidr", cidr="1" * 1_000_000), 5)
    medir("redes/mac-aleatoria", lambda: cliente.post("/redes/api/mac-aleatoria"), 7)
    medir("redes/ipv4-ipv6", post("/redes/api/ipv4-ipv6", ipv4="1.2.3.4"), 7)


def crearImagen(megapixeles, formato="PNG", ruido=False):
    from PIL import Image
    lado = int((megapixeles * 1_000_000) ** 0.5)
    if ruido:
        img = Image.frombytes("RGB", (lado, lado), os.urandom(lado * lado * 3))
    else:
        img = Image.new("RGB", (lado, lado), (120, 130, 140))
    b = io.BytesIO()
    img.save(b, format=formato)
    return b.getvalue()


def grupoArchivos():
    print("## archivos")
    for mb in (1, 10, 32):
        datos = os.urandom(mb * 1024 * 1024 - 1024)
        for ruta in ("generar-hashes", "calcular-entropia", "extraer-strings", "detectar-tipo"):
            medir(f"archivos/{ruta}/{mb}MB aleatorio", archivo(f"/archivos/api/{ruta}", {"archivo": (datos, "x.bin")}), 3 if mb > 1 else 5)
        medir(f"archivos/verificar-hash/{mb}MB", archivo("/archivos/api/verificar-hash", {"archivo": (datos, "x.bin")}, hashEsperado="00", algoritmo="sha256"), 3)
    # texto imprimible grande con longitud minima 1 (muchas coincidencias)
    alterno = (b"a\x00" * (4 * 1024 * 1024))
    medir("archivos/extraer-strings/8MB alterno min=1", archivo("/archivos/api/extraer-strings", {"archivo": (alterno, "x.bin")}, longitudMinima="1"), 3)
    texto = textoAleatorio(8 * 1024 * 1024).encode()
    medir("archivos/extraer-strings/8MB texto min=4", archivo("/archivos/api/extraer-strings", {"archivo": (texto, "x.txt")}), 3)
    medir("archivos/calcular-entropia/32MB ceros", archivo("/archivos/api/calcular-entropia", {"archivo": (b"\x00" * (32 * 1024 * 1024 - 1024), "x.bin")}), 3)
    # visor-bd
    for filas, nombre in ((1_000, "1k filas"), (500_000, "500k filas")):
        ruta = os.path.join(tempfile.gettempdir(), f"perf_{filas}.sqlite")
        if os.path.exists(ruta):
            os.unlink(ruta)
        con = sqlite3.connect(ruta)
        con.execute("create table t(id integer primary key, a text, b blob, c real)")
        con.executemany("insert into t(a,b,c) values (?,?,?)", ((f"texto {i}" * 5, os.urandom(32), i * 1.5) for i in range(filas)))
        con.execute("create view v as select * from t")
        con.commit(); con.close()
        bd = open(ruta, "rb").read()
        print(f"# bd {nombre}: {len(bd)/1048576:.1f} MB")
        medir(f"archivos/visor-bd/{nombre}/resumen", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}), 5)
        medir(f"archivos/visor-bd/{nombre}/tabla t", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}, tabla="t"), 5)
        medir(f"archivos/visor-bd/{nombre}/offset muy alto", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}, tabla="t", desplazamiento=str(filas - 10)), 5)
        os.unlink(ruta)
    # BD con muchas tablas
    ruta = os.path.join(tempfile.gettempdir(), "perf_tablas.sqlite")
    if os.path.exists(ruta):
        os.unlink(ruta)
    con = sqlite3.connect(ruta)
    for i in range(3000):
        con.execute(f"create table t{i}(a,b,c)")
    con.commit(); con.close()
    bd = open(ruta, "rb").read()
    medir(f"archivos/visor-bd/3000 tablas ({len(bd)//1024}KB)", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}), 5)
    os.unlink(ruta)
    # firma PE
    medir("archivos/analizar-firma/32MB MZ+ruido", archivo("/archivos/api/analizar-firma", {"archivo": (b"MZ" + os.urandom(32 * 1024 * 1024 - 2048), "x.exe")}), 3)
    # decodificar imagen (parte medible de ver/eliminar/editar metadatos; exiftool no esta)
    from PIL import Image
    for mp in (2, 12, 39):
        png = crearImagen(mp, "PNG", ruido=True)
        t = time.perf_counter()
        im = Image.open(io.BytesIO(png)); im.load()
        print(f"# decodificar PNG ruido {mp}MP ({len(png)/1048576:.1f} MB): {(time.perf_counter()-t)*1000:.0f} ms (parte previa a exiftool en ver/eliminar/editar-metadatos)")
    # esteganografia
    for mp, secretoMb in ((2, 0.2), (12, 1), (12, 3), (39, 5)):
        portadora = crearImagen(mp, "PNG", ruido=True)
        secreto = os.urandom(int(secretoMb * 1024 * 1024))
        medir(f"archivos/ocultar/{mp}MP + {secretoMb}MB aleatorio", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.png"), "archivo": (secreto, "s.bin")}), 3, 0)
        r = archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.png"), "archivo": (secreto, "s.bin")})()
        if r.status_code == 200:
            medir(f"archivos/extraer/{mp}MP + {secretoMb}MB", archivo("/archivos/api/extraer-de-imagen", {"imagen": (r.data, "o.png")}), 3, 0)
    portadora = crearImagen(12, "PNG", ruido=True)
    medir("archivos/ocultar/12MP + 1MB texto compresible + contrasena", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.png"), "archivo": (b"hola mundo " * 90000, "s.txt")}, contrasena="clave"), 3, 0)
    medir("archivos/ocultar/12MP texto corto sin contrasena", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.png")}, texto="mensaje secreto"), 3, 0)
    # limite de subida
    medir("archivos/generar-hashes/33MB (sobre limite)", archivo("/archivos/api/generar-hashes", {"archivo": (b"\x00" * (33 * 1024 * 1024), "x.bin")}), 1, 0)


def grupoUtil():
    print("## utilidades")
    medir("util/timestamp-fecha", post("/utilidades/api/timestamp-fecha", timestampUnix="1700000000"), 7)
    medir("util/unix-time", post("/utilidades/api/unix-time", valor="1700000000", unidad="segundos"), 7)
    medir("util/conversor-unidades", post("/utilidades/api/conversor-unidades", categoria="longitud", valor="10", unidadOrigen="metros", unidadDestino="kilometros"), 7)
    medir("util/clave-api/128", post("/utilidades/api/generador-clave-api", longitudBytes=128, formato="base64"), 7)
    for n in (100, 2000, 2900, 3500, 100_000, 1_000_000):
        medir(f"util/qr-generator/{n}chars", post("/utilidades/api/qr-generator", texto="A" * n), 3 if n < 100_000 else 1, 0 if n >= 100_000 else 1)
    qr = cliente.post("/utilidades/api/qr-generator", json={"texto": "https://example.com"}).data
    try:
        medir("util/qr-reader/png pequeno", archivo("/utilidades/api/qr-reader", {"archivo": (qr, "q.png")}), 5)
    except Exception as e:
        print("util/qr-reader: NO MEDIBLE", type(e).__name__, str(e)[:100])
    medir("util/lorem-ipsum/20x20", post("/utilidades/api/lorem-ipsum", numParrafos=20, numFrasesPorParrafo=20), 7)
    medir("util/nombres-aleatorios/50", post("/utilidades/api/nombres-aleatorios", cantidad=50, genero="aleatorio"), 7)
    medir("util/generador-user-agent", post("/utilidades/api/generador-user-agent", navegador="aleatorio"), 7)
    # microbenchmark de _esIpBloqueada (se llama en cada resolucion de host)
    from categories.utilidades import logic
    import ipaddress
    ip = ipaddress.ip_address("93.184.216.34")
    t = time.perf_counter()
    for _ in range(2000):
        logic._esIpBloqueada(ip)
    print(f"util/_esIpBloqueada: {(time.perf_counter()-t)/2000*1e6:.1f} us por llamada (reconstruye ip_network de cada rango)")


def grupoOsint():
    print("## osint (solo partes locales)")
    from categories.osint import recon
    import types
    # extraerDatosPagina con un HTML descargado simulado (sin red)
    def falso(cuerpo):
        r = types.SimpleNamespace(url="https://example.com/", charset_encoding="utf-8", status_code=200, headers={"content-type": "text/html"})
        return lambda url, *a, **k: (r, cuerpo)
    original = recon._descargar
    try:
        paginaNormal = ("<html><body>" + "".join(f"<a href='/p{i}'>l{i}</a> contacto{i}@ej.com <script src='https://cdn{i%5}.x.com/a.js'></script>" for i in range(2000)) + "</body></html>").encode()
        recon._descargar = falso(paginaNormal)
        t = time.perf_counter(); recon.extraerDatosPagina("example.com"); print(f"osint/extraer-datos-web/pagina normal {len(paginaNormal)//1024}KB: {(time.perf_counter()-t)*1000:.1f} ms")
        for tam in (30_000, 100_000, 300_000, 1_000_000):
            cuerpo = b"<html><body><p>" + b"a" * tam + b"</p></body></html>"
            recon._descargar = falso(cuerpo)
            t = time.perf_counter(); recon.extraerDatosPagina("example.com"); dt = (time.perf_counter() - t) * 1000
            print(f"osint/extraer-datos-web/run de {tam} chars alfanumericos sin '@': {dt:.0f} ms", flush=True)
            if dt > 20000:
                print("   (se detiene: >20 s)"); break
        grande = b"<html><body>" + b"<div><a href='/x'>t</a></div>" * 100_000
        recon._descargar = falso(grande[:3 * 1024 * 1024])
        t = time.perf_counter(); recon.extraerDatosPagina("example.com"); print(f"osint/extraer-datos-web/HTML 3MB (tope de descarga): {(time.perf_counter()-t)*1000:.0f} ms")
        # robots 3MB
        robots = ("User-agent: *\n" + "Disallow: /ruta/%d\n" * 1) % 1
        robots = ("User-agent: *\n" + "".join(f"Disallow: /ruta/{i}\n" for i in range(120_000)))[:3 * 1024 * 1024]
        t = time.perf_counter(); recon.parsearRobots(robots); print(f"osint/robots/parsearRobots {len(robots)//1024}KB: {(time.perf_counter()-t)*1000:.0f} ms")
        sitemap = ("<?xml version='1.0'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>" + "".join(f"<url><loc>https://e.com/{i}</loc></url>" for i in range(250_000)) + "</urlset>").encode()[:9_900_000]
        sitemap = sitemap[:sitemap.rfind(b"</url>") + 6] + b"</urlset>"
        r = types.SimpleNamespace(status_code=200)
        recon._descargar = lambda url, *a, **k: (r, sitemap)
        leidos, urls, pend = [], [], []
        t = time.perf_counter(); recon._leerSitemap("https://e.com/sitemap.xml", leidos, urls, pend); print(f"osint/sitemap/ {len(sitemap)/1048576:.1f}MB, {len(urls)} urls: {(time.perf_counter()-t)*1000:.0f} ms")
    finally:
        recon._descargar = original
    t = time.perf_counter(); recon._cargarModulosHolehe(); print(f"osint/comprobar-email/primera llamada: carga de modulos holehe {(time.perf_counter()-t)*1000:.0f} ms (una vez por proceso)")
    t = time.perf_counter()
    with open(recon.RUTA_SITIOS_SHERLOCK, encoding="utf-8") as f:
        sitios = json.load(f)
    print(f"osint/buscar-usuario/lectura de copia local sherlock: {(time.perf_counter()-t)*1000:.1f} ms ({len(sitios)} sitios, {os.path.getsize(recon.RUTA_SITIOS_SHERLOCK)//1024} KB)")
    medir("osint/parsearPuertos 1024", lambda: types.SimpleNamespace(status_code=200, data=b"", _=recon.parsearPuertos("1-1024")), 7)
    medir("osint/geolocalizacion IP invalida (sin red)", post("/osint/api/geolocalizacion", ip="no-es-ip"), 7)


def grupoAjustes():
    print("## ajustes / actualizacion")
    import actualizador, version_remota
    from datetime import datetime
    for i in range(3):
        t = time.perf_counter(); actualizador.estadoRepositorio(); print(f"actualizador.estadoRepositorio() (3 subprocesos git, en cada /api/ajustes/version): {(time.perf_counter()-t)*1000:.0f} ms")
    ruta = version_remota.Path(tempfile.gettempdir()) / "perf_version.json"
    consultor = version_remota.ConsultorVersionRemota(descargar=lambda u, m: 'VERSION = "9.9.9"', rutaCache=ruta)
    consultor.consultar()
    ts = []
    for _ in range(20):
        t = time.perf_counter(); consultor.consultar(); ts.append((time.perf_counter() - t) * 1000)
    print(f"version_remota.consultar() con cache vigente: p50={statistics.median(ts):.2f} ms")
    ruta.unlink()
    ts = []
    orig = version_remota.consultorPorDefecto
    actualizador.version_remota.consultorPorDefecto = version_remota.ConsultorVersionRemota(descargar=lambda u, m: 'VERSION = "%s"' % version_remota.VERSION, rutaCache=version_remota.Path(tempfile.gettempdir()) / "perf_version2.json")
    medir("GET /api/ajustes/version (cache vigente, red simulada)", lambda: cliente.get("/api/ajustes/version"), 7)
    actualizador.version_remota.consultorPorDefecto = orig
    medir("GET /api/ajustes/actualizacion-estado", lambda: cliente.get("/api/ajustes/actualizacion-estado"), 7)
    medir("GET /static/css/style.css", lambda: cliente.get("/static/css/style.css"), 7)
    r = cliente.get("/static/css/style.css")
    print("# cabeceras estatico:", {k: v for k, v in r.headers.items() if k.lower() in ("cache-control", "etag", "last-modified", "content-encoding", "content-length", "expires")})
    r2 = cliente.get("/static/css/style.css", headers={"If-None-Match": r.headers.get("ETag")})
    print("# revalidacion con ETag ->", r2.status_code)
    r = cliente.get("/")
    print("# cabeceras HTML /:", {k: v for k, v in r.headers.items() if k.lower() in ("cache-control", "etag", "content-encoding", "content-length", "vary")})


GRUPOS = {"texto": grupoTexto, "json": grupoJson, "cripto": grupoCripto, "redes": grupoRedes,
          "archivos": grupoArchivos, "util": grupoUtil, "osint": grupoOsint, "ajustes": grupoAjustes}

if __name__ == "__main__":
    seleccion = sys.argv[1:] or list(GRUPOS)
    for g in seleccion:
        GRUPOS[g]()
    print(f"# pico de memoria del proceso: {picoMemoriaMb():.0f} MB")
