"""Casos de archivos que necesitan entradas dentro del limite de subida de 32 MB."""
import io, os, random, sqlite3, sys, tempfile, time
sys.path.insert(0, "perf")
from medirHerramientas import archivo, medir, picoMemoriaMb  # noqa: E402
from PIL import Image


def jpegFoto(mp, calidad=92):
    lado = int((mp * 1_000_000) ** 0.5)
    base = Image.effect_noise((lado // 8, lado // 8), 60).convert("RGB").resize((lado, lado), Image.BILINEAR)
    b = io.BytesIO()
    base.save(b, format="JPEG", quality=calidad)
    return b.getvalue()


for mp, secretoMb in ((2, 0.2), (12, 1), (12, 3), (24, 5)):
    portadora = jpegFoto(mp)
    secreto = os.urandom(int(secretoMb * 1024 * 1024))
    print(f"# portadora {mp}MP JPEG {len(portadora)/1048576:.1f} MB, secreto {secretoMb} MB")
    medir(f"archivos/ocultar/{mp}MP + {secretoMb}MB aleatorio", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.jpg"), "archivo": (secreto, "s.bin")}), 3, 1)
    r = archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.jpg"), "archivo": (secreto, "s.bin")})()
    print(f"#   PNG resultante {len(r.data)/1048576:.1f} MB status {r.status_code}")
    if r.status_code == 200 and len(r.data) < 32 * 1048576:
        medir(f"archivos/extraer/{mp}MP + {secretoMb}MB", archivo("/archivos/api/extraer-de-imagen", {"imagen": (r.data, "o.png")}), 3, 1)
portadora = jpegFoto(12)
medir("archivos/ocultar/12MP + 1MB compresible + contrasena(scrypt)", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.jpg"), "archivo": (b"hola mundo " * 90000, "s.txt")}, contrasena="clave"), 3, 1)
medir("archivos/ocultar/12MP texto corto sin contrasena", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.jpg")}, texto="mensaje secreto"), 3, 1)
medir("archivos/ocultar/12MP texto corto + contrasena", archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.jpg")}, texto="mensaje secreto", contrasena="clave"), 3, 1)
r = archivo("/archivos/api/ocultar-en-imagen", {"imagen": (portadora, "p.jpg")}, texto="mensaje secreto", contrasena="clave")()
medir("archivos/extraer/12MP con contrasena", archivo("/archivos/api/extraer-de-imagen", {"imagen": (r.data, "o.png")}, contrasena="clave"), 3, 1)
# decodificacion previa a exiftool
for mp in (2, 12, 24):
    jp = jpegFoto(mp)
    t = time.perf_counter(); im = Image.open(io.BytesIO(jp)); im.load()
    print(f"# decodificar JPEG {mp}MP ({len(jp)/1048576:.1f} MB): {(time.perf_counter()-t)*1000:.0f} ms (parte previa a exiftool)")
# visor-bd cercano al limite
for filas in (60_000, 200_000):
    ruta = os.path.join(tempfile.gettempdir(), f"perf_{filas}.sqlite")
    if os.path.exists(ruta): os.unlink(ruta)
    con = sqlite3.connect(ruta)
    con.execute("create table t(id integer primary key, a text, b blob, c real)")
    con.executemany("insert into t(a,b,c) values (?,?,?)", ((f"texto {i}" * 5, os.urandom(32), i * 1.5) for i in range(filas)))
    con.execute("create view v as select * from t")
    con.execute("create view v2 as select * from t order by a")
    con.commit(); con.close()
    bd = open(ruta, "rb").read(); os.unlink(ruta)
    print(f"# bd {filas} filas: {len(bd)/1048576:.1f} MB")
    if len(bd) > 32 * 1048576:
        continue
    medir(f"archivos/visor-bd/{filas}/resumen (2 vistas)", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}), 5)
    medir(f"archivos/visor-bd/{filas}/tabla t", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}, tabla="t"), 5)
    medir(f"archivos/visor-bd/{filas}/vista v2 (order by)", archivo("/archivos/api/visor-bd", {"archivo": (bd, "x.sqlite")}, tabla="v2"), 3)
print(f"# pico memoria {picoMemoriaMb():.0f} MB")
