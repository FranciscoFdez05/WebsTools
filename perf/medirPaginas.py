"""Mide arranque y latencia de paginas con el test client de Flask."""
import statistics
import subprocess
import sys
import time

repeticiones = 15


def percentil(valores, p):
    ordenados = sorted(valores)
    return ordenados[min(len(ordenados) - 1, int(len(ordenados) * p))]


def medir(client, url, n=repeticiones):
    for _ in range(3):
        client.get(url)
    tiempos = []
    tam = 0
    for _ in range(n):
        t = time.perf_counter()
        r = client.get(url)
        tiempos.append((time.perf_counter() - t) * 1000)
        tam = len(r.data)
        estado = r.status_code
    return estado, tam, statistics.median(tiempos), percentil(tiempos, 0.95), max(tiempos)


if __name__ == "__main__":
    t0 = time.perf_counter()
    from app import app
    arranque = (time.perf_counter() - t0) * 1000
    print(f"IMPORT app: {arranque:.0f} ms")
    from catalogo import CATEGORIAS, obtenerHerramientas
    client = app.test_client()
    print("url;status;bytes;p50ms;p95ms;maxms")
    urls = ["/", "/ajustes", "/healthz"]
    for c in CATEGORIAS:
        urls.append("/" + c["slug"] + "/")
    for h in obtenerHerramientas():
        urls.append(f"/{h['categoriaSlug']}/{h['slug']}")
    resultados = []
    for u in urls:
        e, tam, p50, p95, mx = medir(client, u)
        resultados.append((u, e, tam, p50, p95, mx))
        print(f"{u};{e};{tam};{p50:.2f};{p95:.2f};{mx:.2f}")
    print("TOTAL urls", len(urls))
    print("herramientas", len(obtenerHerramientas()))
    meds = [r[3] for r in resultados]
    print(f"mediana de p50: {statistics.median(meds):.2f} ms; max p50: {max(meds):.2f}")
