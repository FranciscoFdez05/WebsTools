"""Comparador de textos con entradas adversas (muchos caracteres distintos / lineas repetidas)."""
import random
import time
from app import app, limiter
limiter.enabled = False
c = app.test_client()
random.seed(7)
def t(nombre, a, b):
    t0 = time.perf_counter()
    r = c.post("/texto/api/comparar-textos", json={"textoA": a, "textoB": b})
    print(f"{nombre};{r.status_code};{(time.perf_counter()-t0)*1000:.0f} ms", flush=True)
    return time.perf_counter() - t0
alfabeto = [chr(x) for x in range(0x4E00, 0x4E00 + 3000)]
for n in (2_000, 5_000, 10_000, 20_000, 40_000):
    a = "".join(random.choice(alfabeto) for _ in range(n))
    b = "".join(random.choice(alfabeto) for _ in range(n))
    if t(f"caracteres CJK distintos {n}", a, b) > 25: break
for n in (1_000, 3_000, 6_000, 12_000):
    a = "\n".join(f"linea{random.randint(0, 10**9)}" for _ in range(n))
    b = "\n".join(f"linea{random.randint(0, 10**9)}" for _ in range(n))
    if t(f"lineas distintas {n} ({len(a)//1000}KB)", a, b) > 25: break
for n in (20_000, 50_000, 100_000):
    a = "\n".join(f"l{i % 5000}" for i in range(n))
    b = "\n".join(f"l{(i * 7) % 5000}" for i in range(n))
    if t(f"lineas repetidas permutadas {n}", a, b) > 25: break
a = "".join(random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") for _ in range(900_000))
b = a[:450_000] + "X" + a[450_001:]
t("base64-like 900K, 1 cambio", a, b)
a = "".join(random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") for _ in range(100_000))
b = "".join(random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") for _ in range(100_000))
t("base64-like 100K distintos", a, b)
