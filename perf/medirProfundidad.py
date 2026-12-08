"""Un caso por proceso para medir pico de memoria: python perf/medirProfundidad.py <caso> <n>"""
import sys, time
sys.path.insert(0, "perf")
from medirHerramientas import cliente, picoMemoriaMb, textoAleatorio  # noqa: E402
caso, n = sys.argv[1], int(sys.argv[2])
base = picoMemoriaMb()
t = time.perf_counter()
if caso == "jsonProfundo":
    r = cliente.post("/json-prog/api/formatear", json={"textoJson": "[" * n + "]" * n})
elif caso == "htmlProfundo":
    r = cliente.post("/json-prog/api/beautify-html", json={"textoHtml": "<div>" * n + "</div>" * n})
elif caso == "jsBeautify":
    js = "".join(f"function f{i}(a,b){{var x=a+b*{i};if(x>3){{return x}}return [1,2,3].map(function(y){{return y*x}})}}\n" for i in range(n))
    r = cliente.post("/json-prog/api/beautify-js", json={"textoJs": js})
elif caso == "cssBeautify":
    css = "".join(f".c{i} {{ color: red; margin: {i}px; }}\n" for i in range(n))
    r = cliente.post("/json-prog/api/beautify-css", json={"textoCss": css})
dt = (time.perf_counter() - t) * 1000
print(f"{caso} n={n} status={r.status_code} resp={len(r.data)/1048576:.1f}MB t={dt:.0f}ms picoMem={picoMemoriaMb():.0f}MB (base {base:.0f}MB)")
