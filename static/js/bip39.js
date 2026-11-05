// Interfaz de las herramientas BIP39: pinta las frases como rejillas de puntos, captura entropia
// en el navegador y traduce al vuelo los puntos que marca el usuario. Reutiliza crearElemento,
// crearListaDatos y crearValor, que herramienta.js define como funciones globales.

const PUNTOS_POR_PALABRA_BIP39 = 12;
const MAX_NUMERO_BIP39 = 2048;
const TAMANOS_FRASE_BIP39 = [12, 15, 18, 21, 24];
const BYTES_ALEATORIOS_NAVEGADOR = 32;
// la barra se llena con OBJETIVO y se sigue acumulando hasta MAX, para no enviar peticiones enormes
const OBJETIVO_MUESTRAS_BIP39 = 256;
const MAX_MUESTRAS_BIP39 = 512;

window.renderizadoresResultado = {
    "generar-bip39": pintarGeneracionBip39,
    "leer-puntos-bip39": pintarLecturaBip39,
};

// --- rejillas de puntos -----------------------------------------------------

function puntosDeNumeroBip39(numero) {
    return Array.from({ length: PUNTOS_POR_PALABRA_BIP39 }, (_, bit) => (numero >> bit) & 1);
}

function pesoDePuntoBip39(bit) {
    return 2 ** bit;
}

function crearPuntosBip39(puntos) {
    const fila = crearElemento("div", "puntosBip39");
    const pesosMarcados = [];
    puntos.forEach((punto, bit) => {
        fila.appendChild(crearElemento("span", punto ? "puntoBip39 puntoBip39--activo" : "puntoBip39"));
        if (punto) {
            pesosMarcados.push(pesoDePuntoBip39(bit));
        }
    });
    fila.setAttribute("role", "img");
    fila.setAttribute("aria-label", `Puntos marcados: ${pesosMarcados.join(", ")}`);
    return fila;
}

function crearTarjetaPalabraBip39(numero, palabra, puntos, posicion) {
    const tarjeta = crearElemento("div", "palabraBip39");
    const cabecera = crearElemento("div", "cabeceraPalabraBip39");
    if (posicion !== undefined) {
        cabecera.appendChild(crearElemento("span", "posicionBip39", `#${posicion}`));
    }
    cabecera.appendChild(crearElemento("strong", "numeroBip39", String(numero)));
    cabecera.appendChild(crearElemento("span", "textoPalabraBip39", palabra));
    tarjeta.appendChild(cabecera);
    tarjeta.appendChild(crearPuntosBip39(puntos));
    return tarjeta;
}

function crearCuadriculaBip39(palabras) {
    const cuadricula = crearElemento("div", "cuadriculaBip39");
    palabras.forEach(({ numero, palabra, puntos, posicion }) => {
        cuadricula.appendChild(crearTarjetaPalabraBip39(numero, palabra, puntos, posicion));
    });
    return cuadricula;
}

// --- renderizadores del resultado -------------------------------------------

function pintarGeneracionBip39(resultado) {
    const { frases, ...resumen } = resultado;
    const contenedor = crearElemento("div", "resultadoBip39");
    contenedor.appendChild(crearValor(resumen));

    frases.forEach(({ numero, palabras, frase, ...secretos }) => {
        const seccion = crearElemento("section", "fraseBip39");
        seccion.appendChild(crearElemento("h2", "tituloFraseBip39", `Frase ${numero}`));
        seccion.appendChild(crearValor({ frase }));
        seccion.appendChild(crearCuadriculaBip39(palabras));
        seccion.appendChild(crearValor(secretos));
        contenedor.appendChild(seccion);
    });
    return contenedor;
}

function pintarLecturaBip39(resultado) {
    const { palabras, ...resumen } = resultado;
    const contenedor = crearElemento("div", "resultadoBip39");
    contenedor.appendChild(crearValor(resumen));
    contenedor.appendChild(crearCuadriculaBip39(palabras));
    return contenedor;
}

// --- diccionario ------------------------------------------------------------

const palabrasPorIdiomaBip39 = new Map();

function cargarPalabrasBip39(idioma) {
    if (!palabrasPorIdiomaBip39.has(idioma)) {
        const peticion = fetch(`/criptografia/bip39-palabras/${encodeURIComponent(idioma)}`)
            .then((respuesta) => {
                if (!respuesta.ok) {
                    throw new Error(`estado ${respuesta.status}`);
                }
                return respuesta.json();
            })
            .then((datos) => datos.palabras)
            .catch((error) => {
                // sin esto, un fallo de red puntual quedaria guardado hasta recargar la pagina
                palabrasPorIdiomaBip39.delete(idioma);
                throw error;
            });
        palabrasPorIdiomaBip39.set(idioma, peticion);
    }
    return palabrasPorIdiomaBip39.get(idioma);
}

// para que "abaco" encuentre "abaco" con acento y el diccionario espanol se agrupe por letra base
function sinAcentosBip39(texto) {
    return texto.normalize("NFD").replace(/\p{Mn}/gu, "").toLowerCase();
}

function coincideFiltroBip39(palabra, numero, filtro) {
    if (/^\d+$/.test(filtro)) {
        return numero === Number(filtro);
    }
    return sinAcentosBip39(palabra).includes(sinAcentosBip39(filtro));
}

function pintarDiccionarioBip39(destino, palabras, filtro) {
    const fragmento = document.createDocumentFragment();
    let letraActual = null;
    let cuadricula = null;

    palabras.forEach((palabra, indice) => {
        const numero = indice + 1;
        if (filtro && !coincideFiltroBip39(palabra, numero, filtro)) {
            return;
        }
        const letra = sinAcentosBip39(palabra).charAt(0).toUpperCase();
        if (letra !== letraActual) {
            letraActual = letra;
            fragmento.appendChild(crearElemento("h3", "letraBip39", letra));
            cuadricula = crearElemento("div", "cuadriculaBip39");
            fragmento.appendChild(cuadricula);
        }
        cuadricula.appendChild(crearTarjetaPalabraBip39(numero, palabra, puntosDeNumeroBip39(numero)));
    });

    if (!fragmento.hasChildNodes()) {
        fragmento.appendChild(crearElemento("p", "vacioResultado", "Ninguna palabra coincide con el filtro."));
    }
    destino.replaceChildren(fragmento);
}

function iniciarDiccionarioBip39(selectorIdioma) {
    const detalles = document.getElementById("detallesDiccionarioBip39");
    const filtro = document.getElementById("filtroDiccionarioBip39");
    const lista = document.getElementById("listaDiccionarioBip39");
    if (!detalles || !filtro || !lista) {
        return;
    }

    async function refrescar() {
        // el diccionario completo son mas de 24.000 puntos: se pinta solo si se abre
        if (!detalles.open) {
            return;
        }
        const idioma = selectorIdioma.value;
        try {
            const palabras = await cargarPalabrasBip39(idioma);
            if (idioma === selectorIdioma.value) {
                pintarDiccionarioBip39(lista, palabras, filtro.value.trim());
            }
        } catch (error) {
            lista.replaceChildren(crearElemento("p", "vacioResultado", `No se pudo cargar el diccionario: ${error.message}`));
        }
    }

    detalles.addEventListener("toggle", refrescar);
    filtro.addEventListener("input", refrescar);
    selectorIdioma.addEventListener("change", refrescar);
}

// --- lector: rejilla editable -----------------------------------------------

function analizarNumerosBip39(texto) {
    return texto
        .split(/[\s,;]+/)
        .filter(Boolean)
        .map((fragmento) => (/^\d+$/.test(fragmento) ? Number(fragmento) : 0));
}

function iniciarLectorBip39(formulario) {
    const selectorTamano = formulario.elements.numeroPalabras;
    const selectorIdioma = formulario.elements.idioma;
    const campoNumeros = formulario.elements.numeros;

    const editor = crearElemento("div", "editorBip39");
    const ayuda = crearElemento("p", "ayudaCampo", "Cada punto vale 1, 2, 4, 8... 2048 de izquierda a derecha y el numero de palabra es la suma.");
    const filas = crearElemento("div", "filasEditorBip39");
    editor.append(ayuda, filas);
    formulario.querySelector(".accionesFormulario").before(editor);

    let valores = [];
    let palabras = null;

    function textoDeFila(valor) {
        if (valor === 0) {
            return "Sin puntos";
        }
        if (valor > MAX_NUMERO_BIP39) {
            return `El numero ${valor} no existe`;
        }
        return palabras ? palabras[valor - 1] : "Cargando...";
    }

    function repintar() {
        Array.from(filas.children).forEach((fila, indice) => {
            const valor = valores[indice];
            fila.querySelectorAll(".puntoBip39").forEach((punto, bit) => {
                const activo = Boolean((valor >> bit) & 1);
                punto.classList.toggle("puntoBip39--activo", activo);
                punto.setAttribute("aria-pressed", String(activo));
            });
            fila.querySelector(".numeroBip39").textContent = valor === 0 ? "-" : String(valor);
            const texto = fila.querySelector(".textoPalabraBip39");
            texto.textContent = textoDeFila(valor);
            texto.classList.toggle("textoPalabraBip39--vacio", valor === 0);
            texto.classList.toggle("textoPalabraBip39--error", valor > MAX_NUMERO_BIP39);
        });
    }

    function crearFilaEditor(indice) {
        const fila = crearElemento("div", "filaEditorBip39");
        const cabecera = crearElemento("div", "cabeceraPalabraBip39");
        cabecera.append(
            crearElemento("span", "posicionBip39", `#${indice + 1}`),
            crearElemento("strong", "numeroBip39", "-"),
            crearElemento("span", "textoPalabraBip39"),
        );
        const puntos = crearElemento("div", "puntosBip39");
        for (let bit = 0; bit < PUNTOS_POR_PALABRA_BIP39; bit += 1) {
            const punto = crearElemento("button", "puntoBip39");
            punto.type = "button";
            punto.dataset.fila = String(indice);
            punto.dataset.peso = String(pesoDePuntoBip39(bit));
            punto.title = `Vale ${pesoDePuntoBip39(bit)}`;
            punto.setAttribute("aria-label", `Palabra ${indice + 1}, punto que vale ${pesoDePuntoBip39(bit)}`);
            puntos.appendChild(punto);
        }
        fila.append(cabecera, puntos);
        return fila;
    }

    function ajustarFilas(numeroFilas) {
        valores = Array.from({ length: numeroFilas }, (_, indice) => valores[indice] || 0);
        filas.replaceChildren(...valores.map((_, indice) => crearFilaEditor(indice)));
    }

    // solo se quitan los huecos finales: uno intermedio llega como 0 para que el servidor lo senale
    function escribirNumeros() {
        const ultima = valores.reduce((previa, valor, indice) => (valor ? indice : previa), -1);
        campoNumeros.value = valores.slice(0, ultima + 1).join(" ");
    }

    function tamanoParaCantidad(cantidad) {
        return TAMANOS_FRASE_BIP39.find((tamano) => tamano >= cantidad) || TAMANOS_FRASE_BIP39.at(-1);
    }

    function leerNumerosEscritos() {
        const escritos = analizarNumerosBip39(campoNumeros.value);
        const tamano = Math.max(Number(selectorTamano.value), tamanoParaCantidad(escritos.length));
        if (tamano !== valores.length) {
            selectorTamano.value = String(tamano);
            ajustarFilas(tamano);
        }
        valores = Array.from({ length: tamano }, (_, indice) => escritos[indice] || 0);
        repintar();
    }

    async function cargarIdioma() {
        const idioma = selectorIdioma.value;
        palabras = null;
        repintar();
        try {
            const cargadas = await cargarPalabrasBip39(idioma);
            if (idioma === selectorIdioma.value) {
                palabras = cargadas;
                repintar();
            }
        } catch (error) {
            ayuda.textContent = `No se pudo cargar el diccionario: ${error.message}`;
        }
    }

    filas.addEventListener("click", (evento) => {
        const punto = evento.target.closest(".puntoBip39");
        if (!punto) {
            return;
        }
        valores[Number(punto.dataset.fila)] ^= Number(punto.dataset.peso);
        escribirNumeros();
        // herramienta.js limpia el aviso de campo obligatorio al recibir este evento
        campoNumeros.dispatchEvent(new Event("input", { bubbles: true }));
    });

    campoNumeros.addEventListener("input", leerNumerosEscritos);
    selectorIdioma.addEventListener("change", cargarIdioma);
    selectorTamano.addEventListener("change", () => {
        ajustarFilas(Number(selectorTamano.value));
        escribirNumeros();
        repintar();
    });

    // herramienta.js registra antes su propio manejador y ya ha reiniciado el formulario
    document.getElementById("botonLimpiar").addEventListener("click", () => {
        valores = [];
        ajustarFilas(Number(selectorTamano.value));
        cargarIdioma();
    });

    ajustarFilas(Number(selectorTamano.value));
    cargarIdioma();
    iniciarDiccionarioBip39(selectorIdioma);
}

// --- generador: captura de entropia -----------------------------------------

function bytesAleatoriosHexBip39() {
    const bytes = crypto.getRandomValues(new Uint8Array(BYTES_ALEATORIOS_NAVEGADOR));
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function iniciarGeneradorBip39(formulario) {
    const campo = crearElemento("div", "campoEntropiaBip39");
    const etiqueta = crearElemento("span", "etiquetaEntropiaBip39", "Captura de entropia (opcional)");
    const zona = crearElemento("div", "zonaEntropiaBip39", "Mueve el raton o el dedo por aqui, o pulsa teclas con la zona seleccionada");
    zona.tabIndex = 0;
    const barra = crearElemento("div", "barraEntropiaBip39");
    const progreso = crearElemento("div", "progresoEntropiaBip39");
    barra.appendChild(progreso);
    const ayuda = crearElemento("p", "ayudaCampo");
    campo.append(etiqueta, zona, barra, ayuda);
    formulario.querySelector(".accionesFormulario").before(campo);

    let muestras = [];

    function actualizarIndicador() {
        const porcentaje = Math.min(100, Math.round((muestras.length / OBJETIVO_MUESTRAS_BIP39) * 100));
        progreso.style.width = `${porcentaje}%`;
        ayuda.textContent = `${muestras.length} muestras capturadas. Se combinan con el generador del servidor y no pueden debilitarlo.`;
    }

    function anotarMuestra(x, y) {
        if (muestras.length >= MAX_MUESTRAS_BIP39) {
            return;
        }
        muestras.push(`${performance.now().toFixed(1)}:${x}:${y}`);
        actualizarIndicador();
    }

    zona.addEventListener("pointermove", (evento) => {
        anotarMuestra(evento.clientX, evento.clientY);
    });

    // solo se anota el instante, no la tecla: alguien podria escribir aqui algo privado
    zona.addEventListener("keydown", (evento) => {
        if (!evento.ctrlKey && !evento.metaKey) {
            anotarMuestra(0, 0);
        }
    });

    // se dispara al construir el FormData de la peticion: asi no hacen falta campos ocultos y
    // los bytes del navegador son nuevos en cada ejecucion
    formulario.addEventListener("formdata", (evento) => {
        evento.formData.set("entropiaNavegador", bytesAleatoriosHexBip39());
        if (muestras.length > 0) {
            evento.formData.set("entropiaMovimiento", muestras.join(","));
        }
    });

    document.getElementById("botonLimpiar").addEventListener("click", () => {
        muestras = [];
        actualizarIndicador();
    });

    actualizarIndicador();
}

document.addEventListener("DOMContentLoaded", () => {
    const formulario = document.getElementById("formHerramienta");
    if (!formulario) {
        return;
    }
    if (formulario.dataset.toolSlug === "generar-bip39") {
        iniciarGeneradorBip39(formulario);
    } else if (formulario.dataset.toolSlug === "leer-puntos-bip39") {
        iniciarLectorBip39(formulario);
    }
});
