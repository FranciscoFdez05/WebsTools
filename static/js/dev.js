// Panel Dev de la cabecera: errores que la aplicacion ha tolerado para seguir en marcha
// (categorias que no cargaron al arrancar, modulos que fallaron al recargarse y fallos de
// herramientas). Solo se incluye en la pagina para el administrador; la API lo exige igual.
// Las trazas vienen del servidor y se pintan siempre con textContent, nunca como HTML.
// Pestanas Logs, Procesos, Sandbox y Entorno: las ultimas lineas del log (solo pide las nuevas), los
// procesos que la app tiene lanzados, con boton para matarlos, el estado del sandbox y el de
// .venv, con boton para rehacerlo. Logs y
// Procesos se refrescan solos solo mientras su pestana esta a la vista y el panel abierto.

const INTERVALO_LOGS_MS = 2000;
const INTERVALO_PROCESOS_MS = 3000;
const INTERVALO_ENTORNO_MS = 2000;
// lineas pintadas a la vez: el buffer del servidor puede tener miles y el DOM se resiente
const MAX_LINEAS_PINTADAS = 1500;

const ETIQUETAS_ORIGEN = {
    arranque: "Arranque",
    catalogo: "Catalogo",
    recarga: "Recarga",
    ejecucion: "Ejecucion",
    navegador: "Navegador",
};

document.addEventListener("DOMContentLoaded", () => {
    const boton = document.getElementById("botonDev");
    const ventana = document.getElementById("ventanaDev");
    if (!boton || !ventana) {
        return;
    }

    const contador = document.getElementById("contadorDev");
    const resumen = document.getElementById("ventanaDevResumen");
    const avisoCategorias = document.getElementById("ventanaDevCategorias");
    const lista = document.getElementById("ventanaDevLista");
    const botonLimpiar = document.getElementById("ventanaDevLimpiar");

    const pestanas = crearPestanas(ventana, { errores: cargar });

    function abrir(abierta) {
        ventana.hidden = !abierta;
        document.body.classList.toggle("sinScroll", abierta);
        boton.setAttribute("aria-expanded", String(abierta));
        if (abierta) {
            pestanas.mostrar();
        } else {
            pestanas.parar();
        }
    }

    function pintarContador(total) {
        contador.textContent = String(total);
        contador.hidden = total === 0;
        boton.classList.toggle("botonDev--conErrores", total > 0);
    }

    async function cargar() {
        resumen.textContent = "Cargando...";
        const { cuerpo, error } = await pedirJson(ventana.dataset.apiUrl);
        if (!cuerpo || !Array.isArray(cuerpo.errores)) {
            resumen.textContent = error || "No se pudieron leer los errores.";
            return;
        }
        pintarCategorias(avisoCategorias, cuerpo.categoriasNoCargadas || []);
        pintarErrores(lista, cuerpo.errores);
        pintarContador(cuerpo.errores.length);
        botonLimpiar.disabled = cuerpo.errores.length === 0;
        resumen.textContent = cuerpo.errores.length
            ? `${cuerpo.errores.length} error(es) distinto(s), del mas reciente al mas antiguo.`
            : "No hay errores registrados desde el arranque.";
    }

    async function limpiar() {
        botonLimpiar.disabled = true;
        const { cuerpo, error } = await pedirJson(ventana.dataset.limpiarUrl, { method: "POST" });
        if (!cuerpo || error) {
            resumen.textContent = error || "No se pudo vaciar el registro.";
            botonLimpiar.disabled = false;
            return;
        }
        await cargar();
    }

    boton.addEventListener("click", () => abrir(true));
    document.getElementById("ventanaDevX").addEventListener("click", () => abrir(false));
    document.getElementById("ventanaDevCerrar").addEventListener("click", () => abrir(false));
    document.getElementById("ventanaDevActualizar").addEventListener("click", cargar);
    botonLimpiar.addEventListener("click", limpiar);
    // clic en el fondo oscuro, fuera de la ventana: cierra como en la de actualizar
    ventana.addEventListener("click", (evento) => {
        if (evento.target === ventana) {
            abrir(false);
        }
    });
    document.addEventListener("keydown", (evento) => {
        if (evento.key === "Escape" && !ventana.hidden) {
            abrir(false);
        }
    });
});

async function pedirJson(url, opciones = {}) {
    try {
        const respuesta = await fetch(url, { cache: "no-store", ...opciones });
        const tipo = respuesta.headers.get("Content-Type") || "";
        if (!tipo.includes("application/json")) {
            return { cuerpo: null, error: `Error ${respuesta.status}` };
        }
        const cuerpo = await respuesta.json();
        return { cuerpo, error: respuesta.ok ? null : cuerpo.error || `Error ${respuesta.status}` };
    } catch (error) {
        // servidor caido o reiniciandose: se informa en el panel en vez de dejar "Cargando..."
        return { cuerpo: null, error: "No se pudo contactar con el servidor." };
    }
}

function pintarCategorias(aviso, categorias) {
    aviso.hidden = categorias.length === 0;
    aviso.textContent = categorias.length
        ? `Categorias sin cargar desde el arranque: ${categorias.join(", ")}. Corrige el error y reinicia la aplicacion.`
        : "";
}

function pintarErrores(lista, errores) {
    lista.replaceChildren(...errores.map(crearElementoError));
}

function crearElementoError(error) {
    const elemento = document.createElement("li");
    elemento.className = "errorDev";

    const cabecera = document.createElement("div");
    cabecera.className = "cabeceraErrorDev";
    const origen = document.createElement("span");
    origen.className = `origenDev origenDev--${error.origen}`;
    origen.textContent = ETIQUETAS_ORIGEN[error.origen] || error.origen;
    const contexto = document.createElement("strong");
    contexto.textContent = error.contexto;
    const momento = document.createElement("span");
    momento.className = "momentoDev";
    momento.textContent = error.veces > 1
        ? `${error.veces} veces, ultima ${error.ultimaVez}`
        : error.ultimaVez;
    cabecera.append(origen, contexto, momento);

    const mensaje = document.createElement("p");
    mensaje.className = "mensajeDev";
    mensaje.textContent = error.mensaje;

    const detalles = document.createElement("details");
    const resumen = document.createElement("summary");
    resumen.textContent = "Traza";
    const traza = document.createElement("pre");
    traza.className = "trazaDev";
    traza.textContent = error.traza;
    detalles.append(resumen, traza);

    elemento.append(cabecera, mensaje, detalles);
    return elemento;
}

/* --- pestanas -------------------------------------------------------------------------- */

// Une cada pestana con su controlador ({mostrar, parar}) y deja solo una activa. Al cerrar el
// panel o cambiar de pestana se para el refresco de la que deja de verse.
function crearPestanas(ventana, { errores }) {
    const controladores = {
        errores: { mostrar: errores, parar() {} },
        logs: crearLogs(ventana),
        procesos: crearProcesos(ventana),
        sandbox: crearSandbox(ventana),
        entorno: crearEntorno(ventana),
    };
    const lista = ventana.querySelector(".pestanasDev");
    const botones = Array.from(lista.querySelectorAll(".pestanaDev"));
    const paneles = Array.from(ventana.querySelectorAll(".panelDev"));
    let actual = "errores";

    function seleccionar(nombre) {
        controladores[actual].parar();
        actual = nombre;
        botones.forEach((botonPestana) => {
            const elegida = botonPestana.dataset.pestana === nombre;
            botonPestana.setAttribute("aria-selected", String(elegida));
            botonPestana.tabIndex = elegida ? 0 : -1;
        });
        paneles.forEach((panel) => {
            panel.hidden = panel.dataset.pestana !== nombre;
        });
        controladores[nombre].mostrar();
    }

    botones.forEach((botonPestana) => {
        botonPestana.addEventListener("click", () => seleccionar(botonPestana.dataset.pestana));
    });
    // flechas entre pestanas, como espera un lector de pantalla en un role="tablist"
    lista.addEventListener("keydown", (evento) => {
        if (evento.key !== "ArrowRight" && evento.key !== "ArrowLeft") {
            return;
        }
        const indice = botones.findIndex((botonPestana) => botonPestana.dataset.pestana === actual);
        const paso = evento.key === "ArrowRight" ? 1 : -1;
        const siguiente = botones[(indice + paso + botones.length) % botones.length];
        seleccionar(siguiente.dataset.pestana);
        siguiente.focus();
    });

    return {
        mostrar: () => seleccionar(actual),
        parar: () => controladores[actual].parar(),
    };
}

// Llama a `funcion` ya y despues cada `intervaloMs`, sin solapar peticiones si una tarda.
function crearSondeo(funcion, intervaloMs) {
    let temporizador = null;
    let enCurso = false;

    async function tick() {
        if (enCurso) {
            return;
        }
        enCurso = true;
        try {
            await funcion();
        } finally {
            enCurso = false;
        }
    }

    return {
        iniciar() {
            this.parar();
            tick();
            temporizador = window.setInterval(tick, intervaloMs);
        },
        parar() {
            if (temporizador !== null) {
                window.clearInterval(temporizador);
                temporizador = null;
            }
        },
    };
}

/* --- logs ------------------------------------------------------------------------------ */

function crearLogs(ventana) {
    const consola = document.getElementById("logsDevConsola");
    const resumen = document.getElementById("logsDevResumen");
    const nivel = document.getElementById("logsDevNivel");
    const texto = document.getElementById("logsDevTexto");
    const seguir = document.getElementById("logsDevSeguir");
    const botonPausa = document.getElementById("logsDevPausa");
    const botonLimpiar = document.getElementById("logsDevLimpiar");
    let ultimoId = 0;
    // cambia con cada filtro: una respuesta pedida con el anterior se descarta
    let generacion = 0;
    let pausado = false;
    let huboDescartadas = false;

    function reiniciar() {
        generacion += 1;
        ultimoId = 0;
        huboDescartadas = false;
        consola.replaceChildren();
    }

    function pintarResumen(error) {
        if (error) {
            resumen.textContent = error;
            return;
        }
        const partes = [`${consola.childElementCount} linea(s)`];
        if (huboDescartadas) {
            partes.push("las mas antiguas ya no estan en memoria");
        }
        if (pausado) {
            partes.push("en pausa");
        }
        resumen.textContent = partes.join(" - ");
    }

    async function pedir() {
        const parametros = new URLSearchParams({ desde: String(ultimoId), nivel: nivel.value, texto: texto.value.trim() });
        const generacionPedida = generacion;
        const { cuerpo, error } = await pedirJson(`${ventana.dataset.logsUrl}?${parametros}`);
        if (generacionPedida !== generacion) {
            // traeria lineas del filtro anterior y, al adelantar ultimoId, ocultaria las del nuevo
            return;
        }
        if (!cuerpo || error || !Array.isArray(cuerpo.lineas)) {
            pintarResumen(error || "No se pudieron leer los logs.");
            return;
        }
        if (cuerpo.ultimoId < ultimoId) {
            // el servidor se ha reiniciado y numera desde 1: se empieza de cero
            reiniciar();
            return;
        }
        huboDescartadas = huboDescartadas || cuerpo.descartadas;
        ultimoId = cuerpo.ultimoId;
        const pegadoAbajo = consola.scrollHeight - consola.scrollTop - consola.clientHeight < 30;
        consola.append(...cuerpo.lineas.map(crearLineaLog));
        while (consola.childElementCount > MAX_LINEAS_PINTADAS) {
            consola.firstElementChild.remove();
        }
        // solo se baja si ya se estaba abajo: quien sube a leer algo no pierde el sitio
        if (seguir.checked && pegadoAbajo) {
            consola.scrollTop = consola.scrollHeight;
        }
        pintarResumen(null);
    }

    const sondeo = crearSondeo(pedir, INTERVALO_LOGS_MS);

    function aplicarFiltros() {
        reiniciar();
        if (!pausado) {
            sondeo.iniciar();
        }
    }

    let esperaTexto = null;
    texto.addEventListener("input", () => {
        window.clearTimeout(esperaTexto);
        esperaTexto = window.setTimeout(aplicarFiltros, 400);
    });
    nivel.addEventListener("change", aplicarFiltros);
    seguir.addEventListener("change", () => {
        if (seguir.checked) {
            consola.scrollTop = consola.scrollHeight;
        }
    });
    botonPausa.addEventListener("click", () => {
        pausado = !pausado;
        botonPausa.textContent = pausado ? "Reanudar" : "Pausar";
        botonPausa.setAttribute("aria-pressed", String(pausado));
        if (pausado) {
            sondeo.parar();
        } else {
            sondeo.iniciar();
        }
        pintarResumen(null);
    });
    botonLimpiar.addEventListener("click", async () => {
        botonLimpiar.disabled = true;
        const { error } = await pedirJson(ventana.dataset.limpiarLogsUrl, { method: "POST" });
        botonLimpiar.disabled = false;
        if (error) {
            pintarResumen(error);
            return;
        }
        aplicarFiltros();
    });

    return {
        mostrar() {
            if (!pausado) {
                sondeo.iniciar();
            }
        },
        parar: () => sondeo.parar(),
    };
}

function crearLineaLog(linea) {
    const elemento = document.createElement("div");
    elemento.className = `lineaLogDev lineaLogDev--${linea.nivel.toLowerCase()}`;
    const momento = document.createElement("span");
    momento.className = "momentoLogDev";
    momento.textContent = linea.momento.slice(11);
    momento.title = linea.momento;
    const nivel = document.createElement("span");
    nivel.className = "nivelLogDev";
    nivel.textContent = linea.nivel;
    const origen = document.createElement("span");
    origen.className = "origenLogDev";
    origen.textContent = linea.origen;
    const mensaje = document.createElement("span");
    mensaje.className = "mensajeLogDev";
    mensaje.textContent = linea.mensaje;
    elemento.append(momento, nivel, origen, mensaje);
    return elemento;
}

/* --- procesos -------------------------------------------------------------------------- */

function crearProcesos(ventana) {
    const resumen = document.getElementById("procesosDevResumen");
    const tablaProcesos = document.getElementById("procesosDevTabla");
    const tablaStreams = document.getElementById("streamsDevTabla");

    async function pedir() {
        const { cuerpo, error } = await pedirJson(ventana.dataset.procesosUrl);
        if (!cuerpo || error || !Array.isArray(cuerpo.procesos)) {
            resumen.textContent = error || "No se pudieron leer los procesos.";
            return;
        }
        pintarFilas(tablaProcesos, cuerpo.procesos.map(filaProceso), "Ningun proceso en curso.");
        pintarFilas(tablaStreams, (cuerpo.streams || []).map(filaStream), "Ningun stream en curso.");
        resumen.textContent = `${cuerpo.procesos.length} proceso(s) y ${(cuerpo.streams || []).length} stream(s) en curso.`;
    }

    const sondeo = crearSondeo(pedir, INTERVALO_PROCESOS_MS);

    async function accion(url, pregunta) {
        if (!window.confirm(pregunta)) {
            return;
        }
        const { cuerpo, error } = await pedirJson(url, { method: "POST" });
        resumen.textContent = error || (cuerpo && cuerpo.mensaje) || "";
        sondeo.iniciar();
    }

    function filaProceso(proceso) {
        const boton = crearBotonFila("Matar", !proceso.sePuedeMatar, proceso.matado ? "Ya se le ha enviado la senal"
            : proceso.pid === null ? "Sin PID todavia" : !proceso.sePuedeMatar ? "Se corta solo con su plazo" : "");
        boton.addEventListener("click", () => accion(
            ventana.dataset.matarUrl.replace("/0/", `/${proceso.id}/`),
            `Matar ${proceso.herramienta} (PID ${proceso.pid})? La peticion que lo lanzo recibira un error.`,
        ));
        return crearFila([proceso.herramienta, proceso.pid ?? "-", proceso.ip || "-", proceso.inicio.slice(11),
            formatearDuracion(proceso.segundos)], boton);
    }

    function filaStream(stream) {
        const boton = crearBotonFila("Cortar", false, "");
        boton.addEventListener("click", () => accion(
            ventana.dataset.finalizarStreamUrl.replace("__ID__", encodeURIComponent(stream.id)),
            `Cortar el stream "${stream.titulo}"? VLC dejara de recibir video.`,
        ));
        return crearFila([stream.titulo || "-", stream.calidad, stream.ipCliente || "-", stream.inicio.slice(11, 19),
            stream.megasEnviados], boton);
    }

    return { mostrar: () => sondeo.iniciar(), parar: () => sondeo.parar() };
}

function crearFila(celdas, boton) {
    const fila = document.createElement("tr");
    celdas.forEach((valor) => {
        const celda = document.createElement("td");
        celda.textContent = String(valor);
        fila.append(celda);
    });
    const celdaBoton = document.createElement("td");
    celdaBoton.append(boton);
    fila.append(celdaBoton);
    return fila;
}

function crearBotonFila(texto, desactivado, motivo) {
    const boton = document.createElement("button");
    boton.type = "button";
    boton.className = "botonSecundario botonSecundario--pequeno";
    boton.textContent = texto;
    boton.disabled = desactivado;
    if (motivo) {
        boton.title = motivo;
    }
    return boton;
}

function pintarFilas(tabla, filas, mensajeVacio) {
    if (filas.length) {
        tabla.replaceChildren(...filas);
        return;
    }
    const fila = document.createElement("tr");
    const celda = document.createElement("td");
    celda.colSpan = 6;
    celda.className = "vacioDev";
    celda.textContent = mensajeVacio;
    fila.append(celda);
    tabla.replaceChildren(fila);
}

function formatearDuracion(segundos) {
    if (segundos < 60) {
        return `${segundos.toFixed(1)} s`;
    }
    const minutos = Math.floor(segundos / 60);
    return `${minutos} min ${Math.round(segundos % 60)} s`;
}

/* --- sandbox --------------------------------------------------------------------------- */

function crearSandbox(ventana) {
    const resumen = document.getElementById("sandboxDevResumen");
    const datos = document.getElementById("sandboxDevDatos");

    async function pedir() {
        resumen.textContent = "Cargando...";
        const { cuerpo, error } = await pedirJson(ventana.dataset.sandboxUrl);
        if (!cuerpo || error || !cuerpo.ajustes) {
            resumen.textContent = error || "No se pudo leer el estado del sandbox.";
            datos.replaceChildren();
            return;
        }
        const { ajustes, turnos, servidorFork } = cuerpo;
        const fork = !ajustes.servidorFork ? "Desactivado en ajustes"
            : !servidorFork.disponible ? "No disponible en este sistema (solo Linux)"
            : servidorFork.enMarcha ? `En marcha (PID ${servidorFork.pid}, ${servidorFork.herramientas.length} herramientas precargadas, ${servidorFork.memoriaBaseMb} MB base)`
            : servidorFork.arrancando ? "Arrancando..." : "Parado: arranca con el siguiente analisis";
        const filas = [
            ["Procesos en uso", `${turnos.enUso} de ${ajustes.maxSimultaneos}`],
            ["Peticiones esperando turno", `${turnos.enEspera} de ${ajustes.maxEnEspera} (espera maxima ${ajustes.esperaSegundos} s)`],
            ["Plazo por analisis", `${ajustes.plazoSegundos} s`],
            ["Memoria por proceso", `${ajustes.memoriaMb} MB`],
            ["Exigir aislamiento", ajustes.exigirAislamiento ? "Si" : "No: un archivo malicioso podria leer el .env"],
            ["Servidor de fork", fork],
            ["Servidores retirados aun vivos", servidorFork.retirados],
            ["Plataforma", cuerpo.plataforma],
            ["Herramientas aisladas", cuerpo.herramientas.join(", ")],
        ];
        pintarDatos(datos, filas);
        resumen.textContent = "";
    }

    return { mostrar: pedir, parar() {} };
}

function pintarDatos(lista, filas) {
    lista.replaceChildren(...filas.flatMap(([etiqueta, valor]) => {
        const termino = document.createElement("dt");
        termino.textContent = etiqueta;
        const definicion = document.createElement("dd");
        definicion.textContent = String(valor);
        return [termino, definicion];
    }));
}

/* --- entorno ---------------------------------------------------------------------------- */

function crearEntorno(ventana) {
    const resumen = document.getElementById("entornoDevResumen");
    const datos = document.getElementById("entornoDevDatos");
    const aviso = document.getElementById("entornoDevAviso");
    const selector = document.getElementById("entornoDevVersion");
    const boton = document.getElementById("entornoDevRecrear");
    const salida = document.getElementById("entornoDevSalida");
    const comando = document.getElementById("entornoDevComando");
    let bloqueado = true;
    let enMarcha = false;

    function pintarProgreso(progreso) {
        enMarcha = progreso.enMarcha;
        boton.disabled = selector.disabled = enMarcha || bloqueado;
        const pegadoAbajo = salida.scrollHeight - salida.scrollTop - salida.clientHeight < 30;
        salida.hidden = !progreso.salida;
        salida.textContent = progreso.salida;
        if (pegadoAbajo) {
            salida.scrollTop = salida.scrollHeight;
        }
        resumen.textContent = enMarcha ? "Rehaciendo .venv: puede tardar varios minutos..."
            : progreso.correcta === true ? ".venv rehecho. Reinicia WebsTools para usarlo."
            : progreso.correcta === false ? "No se pudo rehacer .venv. El motivo esta al final de la salida." : "";
    }

    function describirVenv(venv) {
        if (venv.funciona) {
            return `Funciona (Python ${venv.version})`;
        }
        return venv.existe ? `Roto: ${venv.error}` : "No existe";
    }

    async function cargar() {
        resumen.textContent = "Cargando...";
        const { cuerpo, error } = await pedirJson(ventana.dataset.entornoUrl);
        if (!cuerpo || error || !cuerpo.venv) {
            resumen.textContent = error || "No se pudo leer el entorno.";
            return;
        }
        const { venv, enUso, interpretes, motivoBloqueo } = cuerpo;
        pintarDatos(datos, [
            [".venv", describirVenv(venv)],
            ["WebsTools corre con", `Python ${enUso.version} (${enUso.ruta})`],
        ]);
        const previa = selector.value;
        selector.replaceChildren(...interpretes.map(({ version, probado }) => (
            new Option(`Python ${version}${probado ? "" : " (sin probar)"}`, version)
        )));
        if (interpretes.some(({ version }) => version === previa)) {
            selector.value = previa;
        }
        bloqueado = Boolean(motivoBloqueo) || interpretes.length === 0;
        aviso.textContent = motivoBloqueo
            || (interpretes.some(({ probado }) => probado) ? ""
                : `No hay ningun Python de los probados. Instala Python ${cuerpo.recomendado}: con uno mas nuevo puede fallar algun paquete.`);
        aviso.hidden = !aviso.textContent;
        comando.textContent = cuerpo.comando;
        pintarProgreso(cuerpo.progreso);
        if (enMarcha) {
            sondeo.iniciar();
        }
    }

    const sondeo = crearSondeo(async () => {
        const { cuerpo, error } = await pedirJson(ventana.dataset.progresoEntornoUrl);
        if (!cuerpo || error) {
            // puede ser un corte pasajero: se sigue preguntando
            resumen.textContent = error || "No se pudo leer el progreso.";
            return;
        }
        pintarProgreso(cuerpo);
        if (!enMarcha) {
            sondeo.parar();
            cargar();
        }
    }, INTERVALO_ENTORNO_MS);

    boton.addEventListener("click", async () => {
        if (!window.confirm(`Rehacer .venv con Python ${selector.value} e instalar requirements.txt? Se descargan paquetes de internet. El .venv actual se guarda en data/entorno/anterior, en lugar del que hubiera alli.`)) {
            return;
        }
        boton.disabled = true;
        const { error } = await pedirJson(ventana.dataset.recrearEntornoUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ version: selector.value }),
        });
        if (error) {
            resumen.textContent = error;
            boton.disabled = bloqueado;
            return;
        }
        sondeo.iniciar();
    });

    return { mostrar: cargar, parar: () => sondeo.parar() };
}
