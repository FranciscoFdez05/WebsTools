// Aviso de version nueva en la cabecera, para no tener que entrar a /ajustes a mirar.
// La comprobacion sale a GitHub, asi que el resultado se guarda una hora en el navegador:
// sin eso, cada cambio de pagina gastaria una peticion del cupo de /api/ajustes/version.
const CLAVE_CACHE = "webstools.avisoVersion";
const HORA_EN_MS = 60 * 60 * 1000;

document.addEventListener("DOMContentLoaded", () => {
    const aviso = document.getElementById("avisoActualizacion");
    if (!aviso) {
        return;
    }
    comprobar(aviso);
});

function leerCache() {
    try {
        const guardado = JSON.parse(localStorage.getItem(CLAVE_CACHE) || "null");
        if (guardado && Date.now() - guardado.momento < HORA_EN_MS) {
            return guardado;
        }
    } catch (error) {
        // localStorage puede estar bloqueado o traer basura de una version anterior:
        // no es motivo para dejar de comprobar, solo se pierde la cache
    }
    return null;
}

function guardarCache(version) {
    try {
        localStorage.setItem(CLAVE_CACHE, JSON.stringify({ momento: Date.now(), version }));
    } catch (error) {
        // navegacion privada o almacenamiento lleno: se comprobara otra vez, nada mas
    }
}

function pintar(aviso, version) {
    if (!version) {
        return;
    }
    aviso.title = `Hay una version nueva disponible: v${version}`;
    aviso.hidden = false;
}

async function comprobar(aviso) {
    const guardado = leerCache();
    if (guardado) {
        pintar(aviso, guardado.version);
        return;
    }

    try {
        const respuesta = await fetch(aviso.dataset.apiUrl);
        if (!respuesta.ok) {
            return;
        }
        const info = await respuesta.json();
        const version = info.hayActualizacion ? info.versionDisponible : null;
        guardarCache(version);
        pintar(aviso, version);
    } catch (error) {
        // sin red, o GitHub caido: el aviso simplemente no aparece. Es informativo, no
        // hay nada que contarle al usuario aqui; /ajustes si explica que ha fallado
    }
}

/* --- popup de la version y ventana de actualizacion ----------------------------------- */
// Comprobar es publico. "Actualizar ahora" abre la ventana, que ensena instalada -> publicada y
// las novedades del CHANGELOG antes de pedir la actualizacion completa al vigilante del host
// (la misma que el boton de /ajustes); esa peticion puede pedir la contrasena de ajustes.

const INTERVALO_ESTADO_MS = 4000;
// tras reiniciar, el servidor tarda en volver: se sigue preguntando sin dar la actualizacion
// por fallida mientras no se pase de esto
const ESPERA_MAXIMA_ACTUALIZACION_MS = 15 * 60 * 1000;

async function pedirJson(url, opciones) {
    const respuesta = await fetch(url, { cache: "no-store", ...opciones });
    const tipo = respuesta.headers.get("Content-Type") || "";
    if (!tipo.includes("application/json")) {
        return { cuerpo: null, error: `Error ${respuesta.status}` };
    }
    const cuerpo = await respuesta.json();
    return { cuerpo, error: respuesta.ok ? null : cuerpo.error || `Error ${respuesta.status}` };
}

// Markdown minimo del CHANGELOG (titulos ###, listas "- " y **negrita**) construido con nodos
// y textContent: el texto viene de GitHub y nunca se mete como HTML
function pintarMarkdown(contenedor, texto) {
    let lista = null;
    for (const linea of texto.split("\n")) {
        const limpia = linea.trim();
        if (!limpia) {
            lista = null;
            continue;
        }
        if (limpia.startsWith("- ") && lista === null) {
            lista = document.createElement("ul");
            contenedor.append(lista);
        }
        if (limpia.startsWith("- ")) {
            const elemento = document.createElement("li");
            anadirConNegritas(elemento, limpia.slice(2));
            lista.append(elemento);
        } else if (lista && /^\s{2,}/.test(linea)) {
            // continuacion de la linea anterior de la lista
            anadirConNegritas(lista.lastElementChild, ` ${limpia}`);
        } else {
            lista = null;
            const bloque = document.createElement(limpia.startsWith("#") ? "h4" : "p");
            anadirConNegritas(bloque, limpia.replace(/^#+\s*/, ""));
            contenedor.append(bloque);
        }
    }
}

function anadirConNegritas(elemento, texto) {
    texto.split(/(\*\*[^*]+\*\*)/).forEach((trozo) => {
        if (trozo.startsWith("**") && trozo.endsWith("**") && trozo.length > 4) {
            const negrita = document.createElement("strong");
            negrita.textContent = trozo.slice(2, -2);
            elemento.append(negrita);
        } else if (trozo) {
            elemento.append(document.createTextNode(trozo.replace(/`/g, "")));
        }
    });
}

document.addEventListener("DOMContentLoaded", () => {
    const boton = document.getElementById("botonVersion");
    const popup = document.getElementById("popupVersion");
    const ventana = document.getElementById("ventanaActualizacion");
    if (!boton || !popup || !ventana) {
        return;
    }

    const id = (nombre) => document.getElementById(nombre);
    const p = {
        ultima: id("popupVersionUltima"),
        etiqueta: id("popupVersionEtiqueta"),
        aviso: id("popupVersionAviso"),
        estado: id("popupVersionEstado"),
        comprobar: id("popupVersionComprobar"),
        actualizar: id("popupVersionActualizar"),
    };
    const v = {
        publicada: id("ventanaVersionPublicada"),
        resumen: id("ventanaResumen"),
        progreso: id("ventanaProgreso"),
        fase: id("ventanaFase"),
        tiempo: id("ventanaTiempo"),
        aviso: id("ventanaAviso"),
        novedadesCaja: id("ventanaNovedadesCaja"),
        novedades: id("ventanaNovedades"),
        cerrar: id("ventanaCerrar"),
        x: id("ventanaActualizacionX"),
        comprobar: id("ventanaComprobar"),
        actualizar: id("ventanaActualizar"),
        recargar: id("ventanaRecargar"),
    };

    let info = null;
    let comprobado = false;
    const seguimiento = { activo: false, inicio: 0, temporizador: null, reloj: null, vistoEnMarcha: false };

    function avisar(elemento, mensaje) {
        elemento.textContent = mensaje || "";
        elemento.hidden = !mensaje;
    }

    /* --- comprobacion ---------------------------------------------------------------- */

    async function comprobar(forzar) {
        p.comprobar.disabled = true;
        v.comprobar.disabled = true;
        p.estado.textContent = "Comprobando...";
        try {
            const url = forzar ? `${popup.dataset.apiUrl}?forzar=1` : popup.dataset.apiUrl;
            const { cuerpo, error } = await pedirJson(url);
            if (!cuerpo || cuerpo.versionInstalada === undefined) {
                p.estado.textContent = "";
                avisar(p.aviso, error || "No se pudo comprobar la version");
                return;
            }
            info = cuerpo;
            comprobado = true;
            pintarPopup();
            pintarVentana();
        } catch (error) {
            p.estado.textContent = "";
            avisar(p.aviso, `Error de red: ${error.message}`);
        } finally {
            p.comprobar.disabled = false;
            v.comprobar.disabled = seguimiento.activo;
        }
    }

    function pintarPopup() {
        p.ultima.textContent = info.versionDisponible ? `v${info.versionDisponible}` : "-";
        p.etiqueta.hidden = !info.versionDisponible;
        p.etiqueta.textContent = info.hayActualizacion ? "Nueva" : "Al dia";
        p.etiqueta.classList.toggle("etiquetaVersion--nueva", Boolean(info.hayActualizacion));
        boton.classList.toggle("versionCabecera--nueva", Boolean(info.hayActualizacion));
        p.actualizar.hidden = !info.hayActualizacion;
        avisar(p.aviso, info.error);
        p.estado.textContent = info.comprobado ? `Comprobado: ${info.comprobado.replace("T", " ")}` : "";
    }

    function pintarVentana() {
        if (!info || seguimiento.activo) {
            return;
        }
        v.publicada.textContent = info.versionDisponible ? `v${info.versionDisponible}` : "-";
        v.recargar.hidden = true;
        v.actualizar.hidden = false;
        // sin sesion el boton lleva al formulario de acceso en vez de fallar con un 401
        v.actualizar.disabled = !info.hayActualizacion;
        v.actualizar.textContent = info.sesionAjustes ? "Actualizar" : "Entrar para actualizar";

        if (info.hayActualizacion) {
            v.resumen.textContent = `Hay una version nueva: pasaras de v${info.versionInstalada} a v${info.versionDisponible}.`;
        } else if (info.versionDisponible) {
            v.resumen.textContent = "Estas en la ultima version publicada.";
        } else {
            v.resumen.textContent = "No se sabe que version hay publicada.";
        }

        if (info.error) {
            avisar(v.aviso, info.error);
        } else if (info.hayActualizacion && !info.sesionAjustes) {
            avisar(v.aviso, "Actualizar necesita la contrasena de Ajustes: entra y vuelve a abrir esta ventana.");
        } else {
            avisar(v.aviso, "");
        }

        pintarNovedades(info.novedades || []);
    }

    function pintarNovedades(novedades) {
        v.novedades.replaceChildren();
        v.novedadesCaja.hidden = novedades.length === 0;
        for (const novedad of novedades) {
            const titulo = document.createElement("h4");
            titulo.className = "versionNovedad";
            titulo.textContent = `v${novedad.version}${novedad.fecha ? ` - ${novedad.fecha}` : ""}`;
            v.novedades.append(titulo);
            pintarMarkdown(v.novedades, novedad.texto || "");
        }
    }

    /* --- apertura y cierre ----------------------------------------------------------- */

    function abrirPopup(abierto) {
        popup.hidden = !abierto;
        boton.setAttribute("aria-expanded", String(abierto));
        if (abierto && !comprobado) {
            comprobar(false);
        }
    }

    function abrirVentana(abierta) {
        ventana.hidden = !abierta;
        document.body.classList.toggle("sinScroll", abierta);
        if (abierta) {
            abrirPopup(false);
            pintarVentana();
            v.cerrar.focus();
        }
    }

    /* --- actualizacion completa y seguimiento ---------------------------------------- */

    function formatearTiempo(ms) {
        const segundos = Math.floor(ms / 1000);
        return `${Math.floor(segundos / 60)}:${String(segundos % 60).padStart(2, "0")}`;
    }

    function empezarSeguimiento() {
        seguimiento.activo = true;
        seguimiento.inicio = Date.now();
        seguimiento.vistoEnMarcha = false;
        v.progreso.hidden = false;
        v.progreso.classList.remove("progresoActualizacion--fin", "progresoActualizacion--error");
        v.actualizar.disabled = true;
        v.comprobar.disabled = true;
        v.fase.textContent = "Pidiendo la actualizacion...";
        seguimiento.reloj = setInterval(() => {
            v.tiempo.textContent = formatearTiempo(Date.now() - seguimiento.inicio);
        }, 1000);
    }

    function terminarSeguimiento(ok, mensaje) {
        clearInterval(seguimiento.temporizador);
        clearInterval(seguimiento.reloj);
        seguimiento.activo = false;
        v.progreso.classList.add(ok ? "progresoActualizacion--fin" : "progresoActualizacion--error");
        v.fase.textContent = mensaje;
        v.comprobar.disabled = false;
        v.actualizar.hidden = ok;
        v.actualizar.disabled = ok;
        v.recargar.hidden = !ok;
        if (!ok) {
            v.actualizar.disabled = !(info && info.hayActualizacion);
        }
    }

    async function versionEnMarcha() {
        // /healthz da la version que corre de verdad tras el reinicio
        try {
            const { cuerpo } = await pedirJson(ventana.dataset.saludUrl);
            return cuerpo ? cuerpo.version : null;
        } catch (error) {
            return null;
        }
    }

    async function consultarEstado() {
        if (Date.now() - seguimiento.inicio > ESPERA_MAXIMA_ACTUALIZACION_MS) {
            terminarSeguimiento(false, "La actualizacion tarda demasiado: revisa el estado en /ajustes.");
            return;
        }
        let panel;
        try {
            const { cuerpo } = await pedirJson(ventana.dataset.estadoUrl);
            panel = cuerpo;
        } catch (error) {
            // el servidor se esta reiniciando: el siguiente intento lo resolvera
            v.fase.textContent = "Reiniciando el servidor...";
            return;
        }
        if (!panel || panel.enMarcha === undefined) {
            v.fase.textContent = "Reiniciando el servidor...";
            return;
        }
        await pintarEstado(panel);
    }

    async function pintarEstado(panel) {
        if (panel.enMarcha) {
            seguimiento.vistoEnMarcha = true;
            if (!panel.vigilanteVisto) {
                v.fase.textContent = "Esperando al vigilante del servidor...";
                avisar(v.aviso, "El vigilante del servidor no da senales de vida: la peticion queda pendiente hasta que " +
                    "este activo (sudo ./tools/actualizador/instalar-vigilante.sh en el servidor).");
            } else {
                v.fase.textContent = "Trayendo los cambios, reconstruyendo y reiniciando...";
                avisar(v.aviso, "");
            }
            return;
        }
        if (!seguimiento.vistoEnMarcha || !panel.ultimoResultado) {
            return;
        }
        if (panel.ultimoResultado.estado !== "ok") {
            avisar(v.aviso, "La actualizacion fallo y el servidor ha vuelto a la version anterior. El detalle esta en /ajustes.");
            terminarSeguimiento(false, "La actualizacion fallo.");
            return;
        }
        const nueva = await versionEnMarcha();
        avisar(v.aviso, "");
        v.resumen.textContent = nueva ? `Ahora corre la v${nueva}.` : v.resumen.textContent;
        terminarSeguimiento(true, "Actualizacion completada. Recarga la pagina para usar la version nueva.");
    }

    function irAlAcceso() {
        const destino = encodeURIComponent(window.location.pathname + window.location.search);
        window.location.href = `${ventana.dataset.accesoUrl}?siguiente=${destino}`;
    }

    async function actualizar() {
        if (info && !info.sesionAjustes) {
            irAlAcceso();
            return;
        }
        empezarSeguimiento();
        try {
            const { cuerpo, error } = await pedirJson(ventana.dataset.actualizarUrl, { method: "POST" });
            if (!cuerpo || cuerpo.enMarcha === undefined) {
                avisar(v.aviso, error || "No se pudo pedir la actualizacion");
                terminarSeguimiento(false, "No se pudo pedir la actualizacion.");
                return;
            }
            if (!cuerpo.aceptada) {
                avisar(v.aviso, "Ya hay una actualizacion en marcha: se sigue esa.");
            }
            await pintarEstado(cuerpo);
            seguimiento.temporizador = setInterval(consultarEstado, INTERVALO_ESTADO_MS);
        } catch (error) {
            avisar(v.aviso, `Error de red: ${error.message}`);
            terminarSeguimiento(false, "No se pudo pedir la actualizacion.");
        }
    }

    /* --- eventos --------------------------------------------------------------------- */

    boton.addEventListener("click", (evento) => {
        evento.stopPropagation();
        abrirPopup(popup.hidden);
    });
    popup.addEventListener("click", (evento) => evento.stopPropagation());
    document.addEventListener("click", () => abrirPopup(false));
    document.addEventListener("keydown", (evento) => {
        if (evento.key !== "Escape") {
            return;
        }
        if (!ventana.hidden && !seguimiento.activo) {
            abrirVentana(false);
        } else {
            abrirPopup(false);
        }
    });
    p.comprobar.addEventListener("click", () => comprobar(true));
    p.actualizar.addEventListener("click", () => abrirVentana(true));
    v.comprobar.addEventListener("click", () => comprobar(true));
    v.actualizar.addEventListener("click", actualizar);
    v.recargar.addEventListener("click", () => window.location.reload());
    // cerrar no cancela nada: si hay una actualizacion en marcha, el vigilante sigue con ella
    v.cerrar.addEventListener("click", () => abrirVentana(false));
    v.x.addEventListener("click", () => abrirVentana(false));
    ventana.addEventListener("click", (evento) => {
        if (evento.target === ventana && !seguimiento.activo) {
            abrirVentana(false);
        }
    });

    // si el aviso de la cabecera ya sabe que hay version nueva, el boton lo refleja sin abrir
    const aviso = document.getElementById("avisoActualizacion");
    if (aviso) {
        new MutationObserver(() => boton.classList.toggle("versionCabecera--nueva", !aviso.hidden))
            .observe(aviso, { attributes: true, attributeFilter: ["hidden"] });
    }
});
