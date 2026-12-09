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
// el temporizador del vigilante pasa cada 30 s: con mas del doble sin recogerla, algo falla
const RECOGIDA_LENTA_MS = 75 * 1000;
const INTERVALO_REPINTADO_MS = 500;

// Pasos de la ventana. El progreso no se inventa: cada paso lo anuncia el script del host
// (fase() de docker-update.sh / install.sh) y llega con el estado. Lo unico estimado es cuanto
// avanza la barra DENTRO de un paso: se acerca a su final sin llegar mientras el servidor no
// diga que ha pasado al siguiente. "peso" es la parte de la barra que ocupa y "estimado", los
// segundos tipicos; construir la imagen (o instalar las dependencias) es casi todo el tiempo.
const PASOS_ACTUALIZACION = [
    { clave: "solicitud", texto: "Enviar la peticion", peso: 3, estimado: 2 },
    { clave: "recogida", texto: "El vigilante del servidor la recoge", peso: 8, estimado: 20 },
    { clave: "descargando", texto: "Descargar el codigo nuevo", peso: 8, estimado: 10 },
    { clave: "construyendo", texto: "Construir e instalar", peso: 50, estimado: 120 },
    { clave: "levantando", texto: "Reiniciar la aplicacion", peso: 12, estimado: 20 },
    { clave: "esperando", texto: "Comprobar que arranca", peso: 15, estimado: 15 },
    { clave: "listo", texto: "Lista", peso: 4, estimado: 1 },
];
const INDICE_PASO = Object.fromEntries(PASOS_ACTUALIZACION.map((paso, indice) => [paso.clave, indice]));
// fase del script -> paso. "comprobando" es su arranque: la peticion ya esta recogida.
// "volviendo" no tiene paso propio: marca el que estaba en curso como fallido.
const FASE_A_PASO = {
    comprobando: INDICE_PASO.descargando,
    descargando: INDICE_PASO.descargando,
    construyendo: INDICE_PASO.construyendo,
    levantando: INDICE_PASO.levantando,
    esperando: INDICE_PASO.esperando,
    correcta: INDICE_PASO.listo,
};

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
        barra: id("ventanaBarra"),
        relleno: id("ventanaRelleno"),
        pasos: id("ventanaPasos"),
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
    const seguimiento = {
        activo: false,
        inicio: 0,
        temporizador: null,
        reloj: null,
        vistoEnMarcha: false,
        // indice en PASOS_ACTUALIZACION del paso en curso y cuando empezo (reloj del navegador)
        paso: -1,
        inicioPaso: 0,
        duraciones: [],
        resultado: null, // null mientras sigue, "ok" o "fallo" al acabar
        mensaje: "",
        volviendo: false,
        sinRespuesta: false,
    };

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

    // Avanza al paso indicado. Los que el servidor se salta (un script anterior a las fases no
    // anuncia ninguna) se dan por hechos sin tiempo propio; nunca se retrocede.
    function irAPaso(indice) {
        if (indice <= seguimiento.paso) {
            return;
        }
        const ahora = Date.now();
        for (let i = Math.max(seguimiento.paso, 0); i < indice; i++) {
            if (seguimiento.duraciones[i] === undefined) {
                seguimiento.duraciones[i] = i === seguimiento.paso ? ahora - seguimiento.inicioPaso : null;
            }
        }
        seguimiento.paso = indice;
        seguimiento.inicioPaso = ahora;
    }

    function porcentajeProgreso() {
        if (seguimiento.resultado === "ok") {
            return 100;
        }
        const total = PASOS_ACTUALIZACION.reduce((suma, paso) => suma + paso.peso, 0);
        let hecho = 0;
        for (let i = 0; i < seguimiento.paso; i++) {
            hecho += PASOS_ACTUALIZACION[i].peso;
        }
        const actual = PASOS_ACTUALIZACION[seguimiento.paso];
        if (actual && !seguimiento.resultado) {
            // curva que se acerca al final del paso sin llegar: solo el servidor dice cuando acaba
            const segundos = (Date.now() - seguimiento.inicioPaso) / 1000;
            hecho += actual.peso * Math.min(0.92, 1 - Math.exp(-segundos / actual.estimado));
        }
        return Math.min(99, Math.round((hecho / total) * 100));
    }

    function textoFase() {
        if (seguimiento.resultado) {
            return seguimiento.mensaje;
        }
        if (seguimiento.volviendo) {
            return "La version nueva no arranco: volviendo a la anterior...";
        }
        if (seguimiento.sinRespuesta) {
            return "Reiniciando... la web no responde mientras tanto";
        }
        const paso = PASOS_ACTUALIZACION[seguimiento.paso];
        return paso ? `${paso.texto}...` : "";
    }

    function estadoPaso(indice) {
        const { paso, resultado, volviendo } = seguimiento;
        if (indice < paso || (indice === paso && resultado === "ok")) {
            return "hecho";
        }
        if (indice === paso && (resultado === "fallo" || volviendo)) {
            return "fallo";
        }
        return indice === paso ? "actual" : "pendiente";
    }

    function crearPaso(paso, indice) {
        const estado = estadoPaso(indice);
        const elemento = document.createElement("li");
        elemento.className = `pasoActualizacion pasoActualizacion--${estado}`;
        if (estado === "actual") {
            elemento.setAttribute("aria-current", "step");
        }
        const texto = document.createElement("span");
        texto.textContent = paso.texto;
        const tiempo = document.createElement("span");
        tiempo.className = "tiempoPaso";
        const duracion = estado === "actual" ? Date.now() - seguimiento.inicioPaso : seguimiento.duraciones[indice];
        tiempo.textContent = duracion ? formatearTiempo(duracion) : "";
        elemento.append(texto, tiempo);
        return elemento;
    }

    function pintarProgreso() {
        const porcentaje = porcentajeProgreso();
        const fallo = seguimiento.resultado === "fallo";
        v.progreso.classList.toggle("progresoActualizacion--fin", seguimiento.resultado === "ok");
        v.progreso.classList.toggle("progresoActualizacion--error", fallo || seguimiento.volviendo);
        v.relleno.style.width = `${fallo ? 100 : porcentaje}%`;
        v.barra.setAttribute("aria-valuenow", String(porcentaje));
        v.fase.textContent = textoFase();
        const fin = seguimiento.resultado ? seguimiento.fin : Date.now();
        const transcurrido = formatearTiempo(fin - seguimiento.inicio);
        v.tiempo.textContent = seguimiento.resultado ? transcurrido : `${porcentaje} % · ${transcurrido}`;
        v.pasos.replaceChildren(...PASOS_ACTUALIZACION.map(crearPaso));
    }

    function empezarSeguimiento() {
        Object.assign(seguimiento, {
            activo: true,
            inicio: Date.now(),
            vistoEnMarcha: false,
            paso: -1,
            inicioPaso: Date.now(),
            duraciones: [],
            resultado: null,
            mensaje: "",
            volviendo: false,
            sinRespuesta: false,
        });
        irAPaso(INDICE_PASO.solicitud);
        v.progreso.hidden = false;
        v.actualizar.disabled = true;
        v.comprobar.disabled = true;
        pintarProgreso();
        seguimiento.reloj = setInterval(pintarProgreso, INTERVALO_REPINTADO_MS);
    }

    function terminarSeguimiento(ok, mensaje) {
        clearInterval(seguimiento.temporizador);
        clearInterval(seguimiento.reloj);
        if (ok) {
            irAPaso(INDICE_PASO.listo);
        }
        seguimiento.duraciones[seguimiento.paso] = Date.now() - seguimiento.inicioPaso;
        seguimiento.fin = Date.now();
        seguimiento.activo = false;
        seguimiento.resultado = ok ? "ok" : "fallo";
        seguimiento.mensaje = mensaje;
        pintarProgreso();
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
            panel = null;
        }
        if (panel && panel.enMarcha === undefined) {
            // la app responde, pero con un error (por ejemplo, el limite de peticiones): no es
            // un reinicio, asi que no mueve los pasos
            return;
        }
        if (!panel) {
            // el contenedor se esta recreando o el servicio reiniciando: el siguiente intento lo
            // resolvera. Si aun no se habia anunciado, el reinicio es la prueba de que ya va por ahi.
            seguimiento.sinRespuesta = true;
            if (seguimiento.paso >= INDICE_PASO.recogida && seguimiento.paso < INDICE_PASO.levantando) {
                irAPaso(INDICE_PASO.levantando);
            }
            return;
        }
        seguimiento.sinRespuesta = false;
        await pintarEstado(panel);
    }

    function avanzarConLaFase(fase) {
        if (!fase) {
            return false;
        }
        if (fase.fase === "volviendo") {
            seguimiento.volviendo = true;
            return false;
        }
        const indice = FASE_A_PASO[fase.fase];
        if (indice !== undefined) {
            irAPaso(indice);
        }
        return indice === INDICE_PASO.listo;
    }

    function avisarSiNadieLaRecoge(panel) {
        if (!panel.vigilanteVisto) {
            avisar(v.aviso, "El vigilante del servidor no da senales de vida: la peticion queda pendiente hasta que " +
                "este activo (sudo ./tools/actualizador/instalar-vigilante.sh en el servidor).");
        } else if (seguimiento.paso === INDICE_PASO.recogida && Date.now() - seguimiento.inicioPaso > RECOGIDA_LENTA_MS) {
            avisar(v.aviso, "El vigilante aun no ha recogido la peticion. Comprueba su temporizador en el servidor: " +
                "systemctl status webstools-actualizador.timer");
        } else {
            avisar(v.aviso, "");
        }
    }

    async function pintarEstado(panel) {
        // una consulta que llega tarde (el sondeo sigue mientras se espera a /healthz) no debe
        // volver a cerrar un seguimiento ya terminado
        if (!seguimiento.activo) {
            return;
        }
        if (panel.enMarcha) {
            seguimiento.vistoEnMarcha = true;
            if (avanzarConLaFase(panel.fase)) {
                await terminarConExito();
                return;
            }
            avisarSiNadieLaRecoge(panel);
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
        await terminarConExito();
    }

    async function terminarConExito() {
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
            // la peticion ya esta dentro: ahora le toca al vigilante del host pasar a recogerla
            irAPaso(INDICE_PASO.recogida);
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
