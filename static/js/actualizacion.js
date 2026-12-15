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
// que la barra de "comprobando" se vea aunque GitHub conteste al instante: un parpadeo no dice
// que se haya preguntado de verdad
const COMPROBACION_MINIMA_MS = 600;

const NOTA_ANTES_DE_ACTUALIZAR = "La actualizacion la hace el vigilante del servidor: trae los cambios, reconstruye, " +
    "reinicia y vuelve atras si la version nueva no arranca. Durante un par de minutos la web no responde.";
const NOTA_ACTUALIZANDO = "Puedes cerrar esta ventana: la actualizacion sigue en el servidor y el boton de la version " +
    "de la cabecera la vuelve a abrir.";
const AVISO_SIN_VIGILANTE = "El vigilante del servidor no da senales de vida: la peticion queda pendiente hasta que " +
    "este activo (sudo ./tools/actualizador/instalar-vigilante.sh en el servidor).";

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
        detalle: id("ventanaDetalle"),
        nota: id("ventanaNota"),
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
    // ultimo estado del vigilante que se ha leido; null sin sesion en Ajustes, que es quien lo ve
    let panelConocido = null;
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

    // Devuelve el mensaje de error si no se pudo comprobar, o null si fue bien
    async function comprobar(forzar) {
        p.comprobar.disabled = true;
        v.comprobar.disabled = true;
        p.estado.textContent = "Comprobando...";
        try {
            const url = forzar ? `${popup.dataset.apiUrl}?forzar=1` : popup.dataset.apiUrl;
            const { cuerpo, error } = await pedirJson(url);
            if (!cuerpo || cuerpo.versionInstalada === undefined) {
                p.estado.textContent = "";
                const mensaje = error || "No se pudo comprobar la version";
                avisar(p.aviso, mensaje);
                return mensaje;
            }
            info = cuerpo;
            comprobado = true;
            sincronizarAvisoCabecera(info.hayActualizacion ? info.versionDisponible : null);
            await consultarPanel();
            pintarPopup();
            return null;
        } catch (error) {
            p.estado.textContent = "";
            const mensaje = `Error de red: ${error.message}`;
            avisar(p.aviso, mensaje);
            return mensaje;
        } finally {
            p.comprobar.disabled = false;
            v.comprobar.disabled = false;
        }
    }

    // "Comprobar versiones" abre la ventana en el momento: primero se ve que esta preguntando y
    // despues que hay publicado y que trae
    async function comprobarEnVentana() {
        if (seguimiento.activo) {
            abrirVentana(true);
            return;
        }
        seguimiento.resultado = null;
        pintarComprobando();
        mostrarVentana();
        const [error] = await Promise.all([
            comprobar(true),
            new Promise((resolver) => setTimeout(resolver, COMPROBACION_MINIMA_MS)),
        ]);
        v.progreso.classList.remove("progresoActualizacion--comprobando");
        v.progreso.hidden = true;
        v.pasos.hidden = false;
        pintarVentana();
        if (error) {
            v.resumen.textContent = "No se pudo comprobar la version publicada.";
            avisar(v.aviso, error);
        }
    }

    // el aviso de la cabecera guarda su respuesta una hora: sin esto seguiria anunciando una
    // version ya instalada, o callando una recien comprobada
    function sincronizarAvisoCabecera(version) {
        guardarCache(version);
        const aviso = document.getElementById("avisoActualizacion");
        if (aviso) {
            aviso.hidden = !version;
            pintar(aviso, version);
        }
    }

    // Estado del vigilante. Solo lo puede leer quien tiene sesion en Ajustes: sin ella ni se pide
    async function consultarPanel() {
        panelConocido = null;
        if (!info || !info.sesionAjustes) {
            return;
        }
        try {
            const { cuerpo } = await pedirJson(ventana.dataset.estadoUrl);
            panelConocido = cuerpo && cuerpo.enMarcha !== undefined ? cuerpo : null;
        } catch (error) {
            // no saber como esta el vigilante no impide ensenar que version hay
        }
    }

    function hayActualizacionEnCurso() {
        return seguimiento.activo || Boolean(panelConocido && panelConocido.enMarcha);
    }

    function pintarPopup() {
        p.ultima.textContent = info.versionDisponible ? `v${info.versionDisponible}` : "-";
        p.etiqueta.hidden = !info.versionDisponible;
        p.etiqueta.textContent = info.hayActualizacion ? "Nueva" : "Al dia";
        p.etiqueta.classList.toggle("etiquetaVersion--nueva", Boolean(info.hayActualizacion));
        boton.classList.toggle("versionCabecera--nueva", Boolean(info.hayActualizacion));
        pintarBotonPopup();
        avisar(p.aviso, info.error);
        p.estado.textContent = info.comprobado ? `Comprobado: ${info.comprobado.replace("T", " ")}` : "";
    }

    function pintarBotonPopup() {
        const enCurso = hayActualizacionEnCurso();
        p.actualizar.hidden = !enCurso && !(info && info.hayActualizacion);
        p.actualizar.textContent = enCurso ? "Ver como va" : "Actualizar ahora";
    }

    function pintarComprobando() {
        v.publicada.textContent = "...";
        v.resumen.textContent = "Consultando la version publicada en GitHub...";
        v.progreso.classList.remove("progresoActualizacion--fin", "progresoActualizacion--error");
        v.progreso.classList.add("progresoActualizacion--comprobando");
        v.progreso.hidden = false;
        v.pasos.hidden = true;
        v.relleno.style.width = "";
        // sin valor, un lector de pantalla la anuncia como progreso indeterminado
        v.barra.removeAttribute("aria-valuenow");
        v.fase.textContent = "Comprobando...";
        v.tiempo.textContent = "";
        avisar(v.aviso, "");
        avisar(v.detalle, "");
        v.novedadesCaja.hidden = true;
        v.actualizar.hidden = true;
        v.recargar.hidden = true;
    }

    function pintarBotonActualizar() {
        const alDia = Boolean(info.versionDisponible) && !info.hayActualizacion;
        // al dia se puede reconstruir la misma version (cambiar .env, rehacer una imagen rota),
        // pero no es lo que se espera que se pulse: boton secundario y solo con sesion
        v.actualizar.hidden = alDia && !info.sesionAjustes;
        v.actualizar.disabled = false;
        v.actualizar.className = alDia ? "botonSecundario" : "botonAccion";
        if (!info.sesionAjustes) {
            // sin sesion el boton lleva al formulario de acceso en vez de fallar con un 401
            v.actualizar.textContent = "Entrar para actualizar";
        } else if (alDia) {
            v.actualizar.textContent = "Reinstalar igualmente";
        } else {
            v.actualizar.textContent = info.hayActualizacion ? `Actualizar a la v${info.versionDisponible}` : "Actualizar";
        }
    }

    function pintarVentana() {
        // con una actualizacion en curso o recien acabada manda la lista de pasos
        if (!info || seguimiento.activo || seguimiento.resultado) {
            return;
        }
        v.publicada.textContent = info.versionDisponible ? `v${info.versionDisponible}` : "-";
        v.recargar.hidden = true;
        v.comprobar.hidden = false;
        v.nota.textContent = NOTA_ANTES_DE_ACTUALIZAR;
        avisar(v.detalle, "");
        pintarBotonActualizar();

        if (info.hayActualizacion) {
            const cuantas = (info.novedades || []).length;
            const detras = cuantas > 1 ? ` (${cuantas} versiones por delante)` : "";
            v.resumen.textContent = `Hay una version nueva: pasaras de v${info.versionInstalada} a v${info.versionDisponible}${detras}.`;
        } else if (info.versionDisponible) {
            v.resumen.textContent = "Estas en la ultima version publicada.";
        } else {
            v.resumen.textContent = "No se sabe que version hay publicada.";
        }

        if (info.error) {
            avisar(v.aviso, info.error);
        } else if (info.hayActualizacion && !info.sesionAjustes) {
            avisar(v.aviso, "Actualizar necesita la contrasena de Ajustes: entra y vuelve a abrir esta ventana.");
        } else if (panelConocido && !panelConocido.vigilanteVisto) {
            avisar(v.aviso, AVISO_SIN_VIGILANTE);
        } else {
            avisar(v.aviso, "");
        }

        pintarNovedades(info.novedades || []);
    }

    function pintarNovedades(novedades) {
        v.novedades.replaceChildren();
        v.novedadesCaja.hidden = novedades.length === 0;
        novedades.forEach((novedad, indice) => {
            const bloque = document.createElement("details");
            bloque.className = "novedadVersion";
            // la mas nueva abierta; las intermedias, a un clic
            bloque.open = indice === 0;
            const titulo = document.createElement("summary");
            titulo.className = "versionNovedad";
            titulo.textContent = `v${novedad.version}${novedad.fecha ? ` - ${novedad.fecha}` : ""}`;
            const texto = document.createElement("div");
            pintarMarkdown(texto, novedad.texto || "");
            bloque.append(titulo, texto);
            v.novedades.append(bloque);
        });
    }

    /* --- apertura y cierre ----------------------------------------------------------- */

    async function abrirPopup(abierto) {
        popup.hidden = !abierto;
        boton.setAttribute("aria-expanded", String(abierto));
        if (!abierto) {
            return;
        }
        if (!comprobado) {
            comprobar(false);
            return;
        }
        // puede haberse pedido una actualizacion desde otra pestana desde la ultima vez
        if (!seguimiento.activo) {
            await consultarPanel();
        }
        pintarBotonPopup();
    }

    function mostrarVentana() {
        abrirPopup(false);
        ventana.hidden = false;
        document.body.classList.add("sinScroll");
        v.cerrar.focus();
    }

    function abrirVentana(abierta) {
        if (!abierta) {
            ventana.hidden = true;
            document.body.classList.remove("sinScroll");
            return;
        }
        // pedida desde otra pestana, o pagina recargada a mitad: se retoma desde lo que diga el servidor
        if (!seguimiento.activo && hayActualizacionEnCurso()) {
            retomarSeguimiento(panelConocido);
        } else {
            pintarVentana();
        }
        mostrarVentana();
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
        v.actualizar.hidden = true;
        v.comprobar.hidden = true;
        v.recargar.hidden = true;
        v.resumen.textContent = "Instalando en el servidor...";
        v.nota.textContent = NOTA_ACTUALIZANDO;
        avisar(v.aviso, "");
        avisar(v.detalle, "");
        // durante la instalacion mandan los pasos: las novedades siguen a mano, plegadas
        v.novedades.querySelectorAll("details").forEach((bloque) => {
            bloque.open = false;
        });
        pintarProgreso();
        seguimiento.reloj = setInterval(pintarProgreso, INTERVALO_REPINTADO_MS);
    }

    function retomarSeguimiento(panel) {
        v.publicada.textContent = info && info.versionDisponible ? `v${info.versionDisponible}` : "-";
        pintarNovedades((info && info.novedades) || []);
        empezarSeguimiento();
        seguimiento.inicio = Date.now() - (panel.solicitadaHaceSegundos || 0) * 1000;
        irAPaso(INDICE_PASO.recogida);
        seguimiento.temporizador = setInterval(consultarEstado, INTERVALO_ESTADO_MS);
        pintarEstado(panel);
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
        panelConocido = null;
        pintarProgreso();
        pintarBotonPopup();
        v.comprobar.hidden = ok;
        v.recargar.hidden = !ok;
        v.actualizar.hidden = ok;
        v.actualizar.disabled = false;
        v.actualizar.className = "botonAccion";
        v.actualizar.textContent = "Reintentar";
        if (!ok) {
            v.resumen.textContent = "La actualizacion no se ha completado.";
            v.nota.textContent = NOTA_ANTES_DE_ACTUALIZAR;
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
            avisar(v.aviso, AVISO_SIN_VIGILANTE);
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
            terminarSeguimiento(false, "La actualizacion fallo.");
            avisar(v.aviso, "La actualizacion fallo. Esto es lo que dijo el script en el servidor:");
            avisar(v.detalle, (panel.ultimoResultado.salida || "").trim() || "Sin detalle.");
            v.detalle.scrollTop = v.detalle.scrollHeight;
            return;
        }
        await terminarConExito();
    }

    async function terminarConExito() {
        const nueva = await versionEnMarcha();
        avisar(v.aviso, "");
        sincronizarAvisoCabecera(null);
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
    p.comprobar.addEventListener("click", comprobarEnVentana);
    p.actualizar.addEventListener("click", () => abrirVentana(true));
    v.comprobar.addEventListener("click", comprobarEnVentana);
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
