// Metricas de la cabecera: recursos y uptime del servidor, su IP publica, la prueba de velocidad
// de su conexion y la latencia de este navegador hasta WebTools, que tambien marca si la app
// responde (punto verde o rojo de la IP). Los datos salen de /api/estado/* (estado_routes.py).
//
// Solo se refresca con la pestana visible: con varias abiertas, cada una preguntaria al
// servidor cada pocos segundos para nada.

// /proc se lee en microsegundos y la IP publica va cacheada: refrescar a menudo apenas cuesta
const INTERVALO_SISTEMA_MS = 5 * 1000;
const INTERVALO_LATENCIA_MS = 10 * 1000;
// /healthz recorre el catalogo: si tarda mas que esto se da la app por caida
const TIMEOUT_LATENCIA_MS = 5000;
const DURACION_AVISO_ERROR_MS = 6000;
// visible -> emborronada -> oculta, para hacer capturas o compartir pantalla sin ensenar la IP.
// Es cosa de quien mira, asi que se guarda en su navegador y no en el servidor
const CLAVE_PRIVACIDAD_IP = "webstools.privacidadIp";
const MODOS_PRIVACIDAD_IP = ["visible", "emborronada", "oculta"];
const ACCION_PRIVACIDAD_IP = { visible: "mostrarla", emborronada: "emborronarla", oculta: "ocultarla" };

// undefined hasta la primera respuesta de /api/estado/sistema; null si no trajo IP
let ultimaIpPublica;
let modoPrivacidadIp = leerModoPrivacidadIp();

document.addEventListener("DOMContentLoaded", () => {
    const recursos = document.getElementById("estadoRecursos");
    if (!recursos) {
        return;
    }
    const velocidad = document.getElementById("estadoVelocidad");
    const latencia = document.getElementById("estadoLatencia");

    document.getElementById("estadoIp").addEventListener("click", alternarPrivacidadIp);
    pintarPastillaIp();
    repetirConPestanaVisible(() => refrescarSistema(recursos.dataset.apiUrl), INTERVALO_SISTEMA_MS);
    repetirConPestanaVisible(() => medirLatencia(latencia.dataset.saludUrl), INTERVALO_LATENCIA_MS);
    cargarUltimaVelocidad(velocidad);
    velocidad.addEventListener("click", () => lanzarPruebaVelocidad(velocidad));

    // el navegador avisa antes que el ping cuando se cae la red local
    window.addEventListener("offline", () => marcarConexion(false, "Este equipo no tiene conexion de red"));
    window.addEventListener("online", () => medirLatencia(latencia.dataset.saludUrl));
});

function repetirConPestanaVisible(tarea, intervaloMs) {
    tarea();
    setInterval(() => {
        if (document.visibilityState === "visible") {
            tarea();
        }
    }, intervaloMs);
    // al volver a la pestana el dato puede tener minutos: se refresca sin esperar al intervalo
    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") {
            tarea();
        }
    });
}

async function pedirJson(url, opciones) {
    const respuesta = await fetch(url, { cache: "no-store", ...opciones });
    let cuerpo = null;
    try {
        cuerpo = await respuesta.json();
    } catch (error) {
        // un proxy o un 502 de Caddy devuelven HTML: se trata como respuesta sin datos
    }
    return { ok: respuesta.ok, cuerpo };
}

function escribir(id, texto) {
    const elemento = document.getElementById(id);
    if (elemento) {
        elemento.textContent = texto;
    }
}

/* --- recursos, uptime e IP publica ----------------------------------------------------- */

async function refrescarSistema(url) {
    try {
        const { ok, cuerpo } = await pedirJson(url);
        if (ok && cuerpo) {
            pintarRecursos(cuerpo);
            pintarUptime(cuerpo);
            pintarIp(cuerpo.ipPublica);
        }
    } catch (error) {
        // sin respuesta lo cuenta ya la latencia (punto rojo); aqui se conservan los ultimos datos
    }
}

function pintarRecursos(datos) {
    const recursos = document.getElementById("estadoRecursos");
    // en sistemas sin /proc (Windows en desarrollo) solo llega el disco: no merece la pastilla
    if (datos.cpuPorcentaje === null && datos.ramPorcentaje === null) {
        recursos.hidden = true;
        return;
    }
    escribir("estadoCpu", formatearPorcentaje(datos.cpuPorcentaje));
    escribir("estadoRam", formatearPorcentaje(datos.ramPorcentaje));
    escribir("estadoDisco", formatearPorcentaje(datos.discoPorcentaje));
    recursos.title = [
        `RAM: ${formatearBytes(datos.ramUsadaBytes)} de ${formatearBytes(datos.ramTotalBytes)}`,
        `Disco: ${formatearBytes(datos.discoUsadoBytes)} de ${formatearBytes(datos.discoTotalBytes)}`,
    ].join("\n");
    marcarNivel(recursos, Math.max(datos.cpuPorcentaje ?? 0, datos.ramPorcentaje ?? 0, datos.discoPorcentaje ?? 0));
    recursos.hidden = false;
}

// pastilla en amarillo o rojo cuando algun recurso va justo, para verlo sin leer las cifras
function marcarNivel(elemento, porcentaje) {
    elemento.classList.toggle("pastillaEstado--aviso", porcentaje >= 80 && porcentaje < 95);
    elemento.classList.toggle("pastillaEstado--critico", porcentaje >= 95);
}

function pintarUptime(datos) {
    const uptime = document.getElementById("estadoUptime");
    const segundos = datos.uptimeHostSegundos ?? datos.uptimeAppSegundos;
    escribir("estadoUptimeValor", formatearDuracion(segundos));
    const lineas = [`WebTools: ${formatearDuracion(datos.uptimeAppSegundos)}`];
    if (datos.uptimeHostSegundos !== null) {
        lineas.unshift(`Servidor: ${formatearDuracion(datos.uptimeHostSegundos)}`);
    }
    uptime.title = `Tiempo encendido\n${lineas.join("\n")}`;
    uptime.hidden = false;
}

function pintarIp(ipPublica) {
    ultimaIpPublica = ipPublica?.ip ? ipPublica : null;
    pintarPastillaIp();
}

function pintarPastillaIp() {
    const pastilla = document.getElementById("estadoIp");
    // la IP del cliente se guarda una vez: el title se reescribe en cada refresco
    pastilla.dataset.titleOriginal ??= pastilla.title;
    pastilla.classList.toggle("ipPublica--emborronada", modoPrivacidadIp === "emborronada");
    const ayuda = `Clic para ${ACCION_PRIVACIDAD_IP[siguienteModoPrivacidadIp()]}`;
    if (modoPrivacidadIp === "oculta") {
        // fuera del DOM, no solo tapada: asi tampoco sale al copiar ni en el aria-label
        escribir("estadoIpValor", "oculta");
    } else {
        escribir("estadoIpValor", ultimaIpPublica?.ip ?? "-");
    }
    if (modoPrivacidadIp !== "visible") {
        // ni la IP del servidor ni la del cliente: el tooltip tambien sale en las capturas
        pastilla.title = `IP publica ${modoPrivacidadIp}\n${ayuda}`;
        return;
    }
    if (ultimaIpPublica === undefined) {
        pastilla.title = `${pastilla.dataset.titleOriginal}\n${ayuda}`;
    } else if (ultimaIpPublica === null) {
        pastilla.title = `No se pudo obtener la IP publica del servidor\n${pastilla.dataset.titleOriginal}\n${ayuda}`;
    } else {
        const pais = ultimaIpPublica.pais ? ` (${ultimaIpPublica.pais})` : "";
        pastilla.title = `IP con la que el servidor sale a Internet${pais}\n${pastilla.dataset.titleOriginal}\n${ayuda}`;
    }
}

function siguienteModoPrivacidadIp() {
    const indice = MODOS_PRIVACIDAD_IP.indexOf(modoPrivacidadIp);
    return MODOS_PRIVACIDAD_IP[(indice + 1) % MODOS_PRIVACIDAD_IP.length];
}

function alternarPrivacidadIp() {
    modoPrivacidadIp = siguienteModoPrivacidadIp();
    try {
        localStorage.setItem(CLAVE_PRIVACIDAD_IP, modoPrivacidadIp);
    } catch (error) {
        // almacenamiento no disponible: el modo dura hasta recargar la pagina
    }
    pintarPastillaIp();
}

function leerModoPrivacidadIp() {
    try {
        const guardado = localStorage.getItem(CLAVE_PRIVACIDAD_IP);
        // localStorage es editable a mano: un valor desconocido vuelve a visible
        return MODOS_PRIVACIDAD_IP.includes(guardado) ? guardado : "visible";
    } catch (error) {
        return "visible";
    }
}

/* --- latencia y estado online/offline -------------------------------------------------- */

async function medirLatencia(url) {
    const controlador = new AbortController();
    const temporizador = setTimeout(() => controlador.abort(), TIMEOUT_LATENCIA_MS);
    const inicio = performance.now();
    try {
        const respuesta = await fetch(url, { cache: "no-store", signal: controlador.signal });
        const milisegundos = Math.round(performance.now() - inicio);
        // 503 significa que el proceso responde pero sin catalogo: cuenta como caida
        if (!respuesta.ok) {
            marcarConexion(false, `WebTools responde con error ${respuesta.status}`);
            return;
        }
        escribir("estadoLatenciaValor", `${milisegundos} ms`);
        document.getElementById("estadoLatencia").hidden = false;
        marcarConexion(true);
    } catch (error) {
        marcarConexion(false, "WebTools no responde");
    } finally {
        clearTimeout(temporizador);
    }
}

function marcarConexion(enLinea, motivo) {
    const pastilla = document.getElementById("estadoIp");
    pastilla.classList.toggle("ipPublica--caida", !enLinea);
    if (enLinea) {
        pastilla.removeAttribute("aria-label");
    } else {
        pastilla.setAttribute("aria-label", `${pastilla.textContent.trim()}. ${motivo}`);
    }
    const latencia = document.getElementById("estadoLatencia");
    if (!enLinea) {
        escribir("estadoLatenciaValor", "sin respuesta");
        latencia.hidden = false;
    }
    latencia.classList.toggle("pastillaEstado--critico", !enLinea);
}

/* --- prueba de velocidad --------------------------------------------------------------- */

async function cargarUltimaVelocidad(boton) {
    try {
        const { ok, cuerpo } = await pedirJson(boton.dataset.apiUrl);
        if (ok && cuerpo) {
            pintarVelocidad(boton, cuerpo.resultado);
        }
    } catch (error) {
        // sin resultado previo el boton se queda con guiones, que ya invitan a medir
    }
}

async function lanzarPruebaVelocidad(boton) {
    if (boton.disabled) {
        return;
    }
    boton.disabled = true;
    boton.classList.add("pastillaVelocidad--midiendo");
    escribir("estadoBajada", "...");
    escribir("estadoSubida", "...");
    boton.title = "Midiendo la velocidad del servidor (unos 20 segundos)";
    try {
        const { ok, cuerpo } = await pedirJson(boton.dataset.apiUrl, { method: "POST" });
        if (ok && cuerpo) {
            pintarVelocidad(boton, cuerpo.resultado);
        } else {
            await mostrarErrorVelocidad(boton, cuerpo?.error || "No se pudo medir la velocidad");
        }
    } catch (error) {
        await mostrarErrorVelocidad(boton, "WebTools no responde");
    } finally {
        boton.disabled = false;
        boton.classList.remove("pastillaVelocidad--midiendo");
    }
}

// vuelve a pintar el ultimo resultado bueno, que sigue valiendo, y deja el boton en rojo un
// momento con el motivo en el title
async function mostrarErrorVelocidad(boton, mensaje) {
    await cargarUltimaVelocidad(boton);
    boton.title = `${mensaje}\n\n${boton.title}`;
    boton.classList.add("pastillaEstado--critico");
    setTimeout(() => boton.classList.remove("pastillaEstado--critico"), DURACION_AVISO_ERROR_MS);
}

function pintarVelocidad(boton, resultado) {
    if (!resultado) {
        escribir("estadoBajada", "-");
        escribir("estadoSubida", "-");
        boton.title = "Medir la velocidad de Internet del servidor";
        return;
    }
    escribir("estadoBajada", formatearMbps(resultado.bajadaMbps));
    escribir("estadoSubida", formatearMbps(resultado.subidaMbps));
    const fecha = new Date(resultado.medidoEn).toLocaleString();
    boton.title = [
        "Velocidad de Internet del servidor",
        `Bajada ${resultado.bajadaMbps} Mbps, subida ${resultado.subidaMbps} Mbps`,
        `Ping ${resultado.latenciaMs} ms, jitter ${resultado.jitterMs} ms`,
        `Medido: ${fecha}`,
        "Pulsa para medir otra vez",
    ].join("\n");
}

/* --- formatos ------------------------------------------------------------------------- */

function formatearPorcentaje(valor) {
    return valor === null || valor === undefined ? "-" : `${Math.round(valor)}%`;
}

function formatearMbps(valor) {
    // por encima de 100 el decimal es ruido y alarga la pastilla
    return valor >= 100 ? String(Math.round(valor)) : valor.toFixed(1);
}

function formatearBytes(bytes) {
    if (bytes === null || bytes === undefined) {
        return "-";
    }
    const unidades = ["B", "KB", "MB", "GB", "TB"];
    let valor = bytes;
    let indice = 0;
    while (valor >= 1024 && indice < unidades.length - 1) {
        valor /= 1024;
        indice += 1;
    }
    return `${valor.toFixed(indice < 3 ? 0 : 1)} ${unidades[indice]}`;
}

function formatearDuracion(segundos) {
    if (segundos === null || segundos === undefined) {
        return "-";
    }
    const dias = Math.floor(segundos / 86400);
    const horas = Math.floor((segundos % 86400) / 3600);
    const minutos = Math.floor((segundos % 3600) / 60);
    if (dias > 0) {
        return `${dias}d ${horas}h`;
    }
    if (horas > 0) {
        return `${horas}h ${minutos}m`;
    }
    return `${minutos}m`;
}
