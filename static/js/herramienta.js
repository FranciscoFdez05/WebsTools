// Ejecucion y presentacion de una herramienta.
//
// Las APIs devuelven JSON plano (o un archivo). En vez de volcar el JSON tal cual, aqui se
// pinta como fichas legibles -claves como etiquetas, listas de objetos como tablas, booleanos
// como insignias y textos largos en bloques monoespaciados- con el JSON crudo siempre a un
// clic para quien lo prefiera, y con copiar/guardar sobre el resultado completo.

const LIMITE_TEXTO_EN_LINEA = 90;
const MAX_FILAS_TABLA = 250;
// por debajo de este numero de filas un filtro estorba mas de lo que ayuda
const MIN_FILAS_FILTRO = 8;

// siglas que quedan feas al capitalizarlas como una palabra normal
const SIGLAS = {
    md5: "MD5", sha1: "SHA1", sha256: "SHA256", sha512: "SHA512", crc32: "CRC32",
    ip: "IP", ipv4: "IPv4", ipv6: "IPv6", mac: "MAC", cidr: "CIDR", asn: "ASN", ttl: "TTL",
    dns: "DNS", spf: "SPF", dkim: "DKIM", dmarc: "DMARC", url: "URL", uri: "URI", id: "ID",
    api: "API", jwt: "JWT", hmac: "HMAC", rsa: "RSA", aes: "AES", pem: "PEM", exif: "EXIF",
    qr: "QR", pdf: "PDF", html: "HTML", css: "CSS", js: "JS", xml: "XML", json: "JSON",
    utc: "UTC", iso: "ISO", pe: "PE", sqlite: "SQLite", whois: "WHOIS",
    http: "HTTP", https: "HTTPS", urls: "URLs", axfr: "AXFR", nsfw: "NSFW", tcp: "TCP",
    cve: "CVE", cvss: "CVSS", epss: "EPSS", kev: "KEV", tls: "TLS", ips: "IPs",
    virustotal: "VirusTotal", abuseipdb: "AbuseIPDB",
};

document.addEventListener("DOMContentLoaded", () => {
    const botonDocumentacion = document.getElementById("botonDocumentacion");
    const documentacion = document.getElementById("documentacion");
    if (botonDocumentacion && documentacion) {
        botonDocumentacion.addEventListener("click", () => {
            documentacion.hidden = !documentacion.hidden;
            botonDocumentacion.setAttribute("aria-expanded", String(!documentacion.hidden));
        });
    }

    const formulario = document.getElementById("formHerramienta");
    if (!formulario) {
        return;
    }

    const panel = document.getElementById("panelResultado");
    const cuerpo = document.getElementById("cuerpoResultado");
    const estado = document.getElementById("estadoResultado");
    const botonEnviar = formulario.querySelector('button[type="submit"]');
    const botonLimpiar = document.getElementById("botonLimpiar");
    const botonVista = document.getElementById("botonVista");
    const botonCopiar = document.getElementById("botonCopiar");
    const botonDescargar = document.getElementById("botonDescargar");

    let ultimaRespuesta = null;
    let vistaJson = false;
    let urlDescargaActiva = null;

    // --- estado del panel -------------------------------------------------

    function marcarEstado(texto, modificador) {
        estado.textContent = texto;
        estado.className = modificador ? `estadoResultado estadoResultado--${modificador}` : "estadoResultado";
    }

    function mostrarAcciones(visible) {
        [botonVista, botonCopiar, botonDescargar].forEach((boton) => {
            boton.hidden = !visible;
        });
    }

    function liberarDescarga() {
        if (urlDescargaActiva) {
            URL.revokeObjectURL(urlDescargaActiva);
            urlDescargaActiva = null;
        }
    }

    function pintar(...nodos) {
        cuerpo.replaceChildren(...nodos);
    }

    function reiniciarPanel() {
        liberarDescarga();
        ultimaRespuesta = null;
        vistaJson = false;
        botonVista.textContent = "Ver JSON";
        mostrarAcciones(false);
        pintar(crearElemento("p", "vacioResultado", "Los resultados apareceran aqui."));
        marcarEstado("Sin ejecutar", "");
    }

    // --- validacion -------------------------------------------------------

    function marcarErrorCampo(control, mensaje) {
        const contenedor = control.closest(".campoFormulario");
        const aviso = contenedor ? contenedor.querySelector(".errorCampo") : null;
        if (!aviso) {
            return;
        }
        contenedor.classList.toggle("campoFormulario--error", Boolean(mensaje));
        aviso.textContent = mensaje;
        aviso.hidden = !mensaje;
    }

    function validarCampos() {
        let primerFallo = null;
        formulario.querySelectorAll("[data-requerido]").forEach((control) => {
            const vacio = control.type === "file" ? control.files.length === 0 : control.value.trim() === "";
            marcarErrorCampo(control, vacio ? "Este campo es obligatorio" : "");
            if (vacio && !primerFallo) {
                primerFallo = control;
            }
        });

        if (primerFallo) {
            primerFallo.focus();
            marcarEstado("Faltan campos obligatorios", "error");
        }
        return primerFallo === null;
    }

    // --- peticion ---------------------------------------------------------

    // los campos vacios no se envian: asi el servidor aplica el valor por defecto declarado en
    // su ruta en vez de recibir una cadena vacia
    function construirPeticion() {
        const datosFormulario = new FormData(formulario);
        const tieneArchivos = formulario.querySelector('input[type="file"]') !== null;

        if (tieneArchivos) {
            Array.from(datosFormulario.entries()).forEach(([clave, valor]) => {
                if (typeof valor === "string" && valor === "") {
                    datosFormulario.delete(clave);
                }
            });
            return { body: datosFormulario };
        }

        const datos = {};
        datosFormulario.forEach((valor, clave) => {
            if (valor !== "") {
                datos[clave] = valor;
            }
        });
        return { headers: { "Content-Type": "application/json" }, body: JSON.stringify(datos) };
    }

    // por debajo del --timeout 180 de gunicorn: si el servidor se cuelga, la pagina se libera antes
    const TIEMPO_MAXIMO_PETICION_MS = 170 * 1000;
    // el plazo cuenta tambien la subida: sin este margen, un archivo de varios GB se cortaba a medias
    const BYTES_SUBIDA_POR_MS = 1000;
    let peticionEnCurso = null;

    // root no tiene plazo (null); los demas, el fijo mas lo que tarde en subir el archivo
    function plazoPeticionMs() {
        if (formulario.dataset.sinLimites) {
            return null;
        }
        const bytesArchivos = Array.from(formulario.querySelectorAll('input[type="file"]'))
            .flatMap((control) => Array.from(control.files))
            .reduce((total, archivo) => total + archivo.size, 0);
        return TIEMPO_MAXIMO_PETICION_MS + Math.round(bytesArchivos / BYTES_SUBIDA_POR_MS);
    }

    // el error de una herramienta, con acceso directo a los limites si quien la usa es admin
    function crearAvisoHerramienta(titulo, detalle) {
        const aviso = crearAviso(titulo, detalle);
        if (formulario.dataset.limitesUrl) {
            const enlace = crearElemento("a", "botonSecundario botonSecundario--pequeno enlaceLimites", "Abrir Ajustes > Limites");
            enlace.href = formulario.dataset.limitesUrl;
            aviso.appendChild(enlace);
        }
        return aviso;
    }

    let cronometro = null;

    // mientras se ejecuta, el boton de enviar pasa a ser "Cancelar" en vez de quedar deshabilitado
    function bloquear(activo) {
        botonLimpiar.disabled = activo;
        botonEnviar.textContent = activo ? "Cancelar" : "Ejecutar";
        botonEnviar.classList.toggle("botonAccion--cancelar", activo);
        panel.classList.toggle("panelResultado--cargando", activo);
        panel.setAttribute("aria-busy", String(activo));
    }

    // las herramientas lentas (escaneos, descargas, whois) tardan segundos: ver el tiempo
    // corriendo distingue "sigue trabajando" de "se ha colgado"
    function iniciarCronometro(inicio) {
        detenerCronometro();
        cronometro = setInterval(() => {
            const segundos = Math.floor((performance.now() - inicio) / 1000);
            marcarEstado(`Ejecutando... ${segundos} s (Esc para cancelar)`, "cargando");
        }, 1000);
    }

    function detenerCronometro() {
        clearInterval(cronometro);
        cronometro = null;
    }

    // con el formulario y el resultado apilados (movil), el resultado queda fuera de la vista
    function llevarAlResultado() {
        const rectangulo = panel.getBoundingClientRect();
        const apilado = rectangulo.top >= formulario.getBoundingClientRect().bottom;
        if (apilado && rectangulo.top > window.innerHeight * 0.6) {
            panel.scrollIntoView({ behavior: "smooth", block: "start" });
        }
    }

    formulario.addEventListener("submit", async (evento) => {
        evento.preventDefault();
        if (peticionEnCurso) {
            peticionEnCurso.abort("cancelada");
            return;
        }
        if (!validarCampos()) {
            return;
        }
        // preajustes.js recuerda aqui los valores enviados para el boton Autocompletar
        formulario.dispatchEvent(new CustomEvent("herramienta:ejecutar"));

        const controlador = new AbortController();
        const plazoMs = plazoPeticionMs();
        const temporizador = plazoMs === null ? null : setTimeout(() => controlador.abort("tiempo"), plazoMs);
        peticionEnCurso = controlador;
        bloquear(true);
        marcarEstado("Ejecutando...", "cargando");
        const inicio = performance.now();
        iniciarCronometro(inicio);

        try {
            let peticion = construirPeticion();
            // una herramienta que transforma la entrada en el navegador antes de enviarla
            // (Compartir por QR cifra el archivo) registra aqui su funcion, como los renderizadores
            const preparador = (window.preparadoresPeticion || {})[formulario.dataset.toolSlug];
            if (preparador) {
                try {
                    peticion = await preparador(peticion);
                } catch (error) {
                    mostrarAcciones(false);
                    pintar(crearAviso("No se pudo preparar la peticion", error.message));
                    marcarEstado("Error", "error");
                    return;
                }
            }
            const respuesta = await fetch(formulario.dataset.apiUrl, {
                method: "POST",
                signal: controlador.signal,
                ...peticion,
            });
            await procesarRespuesta(respuesta, Math.round(performance.now() - inicio));
        } catch (error) {
            mostrarAcciones(false);
            if (controlador.signal.aborted) {
                const porTiempo = controlador.signal.reason === "tiempo";
                pintar(crearAviso(
                    porTiempo ? "La herramienta tardo demasiado" : "Ejecucion cancelada",
                    porTiempo ? `No hubo respuesta en ${Math.round(plazoMs / 1000)} s. Prueba con una entrada mas pequena.` : "Has cancelado la peticion.",
                ));
                marcarEstado(porTiempo ? "Tiempo agotado" : "Cancelada", "error");
            } else {
                pintar(crearAviso("No se pudo contactar con el servidor", error.message));
                marcarEstado("Sin conexion", "error");
            }
        } finally {
            clearTimeout(temporizador);
            detenerCronometro();
            peticionEnCurso = null;
            bloquear(false);
            llevarAlResultado();
        }
    });

    async function procesarRespuesta(respuesta, duracion) {
        const tipoContenido = respuesta.headers.get("Content-Type") || "";

        if (tipoContenido.includes("application/json")) {
            let datos;
            try {
                datos = await respuesta.json();
            } catch (error) {
                if (error.name === "AbortError") {
                    throw error;
                }
                // el servidor si respondio: no es un fallo de conexion sino un cuerpo truncado o roto
                mostrarAcciones(false);
                pintar(crearAviso("Respuesta no valida del servidor", `Estado ${respuesta.status}: el cuerpo no es un JSON valido.`));
                marcarEstado(`Error ${respuesta.status} - ${formatearDuracion(duracion)}`, "error");
                return;
            }
            guardarRespuesta(datos);
            if (respuesta.ok) {
                dibujarCuerpo();
                const tamano = formatearTamano(new Blob([ultimaRespuesta.texto]).size);
                marcarEstado(`OK - ${formatearDuracion(duracion)} - ${tamano}`, "ok");
            } else {
                pintar(crearAvisoHerramienta(tituloDeEstado(respuesta.status), datos.error || mensajeDeEstado(respuesta.status)));
                marcarEstado(`Error ${respuesta.status} - ${formatearDuracion(duracion)}`, "error");
            }
            return;
        }

        // el limitador de peticiones y los errores de Flask responden con HTML, no con JSON
        if (!respuesta.ok) {
            mostrarAcciones(false);
            pintar(crearAvisoHerramienta(tituloDeEstado(respuesta.status), mensajeDeEstado(respuesta.status)));
            marcarEstado(`Error ${respuesta.status} - ${formatearDuracion(duracion)}`, "error");
            return;
        }

        await pintarDescarga(respuesta, duracion);
    }

    async function pintarDescarga(respuesta, duracion) {
        const disposicion = respuesta.headers.get("Content-Disposition") || "";
        const coincidencia = disposicion.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
        const nombreArchivo = coincidencia ? decodeURIComponent(coincidencia[1]) : "archivo-descargado";
        const blob = await respuesta.blob();

        liberarDescarga();
        ultimaRespuesta = null;
        mostrarAcciones(false);
        urlDescargaActiva = URL.createObjectURL(blob);
        lanzarDescarga(urlDescargaActiva, nombreArchivo);

        const tarjeta = crearElemento("div", "tarjetaArchivo");
        tarjeta.appendChild(crearElemento("p", "tituloArchivo", "Archivo generado y descargado"));
        tarjeta.appendChild(crearListaDatos({
            nombre: nombreArchivo,
            tamano: formatearTamano(blob.size),
            tipo: blob.type || "desconocido",
        }));

        if (blob.type.startsWith("image/")) {
            const imagen = document.createElement("img");
            imagen.className = "previsualizacionArchivo";
            imagen.src = urlDescargaActiva;
            imagen.alt = `Previsualizacion de ${nombreArchivo}`;
            tarjeta.appendChild(imagen);
        }

        const enlace = crearElemento("a", "botonSecundario botonSecundario--pequeno", "Descargar de nuevo");
        enlace.href = urlDescargaActiva;
        enlace.download = nombreArchivo;
        tarjeta.appendChild(enlace);

        pintar(tarjeta);
        marcarEstado(`Archivo listo - ${formatearDuracion(duracion)}`, "ok");
    }

    // --- pintado del resultado -------------------------------------------

    function guardarRespuesta(datos) {
        ultimaRespuesta = { valor: datos, texto: JSON.stringify(datos, null, 2) };
        vistaJson = false;
        botonVista.textContent = "Ver JSON";
        mostrarAcciones(true);
    }

    function dibujarCuerpo() {
        if (!ultimaRespuesta) {
            return;
        }
        if (vistaJson) {
            pintar(crearElemento("pre", "bloqueTexto bloqueJson", ultimaRespuesta.texto));
            return;
        }
        // una herramienta con presentacion propia registra aqui su funcion (ver bip39.js)
        const renderizador = (window.renderizadoresResultado || {})[formulario.dataset.toolSlug];
        pintar(renderizador ? renderizador(ultimaRespuesta.valor) : crearValor(ultimaRespuesta.valor));
    }

    // --- acciones ---------------------------------------------------------

    botonVista.addEventListener("click", () => {
        vistaJson = !vistaJson;
        botonVista.textContent = vistaJson ? "Ver resultado" : "Ver JSON";
        dibujarCuerpo();
    });

    botonCopiar.addEventListener("click", async () => {
        if (!ultimaRespuesta) {
            return;
        }
        const copiado = await copiarTexto(ultimaRespuesta.texto);
        confirmarEnBoton(botonCopiar, copiado ? "Copiado" : "No se pudo copiar", "Copiar");
    });

    botonDescargar.addEventListener("click", () => {
        if (!ultimaRespuesta) {
            return;
        }
        const blob = new Blob([ultimaRespuesta.texto], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        lanzarDescarga(url, `${formulario.dataset.toolSlug}-${marcaDeTiempo()}.json`);
        URL.revokeObjectURL(url);
    });

    botonLimpiar.addEventListener("click", () => {
        formulario.reset();
        formulario.querySelectorAll(".campoFormulario--error").forEach((campo) => {
            campo.classList.remove("campoFormulario--error");
            campo.querySelector(".errorCampo").hidden = true;
        });
        formulario.querySelectorAll(".archivoElegido").forEach((etiqueta) => {
            etiqueta.textContent = "";
        });
        formulario.querySelectorAll("textarea").forEach(actualizarContador);
        reiniciarPanel();
        const primero = formulario.querySelector("input, textarea, select");
        if (primero) {
            primero.focus();
        }
    });

    // clic sobre un valor para copiarlo: hashes, claves y tokens se copian de uno en uno
    cuerpo.addEventListener("click", async (evento) => {
        const objetivo = evento.target.closest(".valorDato, .bloqueTexto");
        if (!objetivo || window.getSelection().toString()) {
            return;
        }
        const copiado = await copiarTexto(objetivo.textContent);
        objetivo.classList.toggle("valorCopiado", copiado);
        setTimeout(() => objetivo.classList.remove("valorCopiado"), 900);
    });

    function actualizarContador(area) {
        const contador = formulario.querySelector(`[data-contador-de="${area.name}"]`);
        if (!contador) {
            return;
        }
        const texto = area.value;
        const lineas = texto === "" ? 0 : texto.split("\n").length;
        contador.textContent = texto === ""
            ? ""
            : `${texto.length.toLocaleString("es-ES")} caracteres - ${lineas.toLocaleString("es-ES")} ${lineas === 1 ? "linea" : "lineas"}`;
    }

    formulario.addEventListener("input", (evento) => {
        if (evento.target.dataset.requerido) {
            marcarErrorCampo(evento.target, "");
        }
        if (evento.target.tagName === "TEXTAREA") {
            actualizarContador(evento.target);
        }
    });
    formulario.querySelectorAll("textarea").forEach(actualizarContador);

    // en Mac el atajo es Cmd y no Ctrl: el aviso debe decir la tecla que funciona
    const teclaModificadora = document.getElementById("teclaModificadora");
    if (teclaModificadora && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) {
        teclaModificadora.textContent = "Cmd";
    }

    // Esc cancela desde cualquier punto de la pagina, no solo con el foco en el formulario
    document.addEventListener("keydown", (evento) => {
        if (evento.key === "Escape" && peticionEnCurso) {
            peticionEnCurso.abort("cancelada");
        }
    });

    formulario.addEventListener("change", (evento) => {
        if (evento.target.type !== "file") {
            return;
        }
        const etiqueta = formulario.querySelector(`[data-archivo-de="${evento.target.name}"]`);
        const archivo = evento.target.files[0];
        if (etiqueta) {
            etiqueta.textContent = archivo ? `${archivo.name} (${formatearTamano(archivo.size)})` : "";
        }
    });

    // Ctrl+Enter ejecuta tambien desde un textarea, donde Enter escribe una linea nueva
    formulario.addEventListener("keydown", (evento) => {
        if ((evento.ctrlKey || evento.metaKey) && evento.key === "Enter") {
            evento.preventDefault();
            formulario.requestSubmit();
        }
    });

    const primerCampo = formulario.querySelector("input, textarea, select");
    if (primerCampo) {
        primerCampo.focus({ preventScroll: true });
    }
});

// --- ayudantes de presentacion --------------------------------------------

function crearElemento(etiqueta, clase, texto) {
    const elemento = document.createElement(etiqueta);
    if (clase) {
        elemento.className = clase;
    }
    if (texto !== undefined) {
        elemento.textContent = texto;
    }
    return elemento;
}

function crearAviso(titulo, detalle) {
    const aviso = crearElemento("div", "avisoError");
    aviso.appendChild(crearElemento("p", "tituloAviso", titulo));
    if (detalle) {
        aviso.appendChild(crearElemento("p", "detalleAviso", detalle));
    }
    return aviso;
}

function humanizarClave(clave) {
    const palabras = String(clave)
        .replace(/[_-]+/g, " ")
        .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);

    return palabras
        .map((palabra, indice) => {
            if (SIGLAS[palabra]) {
                return SIGLAS[palabra];
            }
            return indice === 0 ? palabra.charAt(0).toUpperCase() + palabra.slice(1) : palabra;
        })
        .join(" ");
}

function esObjetoPlano(valor) {
    return valor !== null && typeof valor === "object" && !Array.isArray(valor);
}

// un valor "de bloque" (tabla, lista, texto largo, objeto anidado) ocupa el ancho completo de
// la fila en vez de colocarse al lado de su etiqueta
function esValorDeBloque(valor) {
    if (Array.isArray(valor)) {
        return valor.length > 0;
    }
    if (esObjetoPlano(valor)) {
        return Object.keys(valor).length > 0;
    }
    return typeof valor === "string" && (valor.includes("\n") || valor.length > LIMITE_TEXTO_EN_LINEA);
}

function crearValor(valor) {
    if (valor === null || valor === undefined) {
        return crearElemento("span", "valorNulo", "sin dato");
    }
    if (typeof valor === "boolean") {
        return crearElemento("span", `insignia insignia--${valor ? "si" : "no"}`, valor ? "Si" : "No");
    }
    if (typeof valor === "number") {
        return crearElemento("span", "valorDato valorDato--numero", String(valor));
    }
    if (Array.isArray(valor)) {
        return crearLista(valor);
    }
    if (typeof valor === "object") {
        return crearListaDatos(valor);
    }
    return crearTexto(String(valor));
}

function crearTexto(texto) {
    if (texto === "") {
        return crearElemento("span", "valorNulo", "vacio");
    }

    if (/^https?:\/\/\S+$/i.test(texto)) {
        const enlace = crearElemento("a", "enlaceValor", texto);
        enlace.href = texto;
        enlace.target = "_blank";
        enlace.rel = "noopener noreferrer";
        return enlace;
    }

    if (texto.includes("\n") || texto.length > LIMITE_TEXTO_EN_LINEA) {
        const bloque = crearElemento("pre", "bloqueTexto", texto);
        bloque.title = "Clic para copiar";
        return bloque;
    }

    const valor = crearElemento("span", "valorDato", texto);
    valor.title = "Clic para copiar";
    return valor;
}

function crearLista(lista) {
    if (lista.length === 0) {
        return crearElemento("span", "valorNulo", "sin resultados");
    }
    if (lista.every(esObjetoPlano)) {
        return crearTabla(lista);
    }

    const listaHtml = crearElemento("ul", "listaValores");
    lista.forEach((elemento) => {
        const item = document.createElement("li");
        item.appendChild(crearValor(elemento));
        listaHtml.appendChild(item);
    });
    return listaHtml;
}

function crearTabla(filas) {
    const columnas = [];
    filas.forEach((fila) => {
        Object.keys(fila).forEach((columna) => {
            if (!columnas.includes(columna)) {
                columnas.push(columna);
            }
        });
    });

    const tabla = crearElemento("table", "tablaResultado");
    const cabecera = tabla.createTHead().insertRow();
    columnas.forEach((columna) => {
        const celda = document.createElement("th");
        celda.textContent = humanizarClave(columna);
        cabecera.appendChild(celda);
    });

    const cuerpoTabla = tabla.createTBody();
    filas.slice(0, MAX_FILAS_TABLA).forEach((fila) => {
        const filaHtml = cuerpoTabla.insertRow();
        columnas.forEach((columna) => {
            filaHtml.insertCell().appendChild(crearValor(fila[columna] === undefined ? null : fila[columna]));
        });
    });

    const contenedor = crearElemento("div", "contenedorTabla");
    contenedor.appendChild(crearBarraTabla(tabla, filas, columnas));
    contenedor.appendChild(tabla);
    if (filas.length > MAX_FILAS_TABLA) {
        contenedor.appendChild(crearElemento(
            "p",
            "notaTabla",
            `Mostrando ${MAX_FILAS_TABLA} de ${filas.length} filas. Usa "Ver JSON" o "Guardar .json" para el resto.`,
        ));
    }
    return contenedor;
}

// recuento, filtro de filas y copia en CSV: el CSV lleva todas las filas, tambien las que no
// se pintan por MAX_FILAS_TABLA, para pegarlo tal cual en una hoja de calculo
function crearBarraTabla(tabla, filas, columnas) {
    const barra = crearElemento("div", "barraTabla");
    const recuento = crearElemento("span", "recuentoTabla", `${filas.length} ${filas.length === 1 ? "fila" : "filas"}`);
    barra.appendChild(recuento);

    if (filas.length >= MIN_FILAS_FILTRO) {
        const filtro = crearElemento("input", "filtroTabla");
        filtro.type = "search";
        filtro.placeholder = "Filtrar filas...";
        filtro.setAttribute("aria-label", "Filtrar las filas de la tabla");
        filtro.autocomplete = "off";
        filtro.spellcheck = false;
        filtro.addEventListener("input", () => {
            const termino = filtro.value.trim().toLowerCase();
            const filasHtml = Array.from(tabla.tBodies[0].rows);
            let visibles = 0;
            filasHtml.forEach((fila) => {
                const coincide = termino === "" || fila.textContent.toLowerCase().includes(termino);
                fila.hidden = !coincide;
                visibles += coincide ? 1 : 0;
            });
            recuento.textContent = termino === ""
                ? `${filas.length} ${filas.length === 1 ? "fila" : "filas"}`
                : `${visibles} de ${filasHtml.length} filas`;
        });
        barra.appendChild(filtro);
    }

    const botonCsv = crearElemento("button", "botonSecundario botonSecundario--pequeno", "Copiar CSV");
    botonCsv.type = "button";
    botonCsv.addEventListener("click", async () => {
        const copiado = await copiarTexto(tablaACsv(filas, columnas));
        confirmarEnBoton(botonCsv, copiado ? "Copiado" : "No se pudo copiar", "Copiar CSV");
    });
    barra.appendChild(botonCsv);
    return barra;
}

function tablaACsv(filas, columnas) {
    const escapar = (valor) => {
        if (valor === null || valor === undefined) {
            return "";
        }
        const texto = typeof valor === "object" ? JSON.stringify(valor) : String(valor);
        return /[",\n\r]/.test(texto) ? `"${texto.replace(/"/g, '""')}"` : texto;
    };
    const lineas = [columnas.map(escapar).join(",")];
    filas.forEach((fila) => lineas.push(columnas.map((columna) => escapar(fila[columna])).join(",")));
    return lineas.join("\r\n");
}

function crearListaDatos(objeto) {
    const entradas = Object.entries(objeto);
    if (entradas.length === 0) {
        return crearElemento("span", "valorNulo", "sin datos");
    }

    const lista = crearElemento("dl", "listaDatos");
    entradas.forEach(([clave, valor]) => {
        const fila = crearElemento("div", esValorDeBloque(valor) ? "filaDato filaDato--bloque" : "filaDato");
        const etiqueta = crearElemento("dt", null, humanizarClave(clave));
        // un texto largo (clave PEM, certificado...) lleva su propio boton: el clic sobre el
        // bloque copia igual, pero no es evidente y el "Copiar" general copia el JSON entero
        if (typeof valor === "string" && esValorDeBloque(valor)) {
            etiqueta.classList.add("etiquetaConCopia");
            etiqueta.appendChild(crearBotonCopiarValor(valor));
        }
        fila.appendChild(etiqueta);
        const contenido = document.createElement("dd");
        contenido.appendChild(crearValor(valor));
        fila.appendChild(contenido);
        lista.appendChild(fila);
    });
    return lista;
}

function crearBotonCopiarValor(texto) {
    const boton = crearElemento("button", "botonSecundario botonSecundario--pequeno", "Copiar");
    boton.type = "button";
    boton.addEventListener("click", async () => {
        const copiado = await copiarTexto(texto);
        confirmarEnBoton(boton, copiado ? "Copiado" : "No se pudo copiar", "Copiar");
    });
    return boton;
}

// --- ayudantes varios ------------------------------------------------------

function tituloDeEstado(codigo) {
    if (codigo === 429) {
        return "Limite de peticiones alcanzado";
    }
    if (codigo === 413) {
        return "Archivo demasiado grande";
    }
    return `La herramienta devolvio un error (${codigo})`;
}

function mensajeDeEstado(codigo) {
    const mensajes = {
        400: "La peticion no es valida: revisa los datos introducidos.",
        404: "La ruta de esta herramienta no existe. Si acabas de anadirla, reinicia la aplicacion.",
        413: "El archivo supera el tamano maximo permitido (ajustable en Ajustes > Limites).",
        429: "Has superado el limite de peticiones por minuto. Espera un momento y vuelve a intentarlo.",
        500: "La herramienta ha fallado en el servidor. Revisa los logs del contenedor.",
    };
    return mensajes[codigo] || `El servidor respondio con el estado ${codigo}.`;
}

function formatearTamano(bytes) {
    if (bytes < 1024) {
        return `${bytes} B`;
    }
    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(1)} KB`;
    }
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatearDuracion(milisegundos) {
    if (milisegundos < 1000) {
        return `${milisegundos} ms`;
    }
    return `${(milisegundos / 1000).toFixed(milisegundos < 10000 ? 2 : 1)} s`;
}

function marcaDeTiempo() {
    return new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
}

function lanzarDescarga(url, nombreArchivo) {
    const enlace = document.createElement("a");
    enlace.href = url;
    enlace.download = nombreArchivo;
    document.body.appendChild(enlace);
    enlace.click();
    enlace.remove();
}

async function copiarTexto(texto) {
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(texto);
            return true;
        }
    } catch (error) {
        // servida por http en la LAN no hay Clipboard API: se cae al metodo antiguo
    }

    const area = document.createElement("textarea");
    area.value = texto;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const copiado = document.execCommand("copy");
    area.remove();
    return copiado;
}

function confirmarEnBoton(boton, mensaje, textoOriginal) {
    boton.textContent = mensaje;
    boton.disabled = true;
    setTimeout(() => {
        boton.textContent = textoOriginal;
        boton.disabled = false;
    }, 1200);
}
