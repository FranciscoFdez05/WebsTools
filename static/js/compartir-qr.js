// "Compartir por QR": cifra el archivo en el navegador antes de enviarlo y pinta el QR con la
// URL de recogida y la clave tras el #. Usa cifrado-compartido.js y qr.js, y de herramienta.js
// reutiliza crearElemento, crearAviso, crearListaDatos, copiarTexto, confirmarEnBoton y
// formatearTamano.

(function () {
    "use strict";

    const SLUG = "compartir-qr";
    const TEXTO_BOTON_COPIAR = "Copiar enlace";
    const TEXTO_BOTON_RETIRAR = "Dejar de compartir";
    // el cifrado viaja con un nombre generico: el real va dentro, cifrado
    const NOMBRE_CIFRADO = "cifrado.bin";
    const HOSTS_LOCALES = new Set(["localhost", "127.0.0.1", "[::1]"]);

    // la clave nace en el navegador y no esta en la respuesta del servidor: se guarda aqui
    // para poder volver a pintar el QR al alternar entre resultado y JSON
    let clavePendiente = null;
    const clavesPorId = new Map();

    async function prepararCompartirQr(peticion) {
        const datos = peticion.body;
        const archivo = datos.get("archivo");
        if (!(archivo instanceof File)) {
            throw new Error("Elige un archivo para compartir");
        }
        const { blob, clave } = await window.cifradoCompartido.cifrarArchivo(archivo);
        datos.set("archivo", blob, NOMBRE_CIFRADO);
        clavePendiente = clave;
        return { body: datos };
    }

    function origenParaElQr(resultado) {
        // en HTTPS el movil puede abrir el mismo origen; en HTTP no podria descifrar, asi que
        // se usa el HTTPS de Ajustes si esta activo
        if (window.location.protocol === "https:") {
            return { origen: window.location.origin, seguro: true };
        }
        if (resultado.origenHttps) {
            return { origen: resultado.origenHttps, seguro: true };
        }
        return { origen: window.location.origin, seguro: false };
    }

    function crearAvisos(origen, seguro) {
        const avisos = [];
        if (!seguro) {
            avisos.push(crearAviso(
                "El movil necesitara HTTPS",
                "El enlace es HTTP y el navegador del movil no descifra en una pagina sin HTTPS. Activa el HTTPS en Ajustes > HTTPS e instala su CA en el movil.",
            ));
        }
        if (HOSTS_LOCALES.has(new URL(origen).host.replace(/:\d+$/, ""))) {
            avisos.push(crearAviso(
                "El enlace apunta a este equipo",
                "Abriste WebsTools como localhost: otro aparato no puede llegar a esa direccion. Abrelo por la IP del servidor o activa el HTTPS.",
            ));
        }
        return avisos;
    }

    function crearBotonCopiar(url) {
        const boton = crearElemento("button", "botonSecundario botonSecundario--pequeno", TEXTO_BOTON_COPIAR);
        boton.type = "button";
        boton.addEventListener("click", async () => {
            const copiado = await copiarTexto(url);
            confirmarEnBoton(boton, copiado ? "Copiado" : "No se pudo copiar", TEXTO_BOTON_COPIAR);
        });
        return boton;
    }

    function crearBotonRetirar(resultado, tarjeta) {
        const boton = crearElemento("button", "botonSecundario botonSecundario--pequeno", TEXTO_BOTON_RETIRAR);
        boton.type = "button";
        boton.addEventListener("click", async () => {
            boton.disabled = true;
            try {
                const respuesta = await fetch(`/descargas/api/compartido/${encodeURIComponent(resultado.id)}/borrar`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ token: resultado.tokenBorrado }),
                });
                const datos = await respuesta.json().catch(() => ({}));
                clavesPorId.delete(resultado.id);
                tarjeta.replaceChildren(respuesta.ok
                    ? crearAviso("Archivo retirado", "El enlace del QR ya no funciona y el cifrado se ha borrado del servidor.")
                    : crearAviso("No se pudo retirar", datos.error || `Estado ${respuesta.status}`));
            } catch (error) {
                boton.disabled = false;
                window.alert(`No se pudo contactar con el servidor: ${error.message}`);
            }
        });
        return boton;
    }

    function pintarCompartirQr(resultado) {
        if (clavePendiente && !clavesPorId.has(resultado.id)) {
            clavesPorId.set(resultado.id, clavePendiente);
            clavePendiente = null;
        }
        const clave = clavesPorId.get(resultado.id);
        if (!clave) {
            return crearAviso("Clave no disponible", "La clave solo existe en la pestana que cifro el archivo. Vuelve a compartirlo.");
        }

        const { origen, seguro } = origenParaElQr(resultado);
        const url = `${origen}${resultado.rutaRecogida}${window.cifradoCompartido.fragmentoConClave(clave)}`;

        const tarjeta = crearElemento("div", "tarjetaCompartirQr");
        const figura = crearElemento("figure", "figuraQr");
        const svg = window.crearSvgQr(url);
        svg.setAttribute("aria-label", "Codigo QR con el enlace de descarga y su clave");
        figura.append(svg, crearElemento("figcaption", "", "Escanealo con la camara del movil"));

        const enlace = crearElemento("code", "enlaceCompartido", url);
        const acciones = crearElemento("div", "accionesCompartirQr");
        acciones.append(crearBotonCopiar(url), crearBotonRetirar(resultado, tarjeta));

        tarjeta.append(
            figura,
            ...crearAvisos(origen, seguro),
            enlace,
            crearListaDatos({
                caduca: new Date(resultado.caduca * 1000).toLocaleString(),
                descargas: resultado.descargasRestantes === null ? "ilimitadas hasta que caduque" : String(resultado.descargasRestantes),
                tamanoCifrado: formatearTamano(resultado.tamano),
            }),
            crearElemento("p", "notaCompartirQr", "Quien tenga el QR o el enlace completo puede descargar el archivo. La clave va tras el # y no llega al servidor."),
            acciones,
        );
        return tarjeta;
    }

    window.preparadoresPeticion = { ...(window.preparadoresPeticion || {}), [SLUG]: prepararCompartirQr };
    window.renderizadoresResultado = { ...(window.renderizadoresResultado || {}), [SLUG]: pintarCompartirQr };
})();
