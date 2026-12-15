// Pagina de recogida de Compartir por QR: descarga el cifrado, lo descifra con la clave del
// fragmento de la URL (#k=...) y entrega el archivo original. Usa cifrado-compartido.js.

(function () {
    "use strict";

    function marcar(estado, texto, ok = false) {
        estado.textContent = texto;
        estado.classList.toggle("estadoRecogida--ok", ok);
    }

    async function leerError(respuesta) {
        const datos = await respuesta.json().catch(() => ({}));
        return datos.error || `El servidor respondio con el estado ${respuesta.status}`;
    }

    function entregar(enlace, archivo) {
        if (enlace.href) {
            URL.revokeObjectURL(enlace.href);
        }
        enlace.href = URL.createObjectURL(archivo.blob);
        enlace.download = archivo.nombre;
        enlace.hidden = false;
        enlace.click();
    }

    function iniciar() {
        const panel = document.getElementById("panelRecogida");
        const boton = document.getElementById("botonRecoger");
        const estado = document.getElementById("estadoRecogida");
        const enlace = document.getElementById("enlaceRecogido");
        if (!panel || !boton || !estado || !enlace || !panel.dataset.id) {
            return;
        }

        const caduca = document.getElementById("caducaRecogida");
        if (caduca && caduca.dataset.unix) {
            caduca.textContent = new Date(Number(caduca.dataset.unix) * 1000).toLocaleString();
        }

        const { cifradoCompartido } = window;
        const clave = cifradoCompartido.claveDelFragmento(window.location.hash);
        if (!clave) {
            boton.disabled = true;
            marcar(estado, "El enlace no trae la clave (la parte que empieza por #k=). Escanea el QR otra vez o pide el enlace completo.");
            return;
        }
        if (!window.isSecureContext) {
            boton.disabled = true;
            marcar(estado, "Para descifrar hace falta abrir esta pagina por HTTPS. Pide a quien lo comparte que active el HTTPS de WebsTools.");
            return;
        }

        boton.addEventListener("click", async () => {
            boton.disabled = true;
            marcar(estado, "Descargando el archivo cifrado...");
            try {
                const respuesta = await fetch(`/descargas/api/compartido/${encodeURIComponent(panel.dataset.id)}/datos`, { method: "POST" });
                if (!respuesta.ok) {
                    throw new Error(await leerError(respuesta));
                }
                marcar(estado, "Descifrando en este navegador...");
                const archivo = await cifradoCompartido.descifrarArchivo(await respuesta.arrayBuffer(), clave);
                entregar(enlace, archivo);
                marcar(estado, `Listo: ${archivo.nombre}. Si no se guardo solo, pulsa "Guardar de nuevo".`, true);
                // la clave ya no hace falta: se quita de la barra de direcciones para que no
                // quede a la vista ni se comparta al copiar la URL
                window.history.replaceState(null, "", window.location.pathname);
            } catch (error) {
                marcar(estado, error.message);
                boton.disabled = false;
            }
        });
    }

    document.addEventListener("DOMContentLoaded", iniciar);
})();
