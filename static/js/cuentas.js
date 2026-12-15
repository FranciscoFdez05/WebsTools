// Panel Ajustes > Cuentas: crear, listar y gestionar las cuentas de acceso limitado, y el
// interruptor "Exigir inicio de sesion". Usa pedirJsonAjustes() y pintarEstado() de ajustes.js,
// que se carga antes. Todo lo decide el servidor (cuentas.py): cada respuesta trae el estado
// completo y el panel se repinta con el.

document.addEventListener("DOMContentLoaded", () => {
    const seccion = document.getElementById("seccionCuentas");
    if (seccion) {
        prepararCuentas(seccion);
    }
});

function prepararCuentas(seccion) {
    const urlBase = seccion.dataset.apiUrl;
    const estado = document.getElementById("estadoCuentas");
    const lista = document.getElementById("listaCuentas");
    const exigir = document.getElementById("exigirSesionCuentas");
    const formulario = document.getElementById("formularioCuenta");
    const campos = {
        nombre: document.getElementById("nombreCuenta"),
        password: document.getElementById("passwordCuentaNueva"),
        limite: document.getElementById("limiteCuentaNueva"),
    };

    function postJson(url, datos) {
        return pedirJsonAjustes(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(datos || {}),
        });
    }

    function urlDeCuenta(nombre, accion) {
        return `${urlBase}/${encodeURIComponent(nombre)}/${accion}`;
    }

    function crearBoton(texto, clase, alPulsar) {
        const boton = document.createElement("button");
        boton.type = "button";
        boton.className = `${clase} botonSecundario--pequeno`;
        boton.textContent = texto;
        boton.addEventListener("click", alPulsar);
        return boton;
    }

    // la fila de una cuenta: limite editable en el sitio y acciones; la de contrasena se
    // despliega debajo para no mostrar nunca la contrasena en un prompt() del navegador
    function filaCuenta(cuenta, maxUploadMb) {
        const fila = document.createElement("tr");

        const celdaNombre = document.createElement("td");
        celdaNombre.textContent = cuenta.nombre;

        const celdaLimite = document.createElement("td");
        const limite = document.createElement("input");
        limite.type = "number";
        limite.min = "1";
        limite.max = campos.limite.max;
        limite.step = "1";
        limite.value = cuenta.limiteSubidaMb;
        limite.className = "campoLimiteCuenta";
        limite.setAttribute("aria-label", `Subida maxima de ${cuenta.nombre} en MB`);
        celdaLimite.append(limite);
        if (cuenta.limiteEfectivoMb < cuenta.limiteSubidaMb) {
            const nota = document.createElement("span");
            nota.className = "notaLimiteCuenta";
            nota.textContent = `se aplican ${cuenta.limiteEfectivoMb} (limite global ${maxUploadMb})`;
            celdaLimite.append(nota);
        }

        const celdaCreada = document.createElement("td");
        celdaCreada.textContent = new Date(cuenta.creada).toLocaleString();

        const celdaAcciones = document.createElement("td");
        celdaAcciones.className = "accionesCuenta";

        const filaPassword = document.createElement("tr");
        filaPassword.hidden = true;
        const celdaPassword = document.createElement("td");
        celdaPassword.colSpan = 4;
        const password = document.createElement("input");
        password.type = "password";
        password.autocomplete = "new-password";
        password.minLength = 8;
        password.placeholder = `Contrasena nueva para ${cuenta.nombre} (minimo 8)`;
        password.className = "campoPasswordCuenta";
        celdaPassword.append(
            password,
            crearBoton("Guardar contrasena", "botonAccion", async () => {
                await enviar(urlDeCuenta(cuenta.nombre, "password"), { password: password.value }, "Guardando la contrasena...");
            }),
        );
        filaPassword.append(celdaPassword);

        celdaAcciones.append(
            crearBoton("Guardar limite", "botonSecundario", () => {
                enviar(urlDeCuenta(cuenta.nombre, "limite"), { limiteSubidaMb: Number(limite.value) }, "Guardando el limite...");
            }),
            crearBoton("Contrasena", "botonSecundario", () => {
                filaPassword.hidden = !filaPassword.hidden;
                if (!filaPassword.hidden) {
                    password.focus();
                }
            }),
            crearBoton("Borrar", "botonSecundario botonPeligro", () => {
                if (window.confirm(`Se borrara la cuenta ${cuenta.nombre} y se cerraran sus sesiones. Continuar?`)) {
                    enviar(urlDeCuenta(cuenta.nombre, "borrar"), {}, "Borrando...");
                }
            }),
        );

        fila.append(celdaNombre, celdaLimite, celdaCreada, celdaAcciones);
        return [fila, filaPassword];
    }

    function pintar(cuerpo) {
        exigir.checked = cuerpo.exigirSesion;
        exigir.disabled = false;
        lista.textContent = "";
        cuerpo.cuentas.forEach((cuenta) => lista.append(...filaCuenta(cuenta, cuerpo.maxUploadMb)));
        if (cuerpo.mensaje) {
            pintarEstado(estado, cuerpo.mensaje, false);
        } else {
            pintarEstado(estado, cuerpo.cuentas.length ? "" : "Todavia no hay ninguna cuenta.", false);
        }
    }

    // nunca lanza (pedirJsonAjustes devuelve el error): los botones no se quedan bloqueados
    async function enviar(url, datos, mensajeEspera) {
        seccion.querySelectorAll("button, input").forEach((elemento) => { elemento.disabled = true; });
        pintarEstado(estado, mensajeEspera, false);
        const { cuerpo, error } = await postJson(url, datos);
        seccion.querySelectorAll("button, input").forEach((elemento) => { elemento.disabled = false; });
        if (error) {
            pintarEstado(estado, error, true);
            // el interruptor vuelve a lo que de verdad hay guardado
            if (cuerpo && cuerpo.exigirSesion !== undefined) {
                exigir.checked = cuerpo.exigirSesion;
            }
            return false;
        }
        pintar(cuerpo);
        return true;
    }

    async function cargar() {
        const { cuerpo, error } = await pedirJsonAjustes(urlBase);
        if (error) {
            pintarEstado(estado, error, true);
            return;
        }
        pintar(cuerpo);
    }

    exigir.addEventListener("change", async () => {
        const activar = exigir.checked;
        if (activar && !window.confirm("Quien no tenga cuenta dejara de poder usar la web. Continuar?")) {
            exigir.checked = false;
            return;
        }
        const ok = await enviar(seccion.dataset.exigirUrl, { exigir: activar }, "Guardando...");
        if (!ok) {
            exigir.checked = !activar;
        }
    });

    formulario.addEventListener("submit", async (evento) => {
        evento.preventDefault();
        const ok = await enviar(
            formulario.dataset.apiUrl,
            { nombre: campos.nombre.value, password: campos.password.value, limiteSubidaMb: Number(campos.limite.value) },
            "Creando la cuenta...",
        );
        if (ok) {
            campos.nombre.value = "";
            campos.password.value = "";
        }
    });

    cargar();
}
