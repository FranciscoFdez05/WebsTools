// Usuarios con certificado de cliente, dentro del panel HTTPS de Ajustes. Usa pedirJson() de
// actualizacion.js y pintarEstado() de ajustes.js, que se cargan antes.
//
// El .p12 llega en base64 dentro del JSON junto a su contrasena: el servidor no guarda la clave
// del usuario, asi que esta es la unica ocasion de descargarlo. Ver clientes_tls.py.

document.addEventListener("DOMContentLoaded", () => {
    const seccion = document.getElementById("seccionHttps");
    if (seccion && document.getElementById("bloqueClientesHttps")) {
        prepararCertificadosCliente(seccion);
    }
});

function prepararCertificadosCliente(seccion) {
    const urls = seccion.dataset;
    const elementos = {
        nombre: document.getElementById("nombreClienteHttps"),
        crear: document.getElementById("botonCrearClienteHttps"),
        exigir: document.getElementById("botonExigirClienteHttps"),
        noExigir: document.getElementById("botonNoExigirClienteHttps"),
        estado: document.getElementById("estadoClientesHttps"),
        password: document.getElementById("passwordClienteHttps"),
        valorPassword: document.getElementById("valorPasswordClienteHttps"),
        lista: document.getElementById("listaClientesHttps"),
    };

    function postJson(url, datos) {
        return pedirJson(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(datos || {}),
        });
    }

    function urlDeUsuario(plantilla, id) {
        return plantilla.replace("__ID__", encodeURIComponent(id));
    }

    function textoUsuario(usuario) {
        if (usuario.revocado) {
            return `${usuario.nombre}: revocado el ${usuario.revocado.slice(0, 10)}`;
        }
        if (!usuario.vigente) {
            return `${usuario.nombre}: caducado el ${usuario.caduca.slice(0, 10)}`;
        }
        const aviso = usuario.caducaPronto ? " (caduca pronto: crea otro y revoca este)" : "";
        return `${usuario.nombre}: caduca el ${usuario.caduca.slice(0, 10)}, quedan ${usuario.dias} dias${aviso}`;
    }

    function botonUsuario(texto, alPulsar) {
        const boton = document.createElement("button");
        boton.type = "button";
        boton.className = "botonSecundario botonPequeno";
        boton.textContent = texto;
        accion(boton, alPulsar);
        return boton;
    }

    function pintarLista(clientes) {
        elementos.lista.textContent = "";
        clientes.usuarios.forEach((usuario) => {
            const item = document.createElement("li");
            item.className = usuario.vigente ? "clienteHttps" : "clienteHttps clienteHttps--inactivo";
            const texto = document.createElement("span");
            // textContent: el nombre lo escribe el usuario y no se debe interpretar como HTML
            texto.textContent = textoUsuario(usuario);
            texto.title = `Huella SHA-256: ${usuario.huella}`;
            item.append(texto);
            if (usuario.vigente) {
                item.append(botonUsuario("Revocar", () => revocar(usuario)));
            } else {
                item.append(botonUsuario("Quitar de la lista", () => borrar(usuario)));
            }
            elementos.lista.append(item);
        });
    }

    function pintar(estado) {
        const clientes = estado.clientes;
        pintarLista(clientes);
        elementos.exigir.hidden = clientes.exigir || clientes.vigentes === 0;
        elementos.noExigir.hidden = !clientes.exigir;

        let mensaje;
        if (clientes.exigido) {
            mensaje = estado.activado
                ? `El HTTPS exige certificado de cliente: ${clientes.vigentes} usuario(s) pueden entrar.`
                : "Se exigira certificado de cliente en cuanto se active el HTTPS.";
        } else if (clientes.exigir) {
            mensaje = "Exigido, pero sin ningun certificado vigente: no se aplica hasta crear un usuario.";
        } else if (clientes.usuarios.length) {
            mensaje = "El HTTPS no pide certificado de cliente. Instala el de cada usuario y despues exigelo.";
        } else {
            mensaje = "Sin usuarios: el HTTPS no pide certificado de cliente.";
        }
        pintarEstado(elementos.estado, mensaje, clientes.exigir && !clientes.exigido);
    }

    function descargarP12(base64, fichero) {
        const binario = atob(base64);
        const bytes = new Uint8Array(binario.length);
        for (let i = 0; i < binario.length; i += 1) {
            bytes[i] = binario.charCodeAt(i);
        }
        const url = URL.createObjectURL(new Blob([bytes], { type: "application/x-pkcs12" }));
        const enlace = document.createElement("a");
        enlace.href = url;
        enlace.download = fichero;
        document.body.append(enlace);
        enlace.click();
        enlace.remove();
        // diferido: algunos navegadores aun no han empezado la descarga al volver de click()
        setTimeout(() => URL.revokeObjectURL(url), 10000);
    }

    async function cargar() {
        const { cuerpo } = await pedirJson(urls.estadoUrl);
        if (cuerpo && cuerpo.clientes) {
            pintar(cuerpo);
        }
    }

    async function revocar(usuario) {
        if (!window.confirm(`Revocar el certificado de ${usuario.nombre}? Dejara de poder entrar por HTTPS.`)) {
            return;
        }
        const { cuerpo, error } = await postJson(urlDeUsuario(urls.revocarClienteUrl, usuario.id));
        if (error) {
            pintarEstado(elementos.estado, error, true);
            return;
        }
        pintar(cuerpo);
    }

    async function borrar(usuario) {
        const { cuerpo, error } = await postJson(urlDeUsuario(urls.borrarClienteUrl, usuario.id));
        if (error) {
            pintarEstado(elementos.estado, error, true);
            return;
        }
        pintar(cuerpo);
    }

    async function cambiarExigencia(exigir) {
        const { cuerpo, error } = await postJson(urls.exigirClienteUrl, { exigir });
        if (error) {
            pintarEstado(elementos.estado, error, true);
            return;
        }
        pintar(cuerpo);
    }

    function accion(boton, funcion) {
        boton.addEventListener("click", async () => {
            boton.disabled = true;
            try {
                await funcion();
            } catch (error) {
                pintarEstado(elementos.estado, `Error de red: ${error.message}`, true);
            } finally {
                boton.disabled = false;
            }
        });
    }

    accion(elementos.crear, async () => {
        pintarEstado(elementos.estado, "Creando el usuario y su certificado...", false);
        const { cuerpo, error } = await postJson(urls.crearClienteUrl, { nombre: elementos.nombre.value });
        if (error) {
            pintarEstado(elementos.estado, error, true);
            return;
        }
        descargarP12(cuerpo.p12, cuerpo.fichero);
        elementos.valorPassword.textContent = cuerpo.password;
        elementos.password.hidden = false;
        elementos.nombre.value = "";
        pintar(cuerpo.estado);
        pintarEstado(
            elementos.estado,
            `Certificado de ${cuerpo.usuario.nombre} descargado (${cuerpo.fichero}). Apunta la contrasena: no se vuelve a mostrar.`,
            false,
        );
    });

    accion(elementos.exigir, async () => {
        const aviso =
            "Exigir certificado de cliente en el HTTPS? Quien no tenga uno instalado no podra entrar por HTTPS " +
            "(el puerto HTTP sigue abierto). Comprueba antes que el tuyo funciona.";
        if (window.confirm(aviso)) {
            await cambiarExigencia(true);
        }
    });

    accion(elementos.noExigir, () => cambiarExigencia(false));

    cargar().catch((error) => pintarEstado(elementos.estado, `Error de red: ${error.message}`, true));
}
