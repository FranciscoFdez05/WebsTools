// Cifrado de extremo a extremo de Compartir por QR, comun a quien comparte (compartir-qr.js)
// y a quien recoge (compartido.js).
//
// Formato del archivo que guarda el servidor:
//     IV (12 bytes) || AES-256-GCM( longitud de cabecera (uint32 big endian) || cabecera JSON || archivo )
// La cabecera lleva nombre, tipo y tamano: van dentro del cifrado para que el servidor no vea
// ni como se llama el archivo. GCM autentica: un byte cambiado o una clave equivocada hacen
// fallar el descifrado en vez de entregar basura.
//
// La clave va en el fragmento de la URL (#k=...), en base64url. El navegador no envia nunca
// el fragmento al servidor, ni en la peticion ni en la cabecera Referer.

(function () {
    "use strict";

    const ALGORITMO = "AES-GCM";
    const BITS_CLAVE = 256;
    const BYTES_IV = 12;
    const BYTES_LONGITUD_CABECERA = 4;
    const PARAMETRO_CLAVE = "k";
    // tipo MIME razonable (texto/subtipo); cualquier otra cosa se descarga como binario
    const RE_TIPO_MIME = /^[\w.+-]+\/[\w.+-]+$/;

    class ErrorCifrado extends Error {}

    function exigirWebCrypto() {
        if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
            throw new ErrorCifrado(
                "Este navegador solo cifra y descifra en una pagina segura. Abre WebsTools por HTTPS " +
                "(Ajustes > HTTPS) o como http://localhost en el propio servidor.",
            );
        }
    }

    function aBase64Url(bytes) {
        let binario = "";
        bytes.forEach((byte) => {
            binario += String.fromCharCode(byte);
        });
        return btoa(binario).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function deBase64Url(texto) {
        const normal = texto.replace(/-/g, "+").replace(/_/g, "/");
        const binario = atob(normal + "=".repeat((4 - (normal.length % 4)) % 4));
        return Uint8Array.from(binario, (caracter) => caracter.charCodeAt(0));
    }

    async function cifrarArchivo(archivo) {
        exigirWebCrypto();
        const clave = await crypto.subtle.generateKey({ name: ALGORITMO, length: BITS_CLAVE }, true, ["encrypt"]);
        const cabecera = new TextEncoder().encode(JSON.stringify({
            nombre: archivo.name,
            tipo: archivo.type,
            tamano: archivo.size,
        }));
        const contenido = new Uint8Array(await archivo.arrayBuffer());

        const claro = new Uint8Array(BYTES_LONGITUD_CABECERA + cabecera.length + contenido.length);
        new DataView(claro.buffer).setUint32(0, cabecera.length);
        claro.set(cabecera, BYTES_LONGITUD_CABECERA);
        claro.set(contenido, BYTES_LONGITUD_CABECERA + cabecera.length);

        const iv = crypto.getRandomValues(new Uint8Array(BYTES_IV));
        const cifrado = await crypto.subtle.encrypt({ name: ALGORITMO, iv }, clave, claro);
        const claveCruda = new Uint8Array(await crypto.subtle.exportKey("raw", clave));
        return {
            blob: new Blob([iv, cifrado], { type: "application/octet-stream" }),
            clave: aBase64Url(claveCruda),
        };
    }

    async function descifrarArchivo(datos, claveBase64Url) {
        exigirWebCrypto();
        let claveCruda;
        try {
            claveCruda = deBase64Url(claveBase64Url);
        } catch (error) {
            throw new ErrorCifrado("La clave del enlace esta incompleta o mal copiada");
        }
        if (claveCruda.length !== BITS_CLAVE / 8) {
            throw new ErrorCifrado("La clave del enlace esta incompleta o mal copiada");
        }
        const clave = await crypto.subtle.importKey("raw", claveCruda, { name: ALGORITMO }, false, ["decrypt"]);
        const bytes = new Uint8Array(datos);

        let claro;
        try {
            claro = new Uint8Array(await crypto.subtle.decrypt(
                { name: ALGORITMO, iv: bytes.subarray(0, BYTES_IV) },
                clave,
                bytes.subarray(BYTES_IV),
            ));
        } catch (error) {
            throw new ErrorCifrado("No se pudo descifrar: la clave no corresponde a este archivo o el archivo esta danado");
        }

        const largoCabecera = new DataView(claro.buffer).getUint32(0);
        const inicioContenido = BYTES_LONGITUD_CABECERA + largoCabecera;
        const cabecera = JSON.parse(new TextDecoder().decode(claro.subarray(BYTES_LONGITUD_CABECERA, inicioContenido)));
        const tipo = RE_TIPO_MIME.test(cabecera.tipo || "") ? cabecera.tipo : "application/octet-stream";
        return {
            nombre: String(cabecera.nombre || "archivo-compartido"),
            blob: new Blob([claro.subarray(inicioContenido)], { type: tipo }),
        };
    }

    function claveDelFragmento(fragmento) {
        return new URLSearchParams(fragmento.replace(/^#/, "")).get(PARAMETRO_CLAVE) || "";
    }

    function fragmentoConClave(clave) {
        return `#${PARAMETRO_CLAVE}=${clave}`;
    }

    window.cifradoCompartido = {
        ErrorCifrado,
        cifrarArchivo,
        descifrarArchivo,
        claveDelFragmento,
        fragmentoConClave,
    };
})();
