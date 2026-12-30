// Uso: CONTRASENA=... node descifrar.js archivo.cifrado salida
const crypto = require("node:crypto");
const fs = require("node:fs");

const datos = fs.readFileSync(process.argv[2]);
// firma (4) | version (1) | sal (16) | nonce (12) | cuerpo | etiqueta GCM (16)
if (datos.toString("latin1", 0, 5) !== "WTSC\x01") {
    throw new Error("No es un archivo .cifrado de WebsTools");
}

const clave = crypto.scryptSync(process.env.CONTRASENA, datos.subarray(5, 21), 32, { N: 2 ** 17, r: 8, p: 1, maxmem: 2 ** 28 });
const descifrador = crypto.createDecipheriv("aes-256-gcm", clave, datos.subarray(21, 33));
descifrador.setAAD(datos.subarray(0, 33));
descifrador.setAuthTag(datos.subarray(-16));
const cuerpo = Buffer.concat([descifrador.update(datos.subarray(33, -16)), descifrador.final()]);

// el cuerpo empieza por el nombre original: longitud (2) y texto UTF-8
const inicio = 2 + cuerpo.readUInt16BE(0);
console.log("Nombre original:", JSON.stringify(cuerpo.toString("utf8", 2, inicio)));
fs.writeFileSync(process.argv[3], cuerpo.subarray(inicio));
