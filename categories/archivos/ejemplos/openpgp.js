// Uso: npm install openpgp
// CONTRASENA=... node descifrar.mjs archivo.gpg salida
import { readFile, writeFile } from "node:fs/promises";
import * as openpgp from "openpgp";

const mensaje = await openpgp.readMessage({ binaryMessage: await readFile(process.argv[2]) });
const { data } = await openpgp.decrypt({ message: mensaje, passwords: [process.env.CONTRASENA], format: "binary" });
await writeFile(process.argv[3], data);
