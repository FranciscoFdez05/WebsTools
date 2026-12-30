// Uso (Go 1.24 o superior): CONTRASENA=... go run descifrar.go archivo.enc salida
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"log"
	"os"
)

const (
	bytesClave  = @BYTES_CLAVE@
	iteraciones = @ITERACIONES@
)

func main() {
	datos, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if len(datos) < 32 || len(datos)%16 != 0 || !bytes.HasPrefix(datos, []byte("Salted__")) {
		log.Fatal("No es un archivo de openssl enc")
	}

	material, err := pbkdf2.Key(sha256.New, os.Getenv("CONTRASENA"), datos[8:16], iteraciones, bytesClave+16)
	if err != nil {
		log.Fatal(err)
	}
	bloque, err := aes.NewCipher(material[:bytesClave])
	if err != nil {
		log.Fatal(err)
	}
	claro := datos[16:]
	cipher.NewCBCDecrypter(bloque, material[bytesClave:]).CryptBlocks(claro, claro)

	relleno := int(claro[len(claro)-1])
	if relleno < 1 || relleno > 16 || !bytes.HasSuffix(claro, bytes.Repeat([]byte{byte(relleno)}, relleno)) {
		log.Fatal("Contrasena incorrecta o archivo danado")
	}
	if err := os.WriteFile(os.Args[2], claro[:len(claro)-relleno], 0o600); err != nil {
		log.Fatal(err)
	}
}
