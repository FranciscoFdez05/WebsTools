// Uso: go mod init descifrar && go get golang.org/x/crypto/scrypt
// CONTRASENA=... go run descifrar.go archivo.cifrado salida
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"log"
	"os"

	"golang.org/x/crypto/scrypt"
)

func main() {
	datos, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	// firma (4) | version (1) | sal (16) | nonce (12) | cuerpo
	if len(datos) < 51 || !bytes.HasPrefix(datos, []byte("WTSC\x01")) {
		log.Fatal("No es un archivo .cifrado de WebsTools")
	}

	clave, err := scrypt.Key([]byte(os.Getenv("CONTRASENA")), datos[5:21], 1<<17, 8, 1, 32)
	if err != nil {
		log.Fatal(err)
	}
	bloque, err := aes.NewCipher(clave)
	if err != nil {
		log.Fatal(err)
	}
	gcm, err := cipher.NewGCM(bloque)
	if err != nil {
		log.Fatal(err)
	}
	cuerpo, err := gcm.Open(nil, datos[21:33], datos[33:], datos[:33])
	if err != nil {
		log.Fatal("Contrasena incorrecta o archivo danado")
	}

	// el cuerpo empieza por el nombre original: longitud (2) y texto UTF-8
	inicio := 2 + int(binary.BigEndian.Uint16(cuerpo))
	fmt.Printf("Nombre original: %q\n", cuerpo[2:inicio])
	if err := os.WriteFile(os.Args[2], cuerpo[inicio:], 0o600); err != nil {
		log.Fatal(err)
	}
}
