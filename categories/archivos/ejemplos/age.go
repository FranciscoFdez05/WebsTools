// Uso: go mod init descifrar && go get filippo.io/age
// CONTRASENA=... go run descifrar.go archivo.age salida
package main

import (
	"io"
	"log"
	"os"

	"filippo.io/age"
)

func main() {
	archivo, err := os.Open(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer archivo.Close()

	identidad, err := age.NewScryptIdentity(os.Getenv("CONTRASENA"))
	if err != nil {
		log.Fatal(err)
	}
	lector, err := age.Decrypt(archivo, identidad)
	if err != nil {
		log.Fatal(err)
	}
	claro, err := io.ReadAll(lector)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[2], claro, 0o600); err != nil {
		log.Fatal(err)
	}
}
