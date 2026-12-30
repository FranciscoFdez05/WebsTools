// Uso: go mod init descifrar && go get github.com/ProtonMail/go-crypto/openpgp
// CONTRASENA=... go run descifrar.go archivo.gpg salida
package main

import (
	"errors"
	"io"
	"log"
	"os"

	"github.com/ProtonMail/go-crypto/openpgp"
)

func main() {
	archivo, err := os.Open(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer archivo.Close()

	intentado := false
	pedirContrasena := func([]openpgp.Key, bool) ([]byte, error) {
		// se vuelve a llamar si la contrasena no vale
		if intentado {
			return nil, errors.New("contrasena incorrecta")
		}
		intentado = true
		return []byte(os.Getenv("CONTRASENA")), nil
	}
	mensaje, err := openpgp.ReadMessage(archivo, openpgp.EntityList{}, pedirContrasena, nil)
	if err != nil {
		log.Fatal(err)
	}
	// la integridad se comprueba al llegar al final: no uses los datos si ReadAll falla
	claro, err := io.ReadAll(mensaje.UnverifiedBody)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[2], claro, 0o600); err != nil {
		log.Fatal(err)
	}
}
