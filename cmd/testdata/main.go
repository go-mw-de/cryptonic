package main

import (
	"encoding/base64"
	"fmt"
	"log"

	"go-mw.de/pkg/cryptonic"
)

func main() {
	t := []string{cryptonic.KDFPBKDF2, cryptonic.KDFArgon2i, cryptonic.KDFArgon2id}

	encode := base64.RawStdEncoding.EncodeToString
	salt := "IFKaEo/lCHkwdGaa+KUpJg"
	pass := "bH/Kj/wXOd3wpLxSjwDVbw"
	fmt.Println("pass", pass, "salt", salt)
	for _, v := range t {
		key, err := cryptonic.DeriveKey(v, pass, salt)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(v, encode(key))
	}
}
