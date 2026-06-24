package main

import (
	"fmt"
	"log"

	"mitmproxy/certs"
)

func main() {
	certPath := "ca-cert.pem"
	keyPath := "ca-key.pem"

	if err := certs.GenerateCA(certPath, keyPath); err != nil {
		log.Fatalf("failed to generate CA: %v", err)
	}

	fmt.Println("Root CA generated:")
	fmt.Println("  ", certPath, " <- install this in your browser/OS trust store")
	fmt.Println("  ", keyPath, " <- keep this private, the proxy uses it to sign leaf certs")
}
