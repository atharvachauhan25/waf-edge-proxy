package main

import (
	"crypto/x509"
	"fmt"
	"log"

	"mitmproxy/certs"
)

func main() {
	gen, err := certs.NewLeafGenerator("ca-cert.pem", "ca-key.pem")
	if err != nil {
		log.Fatalf("failed to load CA / init leaf generator: %v", err)
	}

	hosts := []string{"google.com", "worldguessr.com", "google.com"} // repeat to prove caching works

	caCert, _, err := certs.LoadCA("ca-cert.pem", "ca-key.pem")
	if err != nil {
		log.Fatalf("failed to reload CA for verification: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	for _, host := range hosts {
		cert, err := gen.GetCertificate(host)
		if err != nil {
			log.Fatalf("failed to get cert for %s: %v", host, err)
		}

		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			log.Fatalf("failed to parse generated leaf for %s: %v", host, err)
		}

		// Verify the leaf actually chains to our CA - proves the sign was valid.
		_, err = leaf.Verify(x509.VerifyOptions{
			DNSName: host,
			Roots:   roots,
		})
		if err != nil {
			log.Fatalf("chain verification FAILED for %s: %v", host, err)
		}

		fmt.Printf("OK  %-20s CN=%s  NotAfter=%s\n", host, leaf.Subject.CommonName, leaf.NotAfter.Format("2006-01-02"))
	}

	fmt.Println("\nAll leaf certs signed and verified against the root CA successfully.")
}
