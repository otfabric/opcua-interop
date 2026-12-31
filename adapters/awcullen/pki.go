// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/awcullen/opcua/ua"
)

// readDER reads a certificate or key file, PEM or DER, as DER. Of a PEM file the first
// block is read.
func readDER(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.Contains(b, []byte("-----BEGIN ")) {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("%s: malformed PEM", path)
		}
		return block.Bytes, nil
	}
	return b, nil
}

// readIdentity reads a certificate and its RSA key: the stack has no policy for another.
func readIdentity(certPath, keyPath string) ([]byte, *rsa.PrivateKey, error) {
	cert, err := readDER(certPath)
	if err != nil {
		return nil, nil, err
	}
	if _, err := x509.ParseCertificate(cert); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", certPath, err)
	}
	der, err := readDER(keyPath)
	if err != nil {
		return nil, nil, err
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return cert, key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", keyPath, err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s: not an RSA key", keyPath)
	}
	return cert, key, nil
}

// validateChain validates a certificate, or a chain, with the stack against the trusted
// certificates (files or a directory). The host name is not compared and no CRL is
// asked for: the contract is about trust, and the certificates of the test PKI have
// other names than the hosts they are used from.
func validateChain(der []byte, usages []x509.ExtKeyUsage, trusted, issuers, rejected string) error {
	certs, err := x509.ParseCertificates(der)
	if err != nil {
		return ua.BadCertificateInvalid
	}
	return ua.ValidateCertificate(certs, usages, "", trusted, "", issuers, "", rejected, true, false, false, true)
}

// writeIdentity writes a certificate and key as the PEM files server.New reads.
func writeIdentity(dir string, cert []byte, key *rsa.PrivateKey) (certPath, keyPath string, err error) {
	certPath, keyPath = filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPath, keyPath, errors.Join(os.WriteFile(certPath, certPEM, 0o644), os.WriteFile(keyPath, keyPEM, 0o600))
}

// selfSigned makes the identity of a server without --certificate: the stack does not
// start without one. It has SecurityPolicy None only, which does not use it.
func selfSigned(applicationURI string) ([]byte, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	uri, err := url.Parse(applicationURI)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "opcua-interop-" + adapterName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), URIs: []*url.URL{uri},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return cert, key, err
}
