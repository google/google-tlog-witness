// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package mtls_test validates the published mTLS root CA bundle in mtls/roots.pem.
package mtls_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

func TestRootsPEM(t *testing.T) {
	data, err := os.ReadFile("roots.pem")
	if err != nil {
		t.Fatalf("reading roots.pem: %v", err)
	}

	rest := data
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				t.Fatalf("trailing non-PEM data in roots.pem")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			t.Fatalf("cert %d: unexpected PEM block type %q, want CERTIFICATE", count, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("cert %d: parsing certificate: %v", count, err)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			t.Errorf("cert %d (%q): not a CA certificate (BasicConstraintsValid=%v, IsCA=%v)", count, cert.Subject, cert.BasicConstraintsValid, cert.IsCA)
		}
		if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			t.Errorf("cert %d (%q): missing KeyUsageCertSign", count, cert.Subject)
		}
		if err := cert.CheckSignatureFrom(cert); err != nil {
			t.Errorf("cert %d (%q): self-signature verification failed: %v", count, cert.Subject, err)
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P384() {
			t.Errorf("cert %d (%q): public key is %T, want ECDSA P-384", count, cert.Subject, cert.PublicKey)
		}
		if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
			t.Errorf("cert %d (%q): signature algorithm is %v, want %v", count, cert.Subject, cert.SignatureAlgorithm, x509.ECDSAWithSHA384)
		}
		if !cert.NotAfter.After(cert.NotBefore) {
			t.Errorf("cert %d (%q): invalid validity window [%v, %v]", count, cert.Subject, cert.NotBefore, cert.NotAfter)
		}
		count++
	}

	if count == 0 {
		t.Fatal("roots.pem contains no certificates")
	}
}
