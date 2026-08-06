// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package podcertificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"

	certificatesv1beta1 "k8s.io/api/certificates/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/time"
)

func TestSignPodCertificateRequest(t *testing.T) {
	caCert, caKey := makeCA(t)
	s := &signer{
		trustDomain: "cluster.local",
		caCert:      caCert,
		caKey:       caKey,
	}
	csr := makeCSR(t, "spiffe://cluster.local/ns/default/sa/app")
	expiration := int32((2 * time.Hour) / time.Second)
	req := &certificatesv1beta1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
		Spec: certificatesv1beta1.PodCertificateRequestSpec{
			ServiceAccountName:   "app",
			StubPKCS10Request:    csr,
			MaxExpirationSeconds: &expiration,
		},
	}
	chain, leaf, err := s.sign(req)
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	block, rest := pem.Decode([]byte(chain))
	if block == nil || len(rest) != 0 {
		t.Fatal("signer returned invalid certificate PEM")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Equal(leaf) {
		t.Fatal("returned leaf differs from encoded certificate")
	}
	if err := leaf.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("leaf does not chain to CA: %v", err)
	}
	if got := leaf.URIs[0].String(); got != "spiffe://cluster.local/ns/default/sa/app" {
		t.Fatalf("unexpected URI SAN %q", got)
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != 2*time.Hour {
		t.Fatalf("unexpected lifetime %s", got)
	}
}

func TestSignRejectsIdentityMismatch(t *testing.T) {
	caCert, caKey := makeCA(t)
	s := &signer{trustDomain: "cluster.local", caCert: caCert, caKey: caKey}
	expiration := int32(3600)
	_, _, err := s.sign(&certificatesv1beta1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
		Spec: certificatesv1beta1.PodCertificateRequestSpec{
			ServiceAccountName:   "other",
			StubPKCS10Request:    makeCSR(t, "spiffe://cluster.local/ns/default/sa/app"),
			MaxExpirationSeconds: &expiration,
		},
	})
	if err == nil {
		t.Fatal("mismatched SPIFFE identity was accepted")
	}
}

func TestSignFailsWhenCAExpiresTooSoon(t *testing.T) {
	caCert, caKey := makeCA(t)
	caCert.NotAfter = time.Now().Add(30 * time.Minute)
	s := &signer{trustDomain: "cluster.local", caCert: caCert, caKey: caKey}
	expiration := int32(3600)
	_, _, err := s.sign(&certificatesv1beta1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
		Spec: certificatesv1beta1.PodCertificateRequestSpec{
			ServiceAccountName:   "app",
			StubPKCS10Request:    makeCSR(t, "spiffe://cluster.local/ns/default/sa/app"),
			MaxExpirationSeconds: &expiration,
		},
	})
	var failed *signingError
	if !errors.As(err, &failed) {
		t.Fatalf("expected terminal signing error, got %v", err)
	}
}

func makeCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pod-certificate-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func makeCSR(t *testing.T, spiffeID string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		URIs: []*url.URL{uri},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
