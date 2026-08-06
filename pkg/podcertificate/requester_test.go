// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package podcertificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/url"
	"testing"

	certificatesv1beta1 "k8s.io/api/certificates/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/time"
)

func TestValidateCSR(t *testing.T) {
	csr := makeCSR(t, "spiffe://cluster.local/ns/default/sa/app")
	if err := validateCSR(csr, "cluster.local", "default", "app"); err != nil {
		t.Fatalf("valid CSR rejected: %v", err)
	}
	if err := validateCSR(csr, "cluster.local", "other", "app"); err == nil {
		t.Fatal("CSR with mismatched namespace was accepted")
	}
	if err := validateCSR(csr, "other.example", "default", "app"); err == nil {
		t.Fatal("CSR with mismatched trust domain was accepted")
	}
}

func TestParsePEMCSR(t *testing.T) {
	der := makeCSR(t, "spiffe://cluster.local/ns/default/sa/app")
	pemCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	got, err := ParsePEMCSR(string(pemCSR))
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if string(got) != string(der) {
		t.Fatal("parsed CSR differs from input")
	}
}

func TestTerminalResponse(t *testing.T) {
	req := &certificatesv1beta1.PodCertificateRequest{
		Status: certificatesv1beta1.PodCertificateRequestStatus{
			Conditions: []metav1.Condition{{
				Type:   certificatesv1beta1.PodCertificateRequestConditionTypeIssued,
				Status: metav1.ConditionTrue,
			}},
			CertificateChain: "chain",
		},
	}
	if !terminal(req) {
		t.Fatal("issued request was not terminal")
	}
	resp, err := response(req)
	if err != nil {
		t.Fatalf("issued response failed: %v", err)
	}
	if resp.CertificateChain != "chain" {
		t.Fatalf("unexpected chain %q", resp.CertificateChain)
	}
}

func TestTerminalErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		condition string
		check     func(error) bool
	}{
		{
			name:      "denied",
			condition: certificatesv1beta1.PodCertificateRequestConditionTypeDenied,
			check:     IsDenied,
		},
		{
			name:      "failed",
			condition: certificatesv1beta1.PodCertificateRequestConditionTypeFailed,
			check:     IsFailed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := response(&certificatesv1beta1.PodCertificateRequest{
				Status: certificatesv1beta1.PodCertificateRequestStatus{
					Conditions: []metav1.Condition{{
						Type:    tc.condition,
						Status:  metav1.ConditionTrue,
						Message: "test",
					}},
				},
			})
			if err == nil || !tc.check(err) {
				t.Fatalf("expected classified %s error, got %v", tc.name, err)
			}
		})
	}
}

func TestClampValidity(t *testing.T) {
	if got := clampValidity(0); got != defaultValidity {
		t.Fatalf("default validity = %s", got)
	}
	if got := clampValidity(time.Minute); got != minValidity {
		t.Fatalf("minimum validity = %s", got)
	}
	if got := clampValidity(48 * time.Hour); got != maxValidity {
		t.Fatalf("maximum validity = %s", got)
	}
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
		Subject: pkix.Name{},
		URIs:    []*url.URL{uri},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
