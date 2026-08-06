// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package podcertificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/cilium/hive/cell"
	certificatesv1beta1 "k8s.io/api/certificates/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/cilium/cilium/operator/pkg/ztunnel/config"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/podcertificate"
	"github.com/cilium/cilium/pkg/time"
)

const (
	caKeyPath       = "/etc/cilium/pod-certificate/ca-private.key"
	caCertPath      = "/etc/cilium/pod-certificate/ca-root.crt"
	cleanupGrace    = time.Hour
	cleanupResync   = time.Hour
	minLeafValidity = time.Hour
	maxClockSkew    = time.Minute
)

type signer struct {
	log         *slog.Logger
	client      k8sClient.Clientset
	trustDomain string
	caCert      *x509.Certificate
	caKey       *rsa.PrivateKey
	informer    cache.SharedIndexInformer
	queue       workqueue.TypedRateLimitingInterface[string]
	stop        chan struct{}
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

type policyError struct {
	reason string
	err    error
}

func (e *policyError) Error() string { return e.err.Error() }
func (e *policyError) Unwrap() error { return e.err }

type signingError struct {
	err error
}

func (e *signingError) Error() string { return e.err.Error() }
func (e *signingError) Unwrap() error { return e.err }

type params struct {
	cell.In

	Lifecycle cell.Lifecycle
	Logger    *slog.Logger
	Config    config.Config
	Client    k8sClient.Clientset
}

func register(p params) error {
	if !p.Config.EnableZTunnel || p.Config.CAType != config.CATypePodCertificate {
		return nil
	}
	if !p.Client.IsEnabled() {
		return errors.New("Cilium PodCertificateRequest signer requires Kubernetes client support")
	}
	s := newSigner(p.Logger, p.Client, p.Config.TrustDomain)
	p.Lifecycle.Append(cell.Hook{
		OnStart: s.start,
		OnStop:  s.stopController,
	})
	return nil
}

func newSigner(log *slog.Logger, client k8sClient.Clientset, trustDomain string) *signer {
	s := &signer{
		log:         log,
		client:      client,
		trustDomain: trustDomain,
		queue: workqueue.NewTypedRateLimitingQueue(
			workqueue.DefaultTypedControllerRateLimiter[string](),
		),
		stop: make(chan struct{}),
	}
	pcrs := client.CertificatesV1beta1().PodCertificateRequests(metav1.NamespaceAll)
	s.informer = cache.NewSharedIndexInformer(&cache.ListWatch{
		ListFunc: func(options metav1.ListOptions) (runtime.Object, error) {
			return pcrs.List(context.Background(), options)
		},
		WatchFunc: func(options metav1.ListOptions) (watch.Interface, error) {
			return pcrs.Watch(context.Background(), options)
		},
	}, &certificatesv1beta1.PodCertificateRequest{}, cleanupResync, cache.Indexers{})
	s.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: s.enqueue,
		UpdateFunc: func(_, obj any) {
			s.enqueue(obj)
		},
	})
	return s
}

func (s *signer) start(ctx cell.HookContext) error {
	caCert, caKey, err := loadCA()
	if err != nil {
		return err
	}
	s.caCert = caCert
	s.caKey = caKey

	workerCtx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.informer.Run(s.stop)
	}()
	if !cache.WaitForCacheSync(ctx.Done(), s.informer.HasSynced) {
		return errors.New("Cilium PodCertificateRequest signer informer failed to synchronize")
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for s.processNext(workerCtx) {
		}
	}()
	return nil
}

func (s *signer) stopController(cell.HookContext) error {
	if s.cancel != nil {
		s.cancel()
	}
	close(s.stop)
	s.queue.ShutDown()
	s.wg.Wait()
	return nil
}

func (s *signer) enqueue(obj any) {
	req, ok := obj.(*certificatesv1beta1.PodCertificateRequest)
	if !ok || req.Spec.SignerName != podcertificate.DefaultSignerName {
		return
	}
	s.queue.Add(req.Namespace + "/" + req.Name)
}

func (s *signer) processNext(ctx context.Context) bool {
	key, shutdown := s.queue.Get()
	if shutdown {
		return false
	}
	defer s.queue.Done(key)
	if err := s.reconcile(ctx, key); err != nil {
		s.log.Error("Failed to sign Cilium PodCertificateRequest", "key", key, "error", err)
		s.queue.AddRateLimited(key)
		return true
	}
	s.queue.Forget(key)
	return true
}

func (s *signer) reconcile(ctx context.Context, key string) error {
	namespace, name, ok := strings.Cut(key, "/")
	if !ok {
		return fmt.Errorf("invalid PodCertificateRequest key %q", key)
	}
	req, err := s.client.CertificatesV1beta1().PodCertificateRequests(namespace).
		Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if req.Spec.SignerName != podcertificate.DefaultSignerName || isTerminal(req) {
		return s.cleanup(ctx, req)
	}
	chain, leaf, err := s.sign(req)
	if err != nil {
		var denied *policyError
		if errors.As(err, &denied) {
			return s.deny(ctx, req, denied)
		}
		var failed *signingError
		if errors.As(err, &failed) {
			return s.fail(ctx, req, failed)
		}
		return err
	}
	now := metav1.Now()
	notBefore := metav1.NewTime(leaf.NotBefore)
	notAfter := metav1.NewTime(leaf.NotAfter)
	beginRefresh := metav1.NewTime(leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2))
	req.Status = certificatesv1beta1.PodCertificateRequestStatus{
		Conditions: []metav1.Condition{{
			Type:               certificatesv1beta1.PodCertificateRequestConditionTypeIssued,
			Status:             metav1.ConditionTrue,
			Reason:             "Signed",
			Message:            "Issued by the Cilium workload certificate signer",
			LastTransitionTime: now,
		}},
		CertificateChain: chain,
		NotBefore:        &notBefore,
		NotAfter:         &notAfter,
		BeginRefreshAt:   &beginRefresh,
	}
	_, err = s.client.CertificatesV1beta1().PodCertificateRequests(namespace).
		UpdateStatus(ctx, req, metav1.UpdateOptions{})
	return err
}

func (s *signer) sign(req *certificatesv1beta1.PodCertificateRequest) (string, *x509.Certificate, error) {
	if len(req.Spec.UnverifiedUserAnnotations) != 0 {
		return "", nil, &policyError{
			reason: "InvalidRequest",
			err:    errors.New("unverified user annotations are not supported"),
		}
	}
	csr, err := x509.ParseCertificateRequest(req.Spec.StubPKCS10Request)
	if err != nil {
		return "", nil, &policyError{reason: "InvalidRequest", err: fmt.Errorf("parse stub PKCS#10 request: %w", err)}
	}
	if err := csr.CheckSignature(); err != nil {
		return "", nil, &policyError{reason: "InvalidRequest", err: fmt.Errorf("verify stub PKCS#10 signature: %w", err)}
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return "", nil, &policyError{
			reason: certificatesv1beta1.PodCertificateRequestConditionUnsupportedKeyType,
			err:    errors.New("unsupported key type; expected ECDSA P-256"),
		}
	}
	wantURI := fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", s.trustDomain, req.Namespace, req.Spec.ServiceAccountName)
	if err := validateCSRIdentity(csr, wantURI); err != nil {
		return "", nil, &policyError{reason: "InvalidRequest", err: err}
	}
	uri, _ := url.Parse(wantURI)
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", nil, fmt.Errorf("generate serial number: %w", err)
	}
	lifetime := 24 * time.Hour
	if req.Spec.MaxExpirationSeconds != nil {
		lifetime = time.Duration(*req.Spec.MaxExpirationSeconds) * time.Second
	}
	if lifetime < minLeafValidity {
		return "", nil, &policyError{
			reason: certificatesv1beta1.PodCertificateRequestConditionInvalidUserConfig,
			err:    fmt.Errorf("requested certificate lifetime %s is shorter than %s", lifetime, minLeafValidity),
		}
	}
	notBefore := time.Now().Add(-maxClockSkew).Truncate(time.Second)
	if notBefore.Add(lifetime).After(s.caCert.NotAfter) {
		lifetime = s.caCert.NotAfter.Sub(notBefore)
	}
	if lifetime < minLeafValidity {
		return "", nil, &signingError{
			err: fmt.Errorf("CA certificate expires too soon to issue a certificate valid for at least %s", minLeafValidity),
		}
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		URIs:         []*url.URL{uri},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, s.caCert, csr.PublicKey, s.caKey)
	if err != nil {
		return "", nil, &signingError{err: fmt.Errorf("sign certificate: %w", err)}
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", nil, &signingError{err: fmt.Errorf("parse issued certificate: %w", err)}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), leaf, nil
}

func (s *signer) cleanup(ctx context.Context, req *certificatesv1beta1.PodCertificateRequest) error {
	terminalAt := req.CreationTimestamp.Time
	if req.Status.NotAfter != nil {
		terminalAt = req.Status.NotAfter.Time
	} else {
		for _, condition := range req.Status.Conditions {
			if condition.Status == metav1.ConditionTrue && condition.LastTransitionTime.Time.After(terminalAt) {
				terminalAt = condition.LastTransitionTime.Time
			}
		}
	}
	cleanupAt := terminalAt.Add(cleanupGrace)
	if time.Now().Before(cleanupAt) {
		return nil
	}
	err := s.client.CertificatesV1beta1().PodCertificateRequests(req.Namespace).
		Delete(ctx, req.Name, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func validateCSRIdentity(csr *x509.CertificateRequest, wantURI string) error {
	if len(csr.URIs) != 1 || len(csr.DNSNames) != 0 || len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 {
		return errors.New("CSR must contain exactly one URI SAN and no other SANs")
	}
	if csr.URIs[0].String() != wantURI {
		return fmt.Errorf("CSR URI SAN %q does not match %q", csr.URIs[0], wantURI)
	}
	if len(csr.Subject.Names) != 0 {
		return errors.New("CSR subject must be empty")
	}
	return nil
}

func (s *signer) deny(ctx context.Context, req *certificatesv1beta1.PodCertificateRequest, cause *policyError) error {
	req.Status = certificatesv1beta1.PodCertificateRequestStatus{
		Conditions: []metav1.Condition{{
			Type:               certificatesv1beta1.PodCertificateRequestConditionTypeDenied,
			Status:             metav1.ConditionTrue,
			Reason:             cause.reason,
			Message:            cause.Error(),
			LastTransitionTime: metav1.Now(),
		}},
	}
	_, err := s.client.CertificatesV1beta1().PodCertificateRequests(req.Namespace).
		UpdateStatus(ctx, req, metav1.UpdateOptions{})
	return err
}

func (s *signer) fail(ctx context.Context, req *certificatesv1beta1.PodCertificateRequest, cause *signingError) error {
	req.Status = certificatesv1beta1.PodCertificateRequestStatus{
		Conditions: []metav1.Condition{{
			Type:               certificatesv1beta1.PodCertificateRequestConditionTypeFailed,
			Status:             metav1.ConditionTrue,
			Reason:             "SigningFailed",
			Message:            cause.Error(),
			LastTransitionTime: metav1.Now(),
		}},
	}
	_, err := s.client.CertificatesV1beta1().PodCertificateRequests(req.Namespace).
		UpdateStatus(ctx, req, metav1.UpdateOptions{})
	return err
}

func isTerminal(req *certificatesv1beta1.PodCertificateRequest) bool {
	for _, condition := range req.Status.Conditions {
		if condition.Status == metav1.ConditionTrue &&
			(condition.Type == certificatesv1beta1.PodCertificateRequestConditionTypeIssued ||
				condition.Type == certificatesv1beta1.PodCertificateRequestConditionTypeDenied ||
				condition.Type == certificatesv1beta1.PodCertificateRequestConditionTypeFailed) {
			return true
		}
	}
	return false
}

func loadCA() (*x509.Certificate, *rsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA certificate: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("CA certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("CA certificate is not valid for certificate signing")
	}
	if time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
		return nil, nil, errors.New("CA certificate is not currently valid")
	}
	keyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA private key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, errors.New("CA private key is not valid PEM")
	}
	var key *rsa.PrivateKey
	switch keyBlock.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse PKCS#8 CA private key: %w", err)
		}
		var ok bool
		key, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, errors.New("CA private key must be RSA")
		}
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse PKCS#1 CA private key: %w", err)
		}
	default:
		return nil, nil, fmt.Errorf("unsupported CA private key PEM type %q", keyBlock.Type)
	}
	certKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("CA certificate must contain an RSA public key")
	}
	if !certKey.Equal(&key.PublicKey) {
		return nil, nil, errors.New("CA certificate and private key do not match")
	}
	return cert, key, nil
}
