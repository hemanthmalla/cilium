// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package podcertificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"

	"github.com/cilium/hive/cell"
	authenticationv1 "k8s.io/api/authentication/v1"
	certificatesv1beta1 "k8s.io/api/certificates/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/cilium/cilium/pkg/endpointmanager"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/node"
	nodeTypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/ztunnel/config"
)

const (
	DefaultSignerName = "cilium.io/mtls"
	defaultValidity   = 24 * time.Hour
	minValidity       = time.Hour
	maxValidity       = 24 * time.Hour
	pollInterval      = 10 * time.Second
)

type Response struct {
	CertificateChain string
}

type terminalError struct {
	conditionType string
	message       string
}

type requestError struct {
	kind string
	err  error
}

func (e *requestError) Error() string { return e.err.Error() }
func (e *requestError) Unwrap() error { return e.err }

func IsInvalidRequest(err error) bool {
	var requestErr *requestError
	return errors.As(err, &requestErr) && requestErr.kind == "invalid"
}

func IsFailedPrecondition(err error) bool {
	var requestErr *requestError
	return errors.As(err, &requestErr) && requestErr.kind == "precondition"
}

func (e *terminalError) Error() string {
	return fmt.Sprintf("PodCertificateRequest %s: %s", e.conditionType, e.message)
}

func IsDenied(err error) bool {
	var terminalErr *terminalError
	return errors.As(err, &terminalErr) &&
		terminalErr.conditionType == certificatesv1beta1.PodCertificateRequestConditionTypeDenied
}

func IsFailed(err error) bool {
	var terminalErr *terminalError
	return errors.As(err, &terminalErr) &&
		terminalErr.conditionType == certificatesv1beta1.PodCertificateRequestConditionTypeFailed
}

type waiter chan *certificatesv1beta1.PodCertificateRequest

type Requester struct {
	log          *slog.Logger
	enabled      bool
	client       k8sClient.Clientset
	nodeClient   kubernetes.Interface
	nodeGetter   node.NodeGetter
	epManager    endpointmanager.EndpointManager
	signerName   string
	trustDomain  string
	nodeName     string
	informer     cache.SharedIndexInformer
	waitersMu    sync.Mutex
	waiters      map[string]map[waiter]struct{}
	informerDone chan struct{}
}

type params struct {
	cell.In

	Lifecycle cell.Lifecycle
	Logger    *slog.Logger
	Config    config.Config
	Client    k8sClient.Clientset
	Node      node.NodeGetter
	EPManager endpointmanager.EndpointManager
}

func NewRequester(p params) (*Requester, error) {
	r := &Requester{
		log:          p.Logger,
		enabled:      p.Config.EnableZTunnel && p.Config.CAType == config.CATypePodCertificate,
		client:       p.Client,
		nodeGetter:   p.Node,
		epManager:    p.EPManager,
		signerName:   DefaultSignerName,
		trustDomain:  p.Config.TrustDomain,
		nodeName:     nodeTypes.GetName(),
		waiters:      map[string]map[waiter]struct{}{},
		informerDone: make(chan struct{}),
	}
	if !r.enabled {
		return r, nil
	}
	if !p.Client.IsEnabled() {
		return nil, errors.New("Cilium PodCertificateRequest client requires Kubernetes client support")
	}

	cfg := p.Client.RestConfig()
	cfg.Impersonate.UserName = "system:node:" + r.nodeName
	cfg.Impersonate.Groups = nil
	cfg.Impersonate.UID = ""
	cfg.Impersonate.Extra = nil

	var err error
	r.nodeClient, err = kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create associated-node Kubernetes client: %w", err)
	}
	r.informer = r.newInformer()

	p.Lifecycle.Append(cell.Hook{
		OnStart: r.start,
		OnStop: func(cell.HookContext) error {
			close(r.informerDone)
			return nil
		},
	})
	return r, nil
}

func (r *Requester) Enabled() bool {
	return r != nil && r.enabled
}

func (r *Requester) start(ctx cell.HookContext) error {
	review, err := r.client.AuthenticationV1().SelfSubjectReviews().Create(ctx,
		&authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("inspect cilium-agent Kubernetes identity: %w", err)
	}
	nodeNames := review.Status.UserInfo.Extra["authentication.kubernetes.io/node-name"]
	if len(nodeNames) != 1 || nodeNames[0] != r.nodeName {
		return fmt.Errorf("Cilium PodCertificateRequest client requires a pod-bound service account token for node %q", r.nodeName)
	}

	go r.informer.Run(r.informerDone)
	if !cache.WaitForCacheSync(ctx.Done(), r.informer.HasSynced) {
		return errors.New("pod certificate request informer failed to synchronize")
	}
	return nil
}

func (r *Requester) newInformer() cache.SharedIndexInformer {
	pcrs := r.nodeClient.CertificatesV1beta1().PodCertificateRequests(metav1.NamespaceAll)
	selector := fields.OneTermEqualSelector("spec.nodeName", r.nodeName).String()
	lw := &cache.ListWatch{
		ListFunc: func(options metav1.ListOptions) (runtime.Object, error) {
			options.FieldSelector = selector
			return pcrs.List(context.Background(), options)
		},
		WatchFunc: func(options metav1.ListOptions) (watch.Interface, error) {
			options.FieldSelector = selector
			return pcrs.Watch(context.Background(), options)
		},
	}
	informer := cache.NewSharedIndexInformer(lw, &certificatesv1beta1.PodCertificateRequest{}, 0, cache.Indexers{})
	informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    r.notify,
		UpdateFunc: func(_, obj any) { r.notify(obj) },
	})
	return informer
}

func (r *Requester) notify(obj any) {
	req, ok := obj.(*certificatesv1beta1.PodCertificateRequest)
	if !ok || !terminal(req) {
		return
	}
	key := req.Namespace + "/" + req.Name
	r.waitersMu.Lock()
	defer r.waitersMu.Unlock()
	for ch := range r.waiters[key] {
		select {
		case ch <- req.DeepCopy():
		default:
		}
	}
}

func (r *Requester) RequestCertificate(ctx context.Context, csrDER []byte, namespace, serviceAccount string, validity time.Duration) (*Response, error) {
	if !r.Enabled() {
		return nil, errors.New("Cilium PodCertificateRequest client is disabled")
	}
	if err := validateCSR(csrDER, r.trustDomain, namespace, serviceAccount); err != nil {
		return nil, &requestError{kind: "invalid", err: err}
	}
	pod, sa, localNode, err := r.resolveIdentity(ctx, namespace, serviceAccount)
	if err != nil {
		return nil, err
	}
	validity = clampValidity(validity)
	seconds := int32(validity / time.Second)
	req := &certificatesv1beta1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:    namespace,
			GenerateName: "cilium-mtls-",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       pod.Name,
				UID:        pod.UID,
			}},
		},
		Spec: certificatesv1beta1.PodCertificateRequestSpec{
			SignerName:           r.signerName,
			PodName:              pod.Name,
			PodUID:               pod.UID,
			ServiceAccountName:   serviceAccount,
			ServiceAccountUID:    sa.UID,
			NodeName:             k8stypes.NodeName(r.nodeName),
			NodeUID:              localNode.Local.UID,
			MaxExpirationSeconds: &seconds,
			StubPKCS10Request:    csrDER,
		},
	}
	created, err := r.nodeClient.CertificatesV1beta1().PodCertificateRequests(namespace).
		Create(ctx, req, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("create PodCertificateRequest: %w", err)
	}
	return r.wait(ctx, created)
}

func (r *Requester) resolveIdentity(ctx context.Context, namespace, serviceAccount string) (*corev1.Pod, *corev1.ServiceAccount, node.LocalNode, error) {
	eps := r.epManager.GetEndpointsByServiceAccount(namespace, serviceAccount)
	sort.Slice(eps, func(i, j int) bool {
		return eps[i].GetK8sNamespaceAndPodName() < eps[j].GetK8sNamespaceAndPodName()
	})
	localNode, err := r.nodeGetter.Get(ctx)
	if err != nil {
		return nil, nil, node.LocalNode{}, fmt.Errorf("get local node: %w", err)
	}
	if localNode.Local == nil || localNode.Local.UID == "" {
		return nil, nil, node.LocalNode{}, errors.New("local node UID is unavailable")
	}
	for _, ep := range eps {
		podRef := ep.GetPod()
		if podRef == nil {
			continue
		}
		pod, err := r.client.CoreV1().Pods(namespace).Get(ctx, podRef.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, nil, node.LocalNode{}, fmt.Errorf("get pod %s/%s: %w", namespace, podRef.Name, err)
		}
		if pod.Spec.NodeName != r.nodeName || pod.Spec.ServiceAccountName != serviceAccount || pod.DeletionTimestamp != nil {
			continue
		}
		if pod.Status.Phase != corev1.PodPending && pod.Status.Phase != corev1.PodRunning {
			continue
		}
		sa, err := r.client.CoreV1().ServiceAccounts(namespace).Get(ctx, serviceAccount, metav1.GetOptions{})
		if err != nil {
			return nil, nil, node.LocalNode{}, fmt.Errorf("get service account %s/%s: %w", namespace, serviceAccount, err)
		}
		return pod, sa, localNode, nil
	}
	return nil, nil, node.LocalNode{}, &requestError{
		kind: "precondition",
		err:  fmt.Errorf("no eligible local pod found for service account %s/%s", namespace, serviceAccount),
	}
}

func (r *Requester) wait(ctx context.Context, req *certificatesv1beta1.PodCertificateRequest) (*Response, error) {
	key := req.Namespace + "/" + req.Name
	ch := make(waiter, 1)
	r.waitersMu.Lock()
	if r.waiters[key] == nil {
		r.waiters[key] = map[waiter]struct{}{}
	}
	r.waiters[key][ch] = struct{}{}
	r.waitersMu.Unlock()
	defer func() {
		r.waitersMu.Lock()
		delete(r.waiters[key], ch)
		if len(r.waiters[key]) == 0 {
			delete(r.waiters, key)
		}
		r.waitersMu.Unlock()
	}()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	get := func() (*Response, bool, error) {
		current, err := r.nodeClient.CertificatesV1beta1().PodCertificateRequests(req.Namespace).
			Get(ctx, req.Name, metav1.GetOptions{})
		if err == nil && terminal(current) {
			resp, err := response(current)
			return resp, true, err
		}
		if err != nil && !apierrors.IsTooManyRequests(err) && !apierrors.IsServerTimeout(err) && !apierrors.IsTimeout(err) {
			return nil, false, fmt.Errorf("get PodCertificateRequest %s: %w", key, err)
		}
		return nil, false, nil
	}
	if resp, done, err := get(); done || err != nil {
		return resp, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case current := <-ch:
			return response(current)
		case <-ticker.C:
			if resp, done, err := get(); done || err != nil {
				return resp, err
			}
		}
	}
}

func response(req *certificatesv1beta1.PodCertificateRequest) (*Response, error) {
	for _, condition := range req.Status.Conditions {
		if condition.Status != metav1.ConditionTrue {
			continue
		}
		switch condition.Type {
		case certificatesv1beta1.PodCertificateRequestConditionTypeIssued:
			if req.Status.CertificateChain == "" {
				return nil, errors.New("issued PodCertificateRequest has an empty certificate chain")
			}
			return &Response{CertificateChain: req.Status.CertificateChain}, nil
		case certificatesv1beta1.PodCertificateRequestConditionTypeDenied:
			return nil, &terminalError{conditionType: condition.Type, message: condition.Message}
		case certificatesv1beta1.PodCertificateRequestConditionTypeFailed:
			return nil, &terminalError{conditionType: condition.Type, message: condition.Message}
		}
	}
	return nil, errors.New("PodCertificateRequest is not terminal")
}

func terminal(req *certificatesv1beta1.PodCertificateRequest) bool {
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

func validateCSR(csrDER []byte, trustDomain, namespace, serviceAccount string) error {
	req, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return fmt.Errorf("parse CSR: %w", err)
	}
	if err := req.CheckSignature(); err != nil {
		return fmt.Errorf("verify CSR signature: %w", err)
	}
	key, ok := req.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return errors.New("PodCertificateRequest requires an ECDSA P-256 key")
	}
	if len(req.URIs) != 1 || len(req.DNSNames) != 0 || len(req.IPAddresses) != 0 || len(req.EmailAddresses) != 0 {
		return errors.New("CSR must contain exactly one URI SAN and no other SANs")
	}
	if len(req.Subject.Names) != 0 {
		return errors.New("CSR subject must be empty")
	}
	want := fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", trustDomain, namespace, serviceAccount)
	if req.URIs[0].String() != want {
		return fmt.Errorf("CSR URI SAN %q does not match %q", req.URIs[0], want)
	}
	return nil
}

func ParsePEMCSR(csrPEM string) ([]byte, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		return nil, errors.New("not a single PEM-encoded certificate request")
	}
	return block.Bytes, nil
}

func clampValidity(validity time.Duration) time.Duration {
	if validity == 0 {
		return defaultValidity
	}
	if validity < minValidity {
		return minValidity
	}
	if validity > maxValidity {
		return maxValidity
	}
	return validity
}
