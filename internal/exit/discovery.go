package exit

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/mtsaas/tunneler/internal/kube"
	"github.com/mtsaas/tunneler/internal/redis"
	"github.com/mtsaas/tunneler/internal/tcp"
)

// TunnelServiceGVR identifies the TunnelService custom resource. Its
// definition is in charts/tunneler-exit/crds.
var TunnelServiceGVR = schema.GroupVersionResource{Group: "tunneler.marconet.com", Version: "v1alpha1", Resource: "tunnelservices"}

// TunnelService registers a service with the cluster's exit node. It is
// namespaced, so each environment owns its own registrations, and it holds
// only references to credentials, never the credentials themselves.
type TunnelService struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata"`
	Spec              TunnelServiceSpec   `json:"spec"`
	Status            TunnelServiceStatus `json:"status,omitempty"`
}

type TunnelServiceSpec struct {
	Kind  string       `json:"kind"`
	Redis redis.Config `json:"redis,omitempty"`
	TCP   *tcp.Config  `json:"tcp,omitempty"`
	// Credentials say where the administrative DSN is kept, for kinds that
	// have one.
	Credentials *Credentials `json:"credentials,omitempty"`
	// GrantableRoles are what the coordinator may grant a user here:
	// database roles for postgres, groups to impersonate for kubernetes.
	GrantableRoles []string `json:"grantableRoles"`
	// Labels select the service in grants and on the command line, besides
	// the automatic cluster, kind, name and namespace.
	Labels map[string]string `json:"labels,omitempty"`
}

// Credentials say where the administrative and optional Sentinel DSNs are kept.
type Credentials struct {
	DSNRef         DSNRef  `json:"dsnRef"`
	SentinelDSNRef *DSNRef `json:"sentinelDsnRef,omitempty"`
}

// DSNRef points at a complete connection string; exactly one field is set.
type DSNRef struct {
	KubernetesSecret *SecretKeyRef `json:"kubernetesSecret,omitempty"`
	AzureKeyVault    *KeyVaultRef  `json:"azureKeyVault,omitempty"`
}

// SecretKeyRef names a key of a Secret in the TunnelService's namespace.
type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// KeyVaultRef names a secret in an Azure Key Vault that the exit node's
// workload identity can read, and that Discovery.KeyVaultSecrets allows the
// resource's namespace.
type KeyVaultRef struct {
	VaultURI   string `json:"vaultUri"`
	SecretName string `json:"secretName"`
}

type TunnelServiceStatus struct {
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

// Discovery defines the exit node's "kubernetes" services from the
// TunnelService resources of the cluster, keeping them current as resources
// come and go and as their credentials rotate.
type Discovery struct {
	Agent *Agent
	// Namespace is the namespace the exit node runs in, which belongs to
	// whoever operates it. A service registered there keeps its plain name,
	// and only there may a kind that offers the cluster itself be
	// registered. Services of other namespaces are named NAMESPACE/NAME, so
	// that every tenant can have its own "postgres". Empty, when the exit
	// node runs outside the cluster, means no namespace is the operator's.
	Namespace string
	// KubernetesUser is the fixed name used for group-managed Kubernetes
	// access. Empty keeps per-person impersonation.
	KubernetesUser string

	Dynamic dynamic.Interface
	Clients kubernetes.Interface
	Azure   *AzureCredential // nil outside a workload identity pod; Key Vault references then fail
	// KeyVaultSecrets are the Key Vault secrets each namespace may use, by
	// namespace, from ParseKeyVaultSecrets. A namespace not listed may use
	// none. The workload identity reads every namespace's secrets alike, so
	// Azure cannot keep a namespace to its own; this list does, as reading
	// Secrets only from the resource's own namespace does for Kubernetes.
	KeyVaultSecrets map[string][]string
	// Resync is how often every resource is re-examined regardless of
	// events, which is what picks up a rotated Secret. Default 5m.
	//
	// ponytail: Secrets are re-read on resync rather than watched, which
	// would need cluster-wide list/watch on Secrets.
	Resync time.Duration
	Log    *slog.Logger

	// credentialTimeout is how long resolving one resource's credentials
	// may take; 10s if zero. Tests shorten it.
	credentialTimeout time.Duration

	mu       sync.Mutex
	services map[string]*service // by namespace/name
	sources  map[string]string   // by namespace/name: the DSNs and generation the service was built from
	statuses map[string]string   // by namespace/name: the last condition written, to avoid rewriting it
}

// Run watches TunnelService resources until ctx is done.
func (d *Discovery) Run(ctx context.Context) error {
	d.services = make(map[string]*service)
	d.sources = make(map[string]string)
	d.statuses = make(map[string]string)
	d.Agent.SetServices("kubernetes", nil)

	factory := dynamicinformer.NewDynamicSharedInformerFactory(d.Dynamic, cmp.Or(d.Resync, 5*time.Minute))
	informer := factory.ForResource(TunnelServiceGVR).Informer()
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { d.upsert(ctx, obj) },
		UpdateFunc: func(_, obj any) { d.upsert(ctx, obj) },
		DeleteFunc: func(obj any) { d.remove(obj) },
	})
	if err != nil {
		return err
	}
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return errors.New("kubernetes: watching TunnelService resources: cache never synced")
	}
	d.mu.Lock()
	n := len(d.services)
	d.mu.Unlock()
	d.Log.Info("watching TunnelService resources across all namespaces", "resources", n)
	<-ctx.Done()
	return ctx.Err()
}

func toTunnelService(obj any) (*TunnelService, error) {
	if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tomb.Obj
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("unexpected object %T", obj)
	}
	var ts TunnelService
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

// upsert defines or redefines the service for a resource. A resource whose
// credentials cannot be resolved defines nothing and says so in its status.
func (d *Discovery) upsert(ctx context.Context, obj any) {
	ts, err := toTunnelService(obj)
	if err != nil {
		d.Log.Error("ignoring TunnelService event", "err", err)
		return
	}
	key := ts.Namespace + "/" + ts.Name
	log := d.Log.With("tunnelservice", key)

	if invalid := validateServiceLabels(ts.Spec.Labels); invalid != "" {
		log.Warn("TunnelService is invalid; not offering it", "err", invalid)
		d.drop(key)
		d.setStatus(ctx, ts, false, "InvalidSpec", invalid)
		return
	}

	// Checked before anything is fetched: the workload identity could read
	// another namespace's secret.
	if invalid := d.keyVaultRefused(ts); invalid != "" {
		log.Warn("TunnelService is invalid; not offering it", "err", invalid)
		d.drop(key)
		d.setStatus(ctx, ts, false, "InvalidSpec", invalid)
		return
	}

	// Only some kinds have credentials to fetch; kubernetes and tcp services
	// take none.
	if ts.Spec.Kind == "tcp" && ts.Spec.Credentials != nil {
		invalid := "a tcp service takes no credentials"
		log.Warn("TunnelService is invalid; not offering it", "err", invalid)
		d.drop(key)
		d.setStatus(ctx, ts, false, "InvalidSpec", invalid)
		return
	}
	if ts.Spec.Kind != "tcp" && ts.Spec.TCP != nil {
		invalid := `spec.tcp is only valid for kind "tcp"`
		log.Warn("TunnelService is invalid; not offering it", "err", invalid)
		d.drop(key)
		d.setStatus(ctx, ts, false, "InvalidSpec", invalid)
		return
	}
	var dsn, sentinelDSN string
	if ts.Spec.Credentials != nil {
		dsn, err = d.resolveDSN(ctx, ts)
		if err == nil && ts.Spec.Credentials.SentinelDSNRef != nil {
			sentinelDSN, err = d.resolveRef(ctx, ts.Namespace, *ts.Spec.Credentials.SentinelDSNRef, "sentinelDsnRef")
		}
	}
	if err != nil {
		log.Warn("TunnelService credentials cannot be resolved; not offering it", "err", err)
		d.drop(key)
		d.setStatus(ctx, ts, false, "CredentialsInvalid", err.Error())
		return
	}
	// Built from the same spec and DSNs as before: nothing to do.
	// This is what makes status writes and resyncs cheap.
	source := fmt.Sprintf("%d\x00%s\x00%s", ts.Generation, dsn, sentinelDSN)
	d.mu.Lock()
	unchanged := d.sources[key] == source
	d.mu.Unlock()
	if unchanged {
		return
	}

	labels := maps.Clone(ts.Spec.Labels)
	if labels == nil {
		labels = make(map[string]string)
	}
	name := d.serviceName(ts)
	var invalid string
	switch {
	case labels["namespace"] != "":
		invalid = `label "namespace" is attached automatically and cannot be set`
	case clusterKinds[ts.Spec.Kind] && d.Namespace != "" && ts.Namespace != d.Namespace:
		invalid = fmt.Sprintf("a service of kind %q offers the cluster itself, and can only be registered in the exit node's namespace, %q",
			ts.Spec.Kind, d.Namespace)
	}
	if invalid != "" {
		log.Warn("TunnelService is invalid; not offering it", "err", invalid)
		d.drop(key)
		d.setStatus(ctx, ts, false, "InvalidSpec", invalid)
		return
	}
	labels["namespace"] = ts.Namespace
	var tcpCfg tcp.Config
	if ts.Spec.TCP != nil {
		tcpCfg = *ts.Spec.TCP
	}
	svc, err := newService(ServiceConfig{
		Name:        name,
		Kind:        ts.Spec.Kind,
		DSN:         dsn,
		SentinelDSN: sentinelDSN,
		Redis:       ts.Spec.Redis,
		TCP:         tcpCfg,
		Labels:      labels,
		Roles:       ts.Spec.GrantableRoles,
		Kubernetes:  kube.Config{ImpersonateUser: d.KubernetesUser},
		namespace:   ts.Namespace,
		untrusted:   true,
	})
	if err != nil {
		log.Warn("TunnelService is invalid; not offering it", "err", err)
		d.drop(key)
		d.setStatus(ctx, ts, false, "InvalidSpec", err.Error())
		return
	}
	svc.report = func(ctx context.Context, ready bool, reason, message string) {
		d.setStatus(ctx, ts, ready, reason, message)
	}
	log.Info("TunnelService defines a service; checking that it is reachable", "target_service", svc.advert.Name,
		"kind", ts.Spec.Kind, "addr", svc.backend.Addr(), "labels", labels, "grantable_roles", ts.Spec.GrantableRoles)

	d.mu.Lock()
	d.services[key] = svc
	d.sources[key] = source
	d.mu.Unlock()
	d.push()
}

// These limits keep a tenant's labels small enough to fit comfortably in a
// shared hello and match the TunnelService CRD schema.
func validateServiceLabels(labels map[string]string) string {
	if len(labels) > 32 {
		return "labels cannot contain more than 32 entries"
	}
	for key, value := range labels {
		if utf8.RuneCountInString(key) > 63 {
			return "label key exceeds 63 characters"
		}
		if utf8.RuneCountInString(value) > 256 {
			return "label value exceeds 256 characters"
		}
	}
	return ""
}

// serviceName returns the name the coordinator knows the resource's service
// by. No Kubernetes name contains "/", so no other resource can give
// NAMESPACE/NAME. Should the exit node's file give it, the file's service
// wins; see Agent.desired.
//
// ponytail: kubectl cannot reach a kubernetes service named NAMESPACE/NAME,
// as client-go unescapes the "/" in its gateway URL. Only an exit node
// outside a pod, where no namespace is the operator's, offers one.
func (d *Discovery) serviceName(ts *TunnelService) string {
	if d.Namespace != "" && ts.Namespace == d.Namespace {
		return ts.Name
	}
	return ts.Namespace + "/" + ts.Name
}

func (d *Discovery) remove(obj any) {
	ts, err := toTunnelService(obj)
	if err != nil {
		d.Log.Error("ignoring TunnelService deletion", "err", err)
		return
	}
	key := ts.Namespace + "/" + ts.Name
	d.Log.Info("TunnelService deleted; withdrawing its service", "tunnelservice", key)
	d.drop(key)
	d.mu.Lock()
	delete(d.statuses, key)
	d.mu.Unlock()
}

// drop forgets the service for a resource, if any, and tells the agent.
func (d *Discovery) drop(key string) {
	d.mu.Lock()
	_, had := d.services[key]
	delete(d.services, key)
	delete(d.sources, key)
	d.mu.Unlock()
	if had {
		d.push()
	}
}

// push hands the agent the current set, keyed by service name.
func (d *Discovery) push() {
	d.mu.Lock()
	services := make(map[string]*service, len(d.services))
	for _, svc := range d.services {
		services[svc.advert.Name] = svc
	}
	d.mu.Unlock()
	d.Agent.SetServices("kubernetes", services)
}

// keyVaultRefused returns why the resource may not use the Key Vault secret
// it names, or "" if it names none or may use it.
func (d *Discovery) keyVaultRefused(ts *TunnelService) string {
	if ts.Spec.Credentials == nil {
		return ""
	}
	refs := []DSNRef{ts.Spec.Credentials.DSNRef}
	if ts.Spec.Credentials.SentinelDSNRef != nil {
		refs = append(refs, *ts.Spec.Credentials.SentinelDSNRef)
	}
	for _, ref := range refs {
		if ref.AzureKeyVault == nil {
			continue
		}
		r := ref.AzureKeyVault
		id, err := keyVaultSecretID(r.VaultURI, r.SecretName)
		if err != nil {
			return err.Error()
		}
		if !slices.Contains(d.KeyVaultSecrets[ts.Namespace], id) {
			return fmt.Sprintf("namespace %q may not use the Key Vault secret %s; the exit node's operator allows it "+
				"by listing it under workloadIdentity.keyVaultSecrets.%s in the exit node chart (--key-vault-secret %s=%s)",
				ts.Namespace, id, ts.Namespace, ts.Namespace, id)
		}
	}
	return ""
}

// resolveDSN fetches the administrative DSN the resource refers to. It runs
// on the informer's one handler goroutine, where waiting holds up every
// other resource's events, so it gives up after 10 seconds, as the ping does.
func (d *Discovery) resolveDSN(ctx context.Context, ts *TunnelService) (string, error) {
	return d.resolveRef(ctx, ts.Namespace, ts.Spec.Credentials.DSNRef, "dsnRef")
}

func (d *Discovery) resolveRef(ctx context.Context, namespace string, ref DSNRef, name string) (string, error) {
	timeout := cmp.Or(d.credentialTimeout, 10*time.Second)
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, fmt.Errorf("no answer within %s", timeout))
	defer cancel()
	switch {
	case ref.KubernetesSecret != nil && ref.AzureKeyVault != nil:
		return "", fmt.Errorf("%s names both a kubernetesSecret and an azureKeyVault; choose one", name)
	case ref.KubernetesSecret != nil:
		r := ref.KubernetesSecret
		secret, err := d.Clients.CoreV1().Secrets(namespace).Get(ctx, r.Name, metav1.GetOptions{})
		if err != nil {
			return "", fmt.Errorf("secret %s/%s: %w", namespace, r.Name, err)
		}
		dsn, ok := secret.Data[r.Key]
		if !ok || len(dsn) == 0 {
			return "", fmt.Errorf("secret %s/%s has no key %q", namespace, r.Name, r.Key)
		}
		return string(dsn), nil
	case ref.AzureKeyVault != nil:
		r := ref.AzureKeyVault
		dsn, err := keyVaultSecret(ctx, d.Azure, r.VaultURI, r.SecretName)
		if err != nil {
			return "", fmt.Errorf("key vault %s secret %s: %w", r.VaultURI, r.SecretName, err)
		}
		return dsn, nil
	}
	return "", fmt.Errorf("%s names neither a kubernetesSecret nor an azureKeyVault", name)
}

// setStatus writes the resource's Ready condition, unless it already says
// the same.
func (d *Discovery) setStatus(ctx context.Context, ts *TunnelService, ready bool, reason, message string) {
	key := ts.Namespace + "/" + ts.Name
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	summary := fmt.Sprintf("%d %s %s %s", ts.Generation, status, reason, message)
	d.mu.Lock()
	same := d.statuses[key] == summary
	d.statuses[key] = summary
	d.mu.Unlock()
	if same {
		return
	}

	patch, _ := json.Marshal(map[string]any{"status": TunnelServiceStatus{
		ObservedGeneration: ts.Generation,
		Conditions: []metav1.Condition{{
			Type:               "Ready",
			Status:             status,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: ts.Generation,
			LastTransitionTime: metav1.Now(),
		}},
	}})
	_, err := d.Dynamic.Resource(TunnelServiceGVR).Namespace(ts.Namespace).
		Patch(ctx, ts.Name, types.MergePatchType, patch, metav1.PatchOptions{}, "status")
	if err != nil {
		d.Log.Warn("could not write TunnelService status", "tunnelservice", key, "err", err)
		d.mu.Lock()
		delete(d.statuses, key) // try again next time
		d.mu.Unlock()
	}
}
