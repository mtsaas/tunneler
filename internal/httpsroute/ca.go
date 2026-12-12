package httpsroute

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/localdns"
)

const (
	caCommonNamePrefix = "tunneler Local CA"
	caValidity         = 10 * 365 * 24 * time.Hour
	leafValidity       = 14 * 24 * time.Hour
	leafRefreshWindow  = 48 * time.Hour
	maxCachedLeaves    = 256
)

// LocalCA manages this machine's domain-constrained ECDSA P-256 root and
// intermediate CA plus an in-memory cache of short-lived leaf TLS certificates.
type LocalCA struct {
	dir    string
	domain string
	label  string

	rootCert    *x509.Certificate
	rootCertPEM []byte
	rootKey     *ecdsa.PrivateKey
	rootFP      string // lowercase hex SHA-256

	interCert    *x509.Certificate
	interCertDER []byte
	interKey     *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*cachedLeaf
	order  []string
}

type cachedLeaf struct {
	cert      *tls.Certificate
	notAfter  time.Time
	hostLower string
}

// PeerCAInfo describes a stored peer CA certificate in <tlsDir>/peers/.
type PeerCAInfo struct {
	Fingerprint string `json:"fingerprint"`
	CommonName  string `json:"common_name"`
	Domain      string `json:"domain"`
	Path        string `json:"path"`
	CertPEM     []byte `json:"-"`
}

// EnsureLocalCA loads or generates this machine's ECDSA P-256 Root CA and
// Name-Constrained Intermediate CA under dir (typically <configDir>/tls).
// Both CAs carry X.509 Name Constraints restricting issuance strictly to
// domain (e.g. "tunneler").
func EnsureLocalCA(dir, peerLabel, domain string) (*LocalCA, error) {
	dom, err := localdns.NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	label := localdns.NormalizePeerLabel(peerLabel)
	if label == "" {
		label = "local"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create tls directory: %w", err)
	}

	rootCertPath := filepath.Join(dir, "ca-cert.pem")
	rootKeyPath := filepath.Join(dir, "ca-key.pem")
	interCertPath := filepath.Join(dir, "intermediate-cert.pem")
	interKeyPath := filepath.Join(dir, "intermediate-key.pem")

	rootCert, rootPEM, rootKey, err := loadCAKeyPair(rootCertPath, rootKeyPath)
	needRoot := err != nil || !caMatchesDomain(rootCert, dom, time.Now())
	if needRoot {
		rootCert, rootPEM, rootKey, err = generateRootCA(label, dom)
		if err != nil {
			return nil, fmt.Errorf("generate local root CA: %w", err)
		}
		if err := writeCAKeyPair(rootCertPath, rootKeyPath, rootPEM, rootKey); err != nil {
			return nil, fmt.Errorf("save local root CA: %w", err)
		}
	}

	interCert, interPEM, interKey, err := loadCAKeyPair(interCertPath, interKeyPath)
	needInter := needRoot || err != nil || !caMatchesDomain(interCert, dom, time.Now()) || !signedBy(interCert, rootCert)
	if needInter {
		interCert, interPEM, interKey, err = generateIntermediateCA(rootCert, rootKey, label, dom)
		if err != nil {
			return nil, fmt.Errorf("generate local intermediate CA: %w", err)
		}
		if err := writeCAKeyPair(interCertPath, interKeyPath, interPEM, interKey); err != nil {
			return nil, fmt.Errorf("save local intermediate CA: %w", err)
		}
	}

	ca := &LocalCA{
		dir:          dir,
		domain:       dom,
		label:        label,
		rootCert:     rootCert,
		rootCertPEM:  rootPEM,
		rootKey:      rootKey,
		rootFP:       CertSHA256Hex(rootCert),
		interCert:    interCert,
		interCertDER: interCert.Raw,
		interKey:     interKey,
		leaves:       make(map[string]*cachedLeaf),
	}
	// Keep the combined bundle up to date for Node/Python tools.
	_, _ = WriteCABundle(dir, rootPEM)
	return ca, nil
}

// RootCertPath returns the path to the local Root CA PEM certificate.
func (c *LocalCA) RootCertPath() string { return filepath.Join(c.dir, "ca-cert.pem") }

// BundlePath returns the path to the combined Root CA PEM bundle (local + synced peers).
func (c *LocalCA) BundlePath() string { return filepath.Join(c.dir, "ca-bundle.pem") }

// Domain returns the constrained DNS suffix (e.g. "tunneler").
func (c *LocalCA) Domain() string { return c.domain }

// Fingerprint returns the lowercase SHA-256 hex fingerprint of the local Root CA.
func (c *LocalCA) Fingerprint() string { return c.rootFP }

// ShortFingerprint returns the first 12 hex characters of the Root CA fingerprint.
func (c *LocalCA) ShortFingerprint() string {
	if len(c.rootFP) <= 12 {
		return c.rootFP
	}
	return c.rootFP[:12]
}

// RootCertPEM returns the PEM-encoded public Root CA certificate.
func (c *LocalCA) RootCertPEM() []byte {
	return append([]byte(nil), c.rootCertPEM...)
}

// RootCert returns the parsed local Root CA certificate.
func (c *LocalCA) RootCert() *x509.Certificate { return c.rootCert }

// GetCertificate implements tls.Config.GetCertificate, returning a cached or
// freshly minted 14-day leaf certificate chained to the name-constrained
// intermediate CA. Refuses any SNI outside .<domain>.
func (c *LocalCA) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		return nil, errors.New("missing TLS client hello")
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hello.ServerName)), ".")
	if host == "" {
		return nil, errors.New("TLS SNI server name is required")
	}
	if !isWithinDomain(host, c.domain) {
		return nil, fmt.Errorf("hostname %q is outside constrained domain .%s", host, c.domain)
	}
	if err := validateDNSLabels(host); err != nil {
		return nil, fmt.Errorf("invalid SNI hostname %q: %w", host, err)
	}
	return c.CertificateForHost(host)
}

// CertificateForHost returns a cached or freshly minted TLS leaf certificate
// (including the intermediate CA chain) for host.
func (c *LocalCA) CertificateForHost(host string) (*tls.Certificate, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if !isWithinDomain(host, c.domain) {
		return nil, fmt.Errorf("hostname %q is outside constrained domain .%s", host, c.domain)
	}
	now := time.Now()

	c.mu.Lock()
	if entry, ok := c.leaves[host]; ok && now.Add(leafRefreshWindow).Before(entry.notAfter) {
		cert := entry.cert
		c.mu.Unlock()
		return cert, nil
	}
	c.mu.Unlock()

	leaf, notAfter, err := c.mintLeaf(host, now)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.leaves[host]; !exists {
		if len(c.order) >= maxCachedLeaves {
			evict := c.order[0]
			c.order = c.order[1:]
			delete(c.leaves, evict)
		}
		c.order = append(c.order, host)
	}
	c.leaves[host] = &cachedLeaf{
		cert:      leaf,
		notAfter:  notAfter,
		hostLower: host,
	}
	return leaf, nil
}

func (c *LocalCA) mintLeaf(host string, now time.Time) (*tls.Certificate, time.Time, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	notBefore := now.Add(-1 * time.Hour)
	notAfter := now.Add(leafValidity)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"tunneler"},
		},
		DNSNames:              []string{host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.interCert, &priv.PublicKey, c.interKey)
	if err != nil {
		return nil, time.Time{}, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.interCertDER},
		PrivateKey:  priv,
		Leaf:        parsed,
	}
	return tlsCert, notAfter, nil
}

func allIPRanges() []*net.IPNet {
	return []*net.IPNet{
		{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
}

func generateRootCA(peerLabel, domain string) (*x509.Certificate, []byte, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("%s (%s - .%s)", caCommonNamePrefix, peerLabel, domain),
			Organization: []string{"tunneler"},
		},
		NotBefore:                   now.Add(-1 * time.Hour),
		NotAfter:                    now.Add(caValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{domain},
		ExcludedIPRanges:            allIPRanges(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, certPEM, priv, nil
}

func generateIntermediateCA(root *x509.Certificate, rootKey *ecdsa.PrivateKey, peerLabel, domain string) (*x509.Certificate, []byte, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("tunneler Intermediate CA (%s - .%s)", peerLabel, domain),
			Organization: []string{"tunneler"},
		},
		NotBefore:                   now.Add(-1 * time.Hour),
		NotAfter:                    now.Add(caValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{domain},
		ExcludedIPRanges:            allIPRanges(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &priv.PublicKey, rootKey)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, certPEM, priv, nil
}

func loadCAKeyPair(certPath, keyPath string) (*x509.Certificate, []byte, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, nil, errors.New("invalid CA private key PEM")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		ecKey, ecErr := x509.ParseECPrivateKey(keyBlock.Bytes)
		if ecErr != nil {
			return nil, nil, nil, fmt.Errorf("parse CA private key: %w", err)
		}
		keyAny = ecKey
	}
	ecKey, ok := keyAny.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, nil, errors.New("CA private key is not ECDSA")
	}
	return cert, certPEM, ecKey, nil
}

func writeCAKeyPair(certPath, keyPath string, certPEM []byte, key *ecdsa.PrivateKey) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(certPath, certPEM, 0o644)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tunneler-tls-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// ParseCertPEM decodes a single X.509 certificate from PEM bytes.
func ParseCertPEM(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// CertSHA256Hex returns the lowercase hex SHA-256 fingerprint of cert.
func CertSHA256Hex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// ValidatePeerCACert verifies that certPEM is a valid, non-expired self-signed
// CA certificate whose X.509 Name Constraints strictly restrict issuance to
// domain (or a subdomain of domain). Any unconstrained CA or CA permitting
// external domains is rejected.
func ValidatePeerCACert(certPEM []byte, domain string, now time.Time) (*x509.Certificate, error) {
	dom, err := localdns.NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid peer CA certificate: %w", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return nil, errors.New("peer certificate is not a CA")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errors.New("peer CA certificate is expired or not yet valid")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, fmt.Errorf("peer CA certificate self-signature invalid: %w", err)
	}
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 {
		return nil, fmt.Errorf("peer CA must have critical X.509 Name Constraints restricted to .%s", dom)
	}
	if len(cert.PermittedIPRanges) > 0 {
		return nil, errors.New("peer CA permits IP address certificates; refusing to trust")
	}
	for _, permitted := range cert.PermittedDNSDomains {
		p := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(permitted)), "."), ".")
		if p == "" || (p != dom && !strings.HasSuffix(p, "."+dom)) {
			return nil, fmt.Errorf("peer CA permits domain %q outside .%s; refusing to trust", permitted, dom)
		}
	}
	return cert, nil
}

// SavePeerCA validates a peer's domain-constrained CA cert, stores it under
// <tlsDir>/peers/<fingerprint>.pem, and updates <tlsDir>/ca-bundle.pem.
func SavePeerCA(tlsDir string, certPEM []byte, domain string) (PeerCAInfo, error) {
	cert, err := ValidatePeerCACert(certPEM, domain, time.Now())
	if err != nil {
		return PeerCAInfo{}, err
	}
	fp := CertSHA256Hex(cert)
	peersDir := filepath.Join(tlsDir, "peers")
	if err := os.MkdirAll(peersDir, 0o700); err != nil {
		return PeerCAInfo{}, err
	}
	path := filepath.Join(peersDir, fp+".pem")
	if err := writeFileAtomic(path, certPEM, 0o644); err != nil {
		return PeerCAInfo{}, err
	}
	localPEM, _ := os.ReadFile(filepath.Join(tlsDir, "ca-cert.pem"))
	_, _ = WriteCABundle(tlsDir, localPEM)
	return PeerCAInfo{
		Fingerprint: fp,
		CommonName:  cert.Subject.CommonName,
		Domain:      domain,
		Path:        path,
		CertPEM:     append([]byte(nil), certPEM...),
	}, nil
}

// ListPeerCAs returns all stored peer CA certificates under <tlsDir>/peers/.
// Non-regular files (such as symlinks) and invalid/unconstrained certs are skipped.
func ListPeerCAs(tlsDir string) ([]PeerCAInfo, error) {
	peersDir := filepath.Join(tlsDir, "peers")
	entries, err := os.ReadDir(peersDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []PeerCAInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
			continue
		}
		path := filepath.Join(peersDir, e.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		cert, err := ParseCertPEM(data)
		if err != nil {
			continue
		}
		if !cert.IsCA || !cert.BasicConstraintsValid || !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 || len(cert.PermittedIPRanges) > 0 {
			continue
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			continue
		}
		if err := cert.CheckSignatureFrom(cert); err != nil {
			continue
		}
		dom := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cert.PermittedDNSDomains[0])), "."), ".")
		out = append(out, PeerCAInfo{
			Fingerprint: CertSHA256Hex(cert),
			CommonName:  cert.Subject.CommonName,
			Domain:      dom,
			Path:        path,
			CertPEM:     data,
		})
	}
	slices.SortFunc(out, func(a, b PeerCAInfo) int {
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	return out, nil
}

// WriteCABundle writes <tlsDir>/ca-bundle.pem combining localRootPEM and all
// stored peer Root CA certificates (deduplicated by fingerprint).
func WriteCABundle(tlsDir string, localRootPEM []byte) (string, error) {
	bundlePath := filepath.Join(tlsDir, "ca-bundle.pem")
	seen := make(map[string]struct{})
	var buf bytes.Buffer

	appendCert := func(raw []byte) {
		cert, err := ParseCertPEM(raw)
		if err != nil {
			return
		}
		fp := CertSHA256Hex(cert)
		if _, dup := seen[fp]; dup {
			return
		}
		seen[fp] = struct{}{}
		trimmed := bytes.TrimSpace(raw)
		buf.Write(trimmed)
		buf.WriteByte('\n')
	}

	if len(localRootPEM) > 0 {
		appendCert(localRootPEM)
	}
	peers, _ := ListPeerCAs(tlsDir)
	for _, p := range peers {
		appendCert(p.CertPEM)
	}
	if buf.Len() == 0 {
		return bundlePath, nil
	}
	if err := writeFileAtomic(bundlePath, buf.Bytes(), 0o644); err != nil {
		return "", err
	}
	return bundlePath, nil
}

func caMatchesDomain(cert *x509.Certificate, domain string, now time.Time) bool {
	if cert == nil || !cert.IsCA || !cert.BasicConstraintsValid {
		return false
	}
	if now.Before(cert.NotBefore) || now.Add(30*24*time.Hour).After(cert.NotAfter) {
		return false
	}
	if len(cert.PermittedDNSDomains) != 1 {
		return false
	}
	return strings.EqualFold(strings.TrimPrefix(cert.PermittedDNSDomains[0], "."), domain)
}

func signedBy(child, parent *x509.Certificate) bool {
	if child == nil || parent == nil {
		return false
	}
	return child.CheckSignatureFrom(parent) == nil
}

func isWithinDomain(host, domain string) bool {
	return len(host) > len(domain)+1 && strings.HasSuffix(host, "."+domain)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}
