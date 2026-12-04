// Package authpeer implements a Tailnet-bound mutual-TLS token broker so an
// unenrolled machine can borrow short-lived ID tokens from an enrolled
// machine without ever holding the enrolled machine's refresh token.
package authpeer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultPort is the TCP port that "tunneler auth serve" listens on by default.
const DefaultPort = 41920

const (
	fingerprintPrefix = "sha256:"
	sasAlphabet       = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	certClockSkew     = 5 * time.Minute
	certLifetime      = 10 * 365 * 24 * time.Hour
)

// GenerateIdentity creates a self-signed Ed25519 certificate and private key
// encoded as PEM strings. Both sides identify each other by pinning the
// certificate's SHA-256 fingerprint rather than relying on a CA.
func GenerateIdentity(commonName string) (certPEM, keyPEM string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate Ed25519 key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", fmt.Errorf("generate certificate serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-certClockSkew),
		NotAfter:     now.Add(certLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return "", "", fmt.Errorf("create certificate: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return string(cPEM), string(kPEM), nil
}

// ParseIdentity parses a PEM-encoded certificate and private key, validates
// that it is a self-signed Ed25519 identity, and returns the tls.Certificate
// (with Leaf populated) along with its canonical SHA-256 fingerprint.
func ParseIdentity(certPEM, keyPEM string) (tls.Certificate, string, error) {
	tlsCert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse identity keypair: %w", err)
	}
	if len(tlsCert.Certificate) == 0 {
		return tls.Certificate{}, "", errors.New("identity has no certificate")
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse identity leaf certificate: %w", err)
	}
	if err := VerifySelfSignedEd25519(leaf, time.Now()); err != nil {
		return tls.Certificate{}, "", err
	}
	tlsCert.Leaf = leaf
	return tlsCert, CertFingerprint(leaf), nil
}

// CertFingerprint returns the canonical SHA-256 fingerprint of a certificate's
// raw DER bytes ("sha256:<64 hex chars>").
func CertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return fingerprintPrefix + hex.EncodeToString(sum[:])
}

// ShortFingerprint returns a 12-character hex prefix of a fingerprint for
// display and peer lookup.
func ShortFingerprint(fp string) string {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fp)), fingerprintPrefix)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// EqualFingerprint compares two canonical SHA-256 fingerprints in constant time.
func EqualFingerprint(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if len(a) != len(b) || !strings.HasPrefix(a, fingerprintPrefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// VerifySelfSignedEd25519 checks that cert carries an Ed25519 public key, has
// a valid self-signature, and is valid at now (with a small clock-skew window).
func VerifySelfSignedEd25519(cert *x509.Certificate, now time.Time) error {
	if cert == nil {
		return errors.New("missing peer certificate")
	}
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
		return errors.New("peer certificate does not use an Ed25519 key")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return fmt.Errorf("invalid self-signed peer certificate: %w", err)
	}
	if now.Add(certClockSkew).Before(cert.NotBefore) {
		return errors.New("peer certificate is not yet valid")
	}
	if now.Add(-certClockSkew).After(cert.NotAfter) {
		return errors.New("peer certificate has expired")
	}
	return nil
}

// ComputeSAS derives a 6-character Short Authentication String ("XXX-XXX")
// bound to the server certificate fingerprint, client certificate fingerprint,
// and per-request nonce. Both sides compute this independently so a person
// comparing the two terminals detects any MITM.
func ComputeSAS(serverFP, clientFP, nonce string) string {
	h := sha256.New()
	h.Write([]byte("tunneler-authpeer-sas-v1\x00"))
	h.Write([]byte(strings.ToLower(strings.TrimSpace(serverFP))))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(clientFP))))
	h.Write([]byte{0})
	h.Write([]byte(nonce))
	sum := h.Sum(nil)

	// Take 30 bits (6 * 5 bits) from the digest for 6 base32 symbols.
	var bits uint32
	bits = uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	var b strings.Builder
	b.Grow(7)
	for i := range 6 {
		if i == 3 {
			b.WriteByte('-')
		}
		idx := (bits >> (27 - 5*i)) & 0x1f
		b.WriteByte(sasAlphabet[idx])
	}
	return b.String()
}

// NormalizeAddress normalizes a peer address such as "clark-mbp",
// "clark-mbp:41920", "100.64.0.5", "[fd7a::1]:41920", or
// "https://clark-mbp:41920" into a canonical "host:port" string.
func NormalizeAddress(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("peer address is empty")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("invalid peer address %q: %w", raw, err)
		}
		if u.Scheme != "https" {
			return "", fmt.Errorf("peer address %q must use https or bare host[:port], not %s://", raw, u.Scheme)
		}
		if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return "", fmt.Errorf("peer address %q must be host[:port] without path, query, or userinfo", raw)
		}
		s = u.Host
	}
	if strings.ContainsAny(s, "/?#@") {
		return "", fmt.Errorf("invalid peer address %q", raw)
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if host == "" {
			return "", fmt.Errorf("peer address %q has no host", raw)
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("peer address %q has invalid port %q", raw, port)
		}
		return net.JoinHostPort(host, strconv.Itoa(p)), nil
	}
	// Bare IPv6 literal with brackets (e.g. "[fd7a::1]") or bare host / IP.
	host := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if host == "" {
		return "", fmt.Errorf("peer address %q has no host", raw)
	}
	return net.JoinHostPort(host, strconv.Itoa(DefaultPort)), nil
}
