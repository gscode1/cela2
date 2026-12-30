package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
)

// renewBefore is how long before expiry the server cert is reissued.
const renewBefore = 30 * 24 * time.Hour

type Bundle struct {
	Dir        string
	CACert     *x509.Certificate
	CAKey      *ecdsa.PrivateKey
	CACertPEM  []byte
	ServerCert tls.Certificate
	AdminKey   string
}

// EnsurePKI loads or generates the CA, server TLS cert, and admin API key under dir.
func EnsurePKI(dir string, hostSANs []string) (*Bundle, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	srvCertPath := filepath.Join(dir, "server.crt")
	srvKeyPath := filepath.Join(dir, "server.key")
	adminKeyPath := filepath.Join(dir, "admin.key")

	caCert, caKey, caCertPEM, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		return nil, fmt.Errorf("CA: %w", err)
	}
	srvTLSCert, err := loadOrCreateServerCert(srvCertPath, srvKeyPath, caCert, caKey, hostSANs)
	if err != nil {
		return nil, fmt.Errorf("server cert: %w", err)
	}
	adminKey, err := loadOrCreateAdminKey(adminKeyPath)
	if err != nil {
		return nil, fmt.Errorf("admin key: %w", err)
	}
	return &Bundle{
		Dir:        dir,
		CACert:     caCert,
		CAKey:      caKey,
		CACertPEM:  caCertPEM,
		ServerCert: srvTLSCert,
		AdminKey:   adminKey,
	}, nil
}

// GenerateCA creates a new root CA certificate and key pair in memory.
func GenerateCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Cela 2.0 Root CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM, nil
}

// CertHolder serves a node TLS certificate that can be renewed in place without restarting.
type CertHolder struct {
	mu       sync.RWMutex
	cert     tls.Certificate
	leaf     *x509.Certificate
	certPath string
	keyPath  string
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	hostSANs []string
}

func NewCertHolder(bundle *Bundle, hostSANs []string) (*CertHolder, error) {
	leaf, err := x509.ParseCertificate(bundle.ServerCert.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &CertHolder{
		cert:     bundle.ServerCert,
		leaf:     leaf,
		certPath: filepath.Join(bundle.Dir, "server.crt"),
		keyPath:  filepath.Join(bundle.Dir, "server.key"),
		caCert:   bundle.CACert,
		caKey:    bundle.CAKey,
		hostSANs: slices.Clone(hostSANs),
	}, nil
}

func (h *CertHolder) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	h.mu.RLock()
	c := h.cert
	h.mu.RUnlock()
	return &c, nil
}

func (h *CertHolder) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	h.mu.RLock()
	c := h.cert
	h.mu.RUnlock()
	return &c, nil
}

func (h *CertHolder) NotAfter() time.Time {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.leaf.NotAfter
}

// RenewIfNeeded reissues the node certificate when within renewBefore of expiry.
func (h *CertHolder) RenewIfNeeded() (bool, error) {
	h.mu.RLock()
	if h.caKey == nil || time.Until(h.leaf.NotAfter) > renewBefore {
		h.mu.RUnlock()
		return false, nil
	}
	h.mu.RUnlock()

	cert, err := loadOrCreateServerCert(h.certPath, h.keyPath, h.caCert, h.caKey, h.hostSANs)
	if err != nil {
		return false, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return false, err
	}
	h.mu.Lock()
	h.cert = cert
	h.leaf = leaf
	h.mu.Unlock()
	return true, nil
}

// IssueNodeCert signs a dual-purpose server/client cert for a cluster node.
func IssueNodeCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, nodeName string, hostSANs []string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	cn := strings.TrimSpace(nodeName)
	if cn == "" {
		cn = "cela-server"
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	if nodeName != "" && nodeName != "localhost" && net.ParseIP(nodeName) == nil {
		tmpl.DNSNames = append(tmpl.DNSNames, nodeName)
	}
	for _, s := range hostSANs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if !slices.ContainsFunc(tmpl.IPAddresses, ip.Equal) {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		} else if !slices.Contains(tmpl.DNSNames, s) {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// GenerateAdminKey creates a random hex bearer token for the CLI and inter-node calls.
func GenerateAdminKey() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func loadOrCreateCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certPEM, err := os.ReadFile(certPath)
	if err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, nil, nil, err
		}
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			return nil, nil, nil, err
		}
		key, err := parseECKeyPEM(keyPEM)
		if err != nil {
			return nil, nil, nil, err
		}
		return cert, key, certPEM, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, err
	}

	cert, key, certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		return nil, nil, nil, err
	}
	// The key goes first: a crash in between then leaves no cert, and the next start
	// generates a new pair instead of failing on the missing key.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	return cert, key, certPEM, nil
}

func loadOrCreateServerCert(certPath, keyPath string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, hostSANs []string) (tls.Certificate, error) {
	name, sans := "cela-server", hostSANs
	oldPEM, _ := os.ReadFile(certPath)
	if leaf, err := parseCertPEM(oldPEM); err == nil {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err == nil && time.Until(leaf.NotAfter) > renewBefore {
			return cert, nil
		}
		// Peers may reach this node by names that only the old cert records. Keep
		// them even if the key does not match, as after a crash between the two writes below.
		name = leaf.Subject.CommonName
		sans = slices.Clone(leaf.DNSNames)
		for _, ip := range leaf.IPAddresses {
			sans = append(sans, ip.String())
		}
		sans = append(sans, hostSANs...)
	}
	certPEM, keyPEM, err := IssueNodeCert(caCert, caKey, name, sans)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp.*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func loadOrCreateAdminKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		k := strings.TrimSpace(string(data))
		if raw, err := hex.DecodeString(k); err != nil || len(raw) != 32 {
			return "", fmt.Errorf("%s must hold 64 hex characters", path)
		}
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	k, err := GenerateAdminKey()
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(path, []byte(k+"\n"), 0o600); err != nil {
		return "", err
	}
	return k, nil
}

// BuildSandboxCertDir writes cela-ca.pem (for NODE_EXTRA_CA_CERTS) and a merged
// ca-bundle.pem (system roots + Cela CA, for SSL_CERT_FILE/REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE).
// extraCAPEM may be nil; when set (e.g. test upstream CA), it is appended too.
func BuildSandboxCertDir(caCertPEM, extraCAPEM []byte, outDir string) (caPath, bundlePath string, err error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	sysRoots, err := findSystemCABundle()
	if err != nil {
		return "", "", err
	}
	var extraBuf strings.Builder
	extraBuf.Write(caCertPEM)
	if len(extraCAPEM) > 0 {
		extraBuf.WriteByte('\n')
		extraBuf.Write(extraCAPEM)
	}
	caPath = filepath.Join(outDir, "cela-ca.pem")
	if err := os.WriteFile(caPath, []byte(extraBuf.String()), 0o644); err != nil {
		return "", "", err
	}
	var merged strings.Builder
	merged.Write(sysRoots)
	merged.WriteByte('\n')
	merged.WriteString(extraBuf.String())
	bundlePath = filepath.Join(outDir, "ca-bundle.pem")
	if err := os.WriteFile(bundlePath, []byte(merged.String()), 0o644); err != nil {
		return "", "", err
	}
	return caPath, bundlePath, nil
}

func findSystemCABundle() ([]byte, error) {
	candidates := []string{
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/cert.pem",
	}
	for _, p := range candidates {
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			return data, nil
		}
	}
	return nil, errors.New("no system CA bundle found on host")
}

// CertMinter mints and caches per-host TLS leaf certificates signed by Cela's CA.
type CertMinter struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	mu     sync.Mutex
	cache  map[string]*cachedCert
}

type cachedCert struct {
	cert    *tls.Certificate
	expires time.Time
}

func NewCertMinter(caCert *x509.Certificate, caKey *ecdsa.PrivateKey) *CertMinter {
	return &CertMinter{
		caCert: caCert,
		caKey:  caKey,
		cache:  make(map[string]*cachedCert),
	}
}

func (m *CertMinter) CertFor(host string) (*tls.Certificate, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.cache[h]; ok && c.expires.Sub(now) > time.Hour {
		return c.cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	exp := now.Add(24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: h},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(h); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{h}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	m.cache[h] = &cachedCert{cert: cert, expires: exp}
	return cert, nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseECKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
