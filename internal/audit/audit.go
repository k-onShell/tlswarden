// Package audit inspects the TLS configuration and certificate of a server.
package audit

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// Severity orders findings from informational to critical.
type Severity int

const (
	Info Severity = iota
	Warning
	Critical
)

func (s Severity) String() string {
	return [...]string{"INFO", "WARNING", "CRITICAL"}[s]
}

// MarshalText makes severities readable in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Finding is one observation about a server.
type Finding struct {
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Report is the result of auditing one server.
type Report struct {
	Target   string    `json:"target"`
	Versions []string  `json:"versions"`
	Cipher   string    `json:"cipher,omitempty"`
	Expires  time.Time `json:"expires"`
	Findings []Finding `json:"findings"`
}

// Worst returns the highest severity in the report.
func (r Report) Worst() Severity {
	worst := Info
	for _, f := range r.Findings {
		worst = max(worst, f.Severity)
	}
	return worst
}

func (r *Report) add(s Severity, format string, args ...any) {
	r.Findings = append(r.Findings, Finding{s, fmt.Sprintf(format, args...)})
}

// Options configures an audit. The zero value is usable.
type Options struct {
	Timeout    time.Duration    // per connection, default 5s
	ExpiryDays int              // warn when fewer days remain, default 21
	Roots      *x509.CertPool   // default: system roots
	Now        func() time.Time // default: time.Now
}

var versions = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}

// Run audits target, written as host or host:port (default port 443).
func Run(ctx context.Context, target string, opts Options) (Report, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.ExpiryDays <= 0 {
		opts.ExpiryDays = 21
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "443"
	}
	address := net.JoinHostPort(host, port)
	report := Report{Target: address, Versions: []string{}, Findings: []Finding{}}

	var best *tls.ConnectionState
	var lastErr error
	for _, version := range versions {
		state, err := handshake(ctx, address, host, version, opts.Timeout)
		if err != nil {
			lastErr = err
			continue
		}
		best = state
		name := tls.VersionName(version)
		report.Versions = append(report.Versions, name)
		if version < tls.VersionTLS12 {
			report.add(Critical, "deprecated protocol %s is accepted", name)
		}
	}
	if best == nil {
		return report, fmt.Errorf("no TLS handshake succeeded: %w", lastErr)
	}
	if best.Version < tls.VersionTLS13 {
		report.add(Info, "TLS 1.3 is not supported")
	}
	report.Cipher = tls.CipherSuiteName(best.CipherSuite)
	for _, suite := range tls.InsecureCipherSuites() {
		if suite.ID == best.CipherSuite {
			report.add(Critical, "insecure cipher suite negotiated: %s", suite.Name)
		}
	}
	checkCertificate(&report, best.PeerCertificates, host, opts)
	return report, nil
}

// handshake connects with exactly one protocol version. Verification is off
// because broken certificates must be reported rather than abort the audit.
// checkCertificate verifies the chain, and no data is ever sent.
func handshake(ctx context.Context, address, host string, version uint16, timeout time.Duration) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{
		ServerName:         host,
		MinVersion:         version,
		MaxVersion:         version,
		InsecureSkipVerify: true, //nolint:gosec // see the comment above
	}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	return &state, nil
}

func checkCertificate(report *Report, chain []*x509.Certificate, host string, opts Options) {
	if len(chain) == 0 {
		report.add(Critical, "the server sent no certificate")
		return
	}
	leaf, now := chain[0], opts.Now()
	report.Expires = leaf.NotAfter

	days := int(leaf.NotAfter.Sub(now).Hours() / 24)
	switch {
	case now.After(leaf.NotAfter):
		report.add(Critical, "the certificate expired on %s", leaf.NotAfter.Format(time.DateOnly))
	case now.Before(leaf.NotBefore):
		report.add(Critical, "the certificate is not valid until %s", leaf.NotBefore.Format(time.DateOnly))
	case days < opts.ExpiryDays:
		report.add(Warning, "the certificate expires in %d days", days)
	}

	if err := leaf.VerifyHostname(host); err != nil {
		report.add(Critical, "the certificate does not match the host: %v", err)
	}

	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: opts.Roots, Intermediates: intermediates, CurrentTime: now})
	var invalid x509.CertificateInvalidError
	// Expiry has already been reported with a clearer message.
	if err != nil && !(errors.As(err, &invalid) && invalid.Reason == x509.Expired) {
		report.add(Critical, "the certificate is not trusted: %v", err)
	}

	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			report.add(Critical, "weak RSA key: %d bits", key.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if key.Curve.Params().BitSize < 256 {
			report.add(Critical, "weak ECDSA key: %d bits", key.Curve.Params().BitSize)
		}
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		report.add(Critical, "weak signature algorithm: %s", leaf.SignatureAlgorithm)
	}
}
