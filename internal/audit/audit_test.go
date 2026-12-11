package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// startServer runs a local TLS server and returns its address and a pool
// that trusts its certificate.
func startServer(t *testing.T, config *tls.Config) (string, *x509.CertPool) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // rejected probes are expected
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server.Listener.Addr().String(), pool
}

func has(report Report, severity Severity, text string) bool {
	return slices.ContainsFunc(report.Findings, func(f Finding) bool {
		return f.Severity == severity && strings.Contains(f.Message, text)
	})
}

func TestModernServerIsClean(t *testing.T) {
	address, roots := startServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	report, err := Run(context.Background(), address, Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Errorf("unexpected findings: %v", report.Findings)
	}
	if want := []string{"TLS 1.2", "TLS 1.3"}; !slices.Equal(report.Versions, want) {
		t.Errorf("versions = %v, want %v", report.Versions, want)
	}
}

func TestDeprecatedProtocolIsCritical(t *testing.T) {
	address, roots := startServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	report, err := Run(context.Background(), address, Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	if !has(report, Critical, "TLS 1.0") || !has(report, Info, "TLS 1.3 is not supported") {
		t.Errorf("findings = %v", report.Findings)
	}
}

func TestUntrustedCertificate(t *testing.T) {
	address, _ := startServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	report, err := Run(context.Background(), address, Options{Roots: x509.NewCertPool()})
	if err != nil {
		t.Fatal(err)
	}
	if !has(report, Critical, "not trusted") {
		t.Errorf("findings = %v", report.Findings)
	}
}

func TestExpiry(t *testing.T) {
	address, roots := startServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	first, err := Run(context.Background(), address, Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset   time.Duration
		severity Severity
		text     string
	}{
		{-5*24*time.Hour - time.Hour, Warning, "expires in 5 days"},
		{24 * time.Hour, Critical, "expired on"},
	} {
		now := func() time.Time { return first.Expires.Add(tc.offset) }
		report, err := Run(context.Background(), address, Options{Roots: roots, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if !has(report, tc.severity, tc.text) {
			t.Errorf("offset %v: findings = %v", tc.offset, report.Findings)
		}
	}
}

func TestConnectionFailureIsAnError(t *testing.T) {
	address, _ := startServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, address, Options{}); err == nil {
		t.Error("expected an error")
	}
}
