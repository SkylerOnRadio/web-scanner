package passive_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SkylerOnRadio/web-scanner/internal/checks"
	"github.com/SkylerOnRadio/web-scanner/internal/checks/passive"
	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

func getTLSClient(t *testing.T, server *httptest.Server) *httpx.Client {
	t.Helper()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	tlsCfg := &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}

	client, err := httpx.New(httpx.WithTLSConfig(tlsCfg))
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}
	return client
}

func TestAllPresent(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Security-Policy", "defualt-src 'src'; frame-ancestors 'none'")
				w.Header().Set("X-Frame-Options", "DENY")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
				if r.TLS != nil {
					w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
				}

				_, _ = w.Write([]byte("ok"))
			}))
	defer server.Close()

	client := getTLSClient(t, server)

	var checker checks.Check = &passive.HeaderChecker{}
	target := models.Target{
		URL:    server.URL,
		Method: "GET",
	}
	res, err := checker.Run(context.Background(), client, target)
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	if len(res) != 0 {
		t.Errorf("Expected no errors from fully secure page, found %v errors. The errors are %v", len(res), res)
	}
}

func TestAllMissing(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
	defer server.Close()

	client := getTLSClient(t, server)
	var checker checks.Check = &passive.HeaderChecker{}
	target := models.Target{
		URL:    server.URL,
		Method: "GET",
	}
	res, err := checker.Run(context.Background(), client, target)
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	if len(res) < 4 {
		t.Errorf("Expected 5 errors from insecure page, found %v errors. The errors are %v", len(res), res)
	}
}

func TestFrameAncestors(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Security-Policy", "defualt-src 'src'; frame-ancestors 'self'")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
				if r.TLS != nil {
					w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
				}

				_, _ = w.Write([]byte("ok"))
			}))
	defer server.Close()

	client := getTLSClient(t, server)
	var checker checks.Check = &passive.HeaderChecker{}
	target := models.Target{
		URL:    server.URL,
		Method: "GET",
	}
	res, err := checker.Run(context.Background(), client, target)
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	if len(res) != 0 {
		t.Errorf("Expected no errors from frame ancestor in CSP, found %v errors. The errors are %v", len(res), res)
	}
}

func TestHTSTOverHTTP(t *testing.T) {
	server := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Frame-Options", "DENY")
				w.Header().Set("Content-Security-Policy", "defualt-src 'src'; frame-ancestors 'self'")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
				if r.TLS != nil {
					w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
				}

				_, _ = w.Write([]byte("ok"))
			}))
	defer server.Close()

	client, err := httpx.New()
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	var checker checks.Check = &passive.HeaderChecker{}
	target := models.Target{
		URL:    server.URL,
		Method: "GET",
	}
	res, err := checker.Run(context.Background(), client, target)
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	if len(res) != 0 {
		t.Errorf("No error expected over HTTP, got %v errors.\n %v", len(res), res)
	}
}
