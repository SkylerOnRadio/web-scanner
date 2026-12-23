package passive_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"syscall"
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

func TestHeaderErrors(t *testing.T) {
	cases := []struct {
		name         string
		headers      []string
		headerVals   []string
		wantedErrors []string
	}{
		{
			name: "All Headers Present",
			headers: []string{
				"Content-Security-Policy",
				"X-Frame-Options",
				"X-Content-Type-Options",
				"Referrer-Policy",
				"Strict-Transport-Security",
			},
			headerVals: []string{
				"default-src 'self'",
				"DENY",
				"nosniff",
				"strict-origin-when-cross-origin",
				"max-age=31536000; includeSubDomains",
			},
			wantedErrors: []string{},
		},
		{
			name: "X-Frame-Options has *",
			headers: []string{
				"Content-Security-Policy",
				"X-Frame-Options",
				"X-Content-Type-Options",
				"Referrer-Policy",
				"Strict-Transport-Security",
			},
			headerVals: []string{
				"default-src 'self'",
				"*",
				"nosniff",
				"strict-origin-when-cross-origin",
				"max-age=31536000; includeSubDomains",
			},
			wantedErrors: []string{
				"Missing X-Frame-Options header.",
			},
		},

		{
			name:       "All headers missing",
			headers:    []string{},
			headerVals: []string{},
			wantedErrors: []string{
				"Missing Content-Security-Policy header.",
				"Missing X-Frame-Options header.",
				"Missing X-Content-Type-Options header.",
				"Missing Referrer-Policy header.",
				"Missing Strict-Transport-Security header.",
			},
		},
		{
			name: "CSP has frame-ancestors, but X-Frame-Options is missing",
			headers: []string{
				"Content-Security-Policy",
				"X-Content-Type-Options",
				"Referrer-Policy",
				"Strict-Transport-Security",
			},
			headerVals: []string{
				"default-src 'self'; frame-ancestors 'none'",
				"nosniff",
				"strict-origin-when-cross-origin",
				"max-age=31536000; includeSubDomains",
			},
			wantedErrors: []string{},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(
				http.HandlerFunc(
					func(w http.ResponseWriter, r *http.Request) {
						for idx := range test.headers {
							w.Header().Set(test.headers[idx], test.headerVals[idx])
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
				t.Fatalf("Error Occured: %v", err)
			}

			if len(res) != len(test.wantedErrors) {
				t.Errorf("Number of wanted errors and received errors don't match, wanted %v error got %v.", len(test.wantedErrors), len(res))
			}

			mismatchedErrors := []uint{}
			for idx, error := range test.wantedErrors {
				found := false
				for _, finding := range res {
					if error == finding.Title {
						found = true
					}
				}
				if !found {
					mismatchedErrors = append(mismatchedErrors, uint(idx))
				}
			}

			if len(mismatchedErrors) != 0 {
				t.Errorf("Errors don't match, wanted %+v got %+v", test.wantedErrors, res)
			}
		})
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
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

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

func TestClosedPort(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	url := server.URL
	server.Close()

	target := models.Target{
		URL: url,
	}
	client, err := httpx.New()
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}
	var checker checks.Check = &passive.HeaderChecker{}

	_, err = checker.Run(context.Background(), client, target)

	if err == nil {
		t.Errorf("Explected error for closed port, got none.")
	}

	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("expected connection refused, got %v", err)
	}
}
