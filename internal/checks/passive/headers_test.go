package passive_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SkylerOnRadio/web-scanner/internal/checks"
	"github.com/SkylerOnRadio/web-scanner/internal/checks/passive"
	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

func TestAllPresent(t *testing.T) {
	server := httptest.NewServer(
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

	client := httpx.New(0, 5*time.Second)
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
	server := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
	defer server.Close()

	client := httpx.New(0, 5*time.Second)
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
	server := httptest.NewServer(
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

	client := httpx.New(0, 5*time.Second)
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
