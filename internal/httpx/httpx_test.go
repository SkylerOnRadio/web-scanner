package httpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

type testServer struct {
	*httptest.Server
	finalHits atomic.Int32
}

func newMux(ts *testServer) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		ts.finalHits.Add(1)
		fmt.Fprintf(w, "final")
	})

	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})

	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2000))
	})

	mux.HandleFunc("/agent", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.UserAgent())
	})

	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})

	mux.HandleFunc("/200", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/404", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	return mux
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	ts := &testServer{}
	mux := newMux(ts)

	ts.Server = httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func mustReq(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestDoDoesNotFollowRedirect(t *testing.T) {
	ts := newTestServer(t)
	c, err := New(WithMaxBodyBytes(500), WithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	resp, err := c.Do(context.Background(), mustReq(t, ts.URL+"/redirect"))
	if err != nil {
		t.Fatal(err)
	}

	// check for 302 status code
	if resp.Status != http.StatusFound {
		t.Errorf("status = %d, want 302", resp.Status)
	}
	// check that the final url is not /final and is still /redirect
	if got := resp.Header.Get("Location"); got != "/final" {
		t.Errorf("Location = %q, want /final", got)
	}
	// make sure no redirect attempt was made at all
	if n := ts.finalHits.Load(); n != 0 {
		t.Errorf("redirect target was requested %d times, want 0", n)
	}
}

func TestDoContextDeadline(t *testing.T) {
	ts := newTestServer(t)
	c, err := New(WithMaxBodyBytes(500), WithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = c.Do(ctx, mustReq(t, ts.URL+"/slow"))

	// make sure that the err recieved is a Timeout
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
	// make sure that time is less than 1s
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v, want well under 1s", elapsed)
	}
}

func TestStatusResponses(t *testing.T) {
	ts := newTestServer(t)

	cases := []struct {
		path string
		want int
	}{
		{"/200", 200},
		{"/404", 404},
	}

	client, err := New(WithMaxBodyBytes(500), WithTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	for _, test := range cases {
		res, err := client.Do(context.Background(), mustReq(t, ts.URL+test.path))
		if err != nil {
			t.Fatalf("err = %v", err)
		}

		if res.Status != test.want {
			t.Errorf("For client.Do() fucntion, expected to receive %v from %s, recieved %v.", test.want, test.path, res.Status)
		}

		res, err = client.Get(context.Background(), ts.URL+test.path)
		if err != nil {
			t.Fatalf("err = %v", err)
		}

		if res.Status != test.want {
			t.Errorf("For client.Get() fucntion, expected to receive %v from %s, recieved %v.", test.want, test.path, res.Status)
		}
	}
}

func TestResponseSize(t *testing.T) {
	ts := newTestServer(t)
	cases := []struct {
		bodySize       int64
		shouldTruncate bool
	}{
		{1000, true},
		{2000, false},
	}

	for _, test := range cases {
		client, err := New(WithMaxBodyBytes(test.bodySize), WithTimeout(100*time.Millisecond))

		res, err := client.Do(context.Background(), mustReq(t, ts.URL+"/big"))
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		body := res.Body

		if int64(len(body)) != test.bodySize {
			t.Errorf("Expected a body of %v bytes from path '/big', recieved %v bytes.", test.bodySize, len(body))
		}
		if test.shouldTruncate != res.Truncated {
			t.Errorf("Expected the field truncated to be '%v', but the truncated field is set to '%v'", test.shouldTruncate, res.Truncated)
		}
	}
}

func TestUserAgent(t *testing.T) {
	ts := newTestServer(t)
	client, err := New(WithMaxBodyBytes(500), WithTimeout(100*time.Millisecond))

	res, err := client.Do(context.Background(), mustReq(t, ts.URL+"/agent"))
	if err != nil {
		t.Fatalf("err = %v", err)
	}

	body := res.Body
	userAgent := string(body)
	eUserAgent := fmt.Sprintf("webscanner/0.1 (%s; %s)", runtime.GOOS, runtime.GOARCH)

	if userAgent != eUserAgent {
		t.Errorf("Expected UserAgent: '%s' but recieved '%s'", eUserAgent, userAgent)
	}
}

func TestPreCancel(t *testing.T) {
	ts := newTestServer(t)
	client, err := New(WithMaxBodyBytes(500), WithTimeout(100*time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = client.Do(ctx, mustReq(t, ts.URL+"/200"))

	if !errors.Is(err, context.Canceled) {
		t.Errorf("Expected error context.Cancelled, recieved %v", err)
	}
}

func TestClientTimeout(t *testing.T) {
	ts := newTestServer(t)
	client, err := New(WithMaxBodyBytes(500), WithTimeout(100*time.Millisecond))

	start := time.Now()
	_, err = client.Do(context.Background(), mustReq(t, ts.URL+"/slow"))
	if err == nil {
		t.Error("Expected a timeout error got none")
	}

	var netErr net.Error

	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("expected timeout error, got %v", err)
	}

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("timed out in %v, want well under 1s", elapsed)
	}
}

func closedPortURL(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	addr := ln.Addr().String()
	_ = ln.Close()

	return "http://" + addr
}

func TestClosedPort(t *testing.T) {
	url := closedPortURL(t)
	client, err := New(WithMaxBodyBytes(500), WithTimeout(200*time.Millisecond))
	if err != nil {
		t.Fatalf("Error occured: %v", err)
	}

	_, err = client.Do(context.Background(), mustReq(t, url))
	if err == nil {
		t.Fatal("explected connection error for closed port not nil")
	}

	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "dial" {
		t.Errorf("expected dial *net.OpError, got %T: %v", err, err)
	}
}
