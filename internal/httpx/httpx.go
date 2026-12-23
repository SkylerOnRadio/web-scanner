package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"time"
)

type Response struct {
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
}

type Client struct {
	client       *http.Client
	userAgent    string
	maxBodyBytes int64
	timeout      time.Duration
}

type Options func(*Client) error

func WithMaxBodyBytes(size int64) func(*Client) error {
	return func(c *Client) error {
		if size < 0 {
			return errors.New("Max Body Size cannot be less than 0")
		}
		c.maxBodyBytes = size
		return nil
	}
}

func WithTimeout(timeout time.Duration) func(*Client) error {
	return func(c *Client) error {
		if timeout < 0 {
			return errors.New("Timeout cannot be less than 0")
		}
		c.timeout = timeout
		return nil
	}
}

func WithTLSConfig(cfg *tls.Config) func(*Client) error {
	return func(c *Client) error {
		if cfg == nil {
			return errors.New("TLS config cannot be nil")
		}

		var tr *http.Transport
		base, ok := c.client.Transport.(*http.Transport)
		if ok && base != nil {
			tr = base.Clone()
		} else if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
			tr = def.Clone()
		} else {
			tr = &http.Transport{}
		}

		tr.TLSClientConfig = cfg
		c.client.Transport = tr
		return nil
	}
}

func New(opts ...Options) (*Client, error) {
	client := &Client{
		maxBodyBytes: 1_000_000,
		userAgent:    fmt.Sprintf("webscanner/0.1 (%s; %s)", runtime.GOOS, runtime.GOARCH),
		timeout:      5 * time.Second,
	}

	client.client = &http.Client{
		Timeout: client.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, opt := range opts {
		err := opt(client)
		if err != nil {
			return nil, fmt.Errorf("option failed %w", err)
		}
	}
	client.client.Timeout = client.timeout

	return client, nil
}

func (c *Client) Do(ctx context.Context, req *http.Request) (*Response, error) {
	ctxReq := req.Clone(ctx)
	if ctxReq.Header.Get("User-Agent") == "" && c.userAgent != "" {
		ctxReq.Header.Set("User-Agent", c.userAgent)
	}

	res, err := c.client.Do(ctxReq)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, c.maxBodyBytes+1))
	if err != nil {
		return nil, err
	}

	truncated := int64(len(body)) > c.maxBodyBytes
	if truncated {
		body = body[:c.maxBodyBytes]
	}

	resp := &Response{
		Status:    res.StatusCode,
		Header:    res.Header,
		Body:      body,
		Truncated: truncated,
	}

	return resp, nil
}

func (c *Client) Get(ctx context.Context, url string) (*Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	return c.Do(ctx, req)
}
