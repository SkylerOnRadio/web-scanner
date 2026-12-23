package httpx

import (
	"context"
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

type Options func(*Client)

func withMaxBodyBytes(size int64) func(*Client) {
	return func(c *Client) {
		c.maxBodyBytes = size
	}
}

func withTimeout(timeout time.Duration) func(*Client) {
	return func(c *Client) {
		c.timeout = timeout
	}
}

func New(opts ...Options) *Client {
	client := &Client{
		maxBodyBytes: 1_000_000,
		userAgent:    fmt.Sprintf("webscanner/0.1 (%s; %s)", runtime.GOOS, runtime.GOARCH),
		timeout:      5 * time.Second,
	}

	for _, opt := range opts {
		opt(client)
	}

	client.client = &http.Client{
		Timeout: client.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return client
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
