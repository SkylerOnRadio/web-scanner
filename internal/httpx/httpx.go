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
	status int
	header http.Header
	body   []byte
}

type Client struct {
	client       *http.Client
	userAgent    string
	maxBodyBytes int64
}

func New(maxBodyBytes int64, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{
		client:       client,
		maxBodyBytes: maxBodyBytes,
		userAgent:    fmt.Sprintf("webscanner/0.1 (%s; %s)", runtime.GOOS, runtime.GOARCH),
	}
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

	body, err := io.ReadAll(io.LimitReader(res.Body, c.maxBodyBytes))
	if err != nil {
		return nil, err
	}

	resp := &Response{
		status: res.StatusCode,
		header: res.Header,
		body:   body,
	}

	return resp, nil
}

func (c *Client) Get(ctx context.Context, url string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	return c.Do(ctx, req)
}
