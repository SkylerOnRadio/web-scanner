package passive

import (
	"context"
	"fmt"

	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

type HeaderChecker struct{}

var checks = map[string]string{
	"X-Frame-Options":           "Others can embed thier website in thier sites and perform clickjacking.",
	"X-Content-Type-Options":    "Browsers may reinterpret the content sent and may cause malicious scripts to be executed.",
	"Content-Type":              "Your website does not indicate the original media type sent by the website, the responses may be reinterpreted and may cause malicious activity.",
	"Strict-Transport-Security": "The website may be accessed over HTTP.",
	"Content Security Policy":   "XSS attacks may occur with this header missing.",
}

func (hc *HeaderChecker) ID() string {
	return "headers"
}

func (hc *HeaderChecker) Run(ctx context.Context, c *httpx.Client, t models.Target) ([]models.Finding, error) {
	res, err := c.Get(context.Background(), t.URL)
	if err != nil {
		return []models.Finding{}, err
	}

	headers := res.Header
	findings := []models.Finding{}

	for header, description := range checks {
		val := headers.Get(header)

		if val == "" {
			findings = append(findings, models.Finding{
				CheckID:     hc.ID(),
				Title:       fmt.Sprintf("Missing %s header.", header),
				Severity:    models.Low,
				Evidence:    fmt.Sprintf("Counld not find header '%s' in the response header.", header),
				Description: description,
			})
		}
	}

	return findings, nil
}
