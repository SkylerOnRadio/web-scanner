package passive

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

type HeaderChecker struct{}

var headerRules = []struct {
	title       string
	severity    models.Severity
	description string
	remediation string
}{
	{
		title:       "X-Frame-Options",
		severity:    models.Low,
		description: "Others can embed their website in their sites and perform clickjacking.",
		remediation: "Add X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN to the response headers.",
	},
	{
		title:       "X-Content-Type-Options",
		severity:    models.Low,
		description: "Browsers may reinterpret the content sent and may cause malicious scripts to be executed.",
		remediation: "Add X-Content-Type-Options: nosniff to response headers.",
	},
	{
		title:       "Strict-Transport-Security",
		severity:    models.Low,
		description: "The website may be accessed over HTTP",
		remediation: "Add Strict-Transport-Security to the response headers.",
	},
	{
		title:       "Content-Security-Policy",
		severity:    models.Medium,
		description: "XSS attacks are easier to exploit with this header missing.",
		remediation: "Add \"Content-Security-Policy: default-src 'self'; img-src 'self' example.com\" to the response headers.",
	},
	{
		title:       "Referrer-Policy",
		severity:    models.Low,
		description: "Referred websites have access to the whole URL of the page referring the website, this may lead to sensitive parameters being given away.",
		remediation: "Add Referrer-Policy header to the response headers.",
	},
}

func (hc *HeaderChecker) ID() string {
	return "headers"
}

func (hc *HeaderChecker) Run(ctx context.Context, c *httpx.Client, t models.Target) ([]models.Finding, error) {
	res, err := c.Get(ctx, t.URL)
	if err != nil {
		return nil, err
	}

	headers := res.Header
	findings := []models.Finding{}

	for _, rule := range headerRules {
		canBeSkipped := false
		val := headers.Get(rule.title)

		if rule.title == "Strict-Transport-Security" {
			u, err := url.Parse(t.URL)
			if err != nil {
				continue
			}

			scheme := strings.ToLower(u.Scheme)
			switch scheme {
			case "https":
			default:
				canBeSkipped = true
			}
		}

		if rule.title == "X-Frame-Options" {
			for _, policy := range headers.Values("Content-Security-Policy") {
				for rawDir := range strings.SplitSeq(policy, ";") {
					fields := strings.Fields(strings.TrimSpace(rawDir))
					if len(fields) == 0 {
						continue
					}
					if strings.ToLower(fields[0]) == "frame-ancestors" {
						if len(fields) > 1 && !slices.Contains(fields[1:], "*") {
							canBeSkipped = true
						}
					}
				}
			}
		}

		if val == "" && !canBeSkipped {
			findings = append(findings, models.Finding{
				CheckID:     hc.ID(),
				Title:       fmt.Sprintf("Missing %s header.", rule.title),
				Severity:    rule.severity,
				URL:         t.URL,
				Evidence:    fmt.Sprintf("Could not find header '%s' in the response header.", rule.title),
				Description: rule.description,
				Remediation: rule.remediation,
			})
		}
	}

	return findings, nil
}
