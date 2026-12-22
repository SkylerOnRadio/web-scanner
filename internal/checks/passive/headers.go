package passive

import (
	"context"
	"fmt"
	"net/url"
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
		description: "Others can embed thier website in thier sites and perform clickjacking.",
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
		remediation: "Add Strict-Transprot-Security to the response headers.",
	},
	{
		title:       "Content-Security-Policy",
		severity:    models.Low,
		description: "XSS attacks may occur with this header missing.",
		remediation: "Add \"Content-Security-Policy: default-src: 'self'; img-src 'self' example.com\" to the response headers.",
	},
	{
		title:       "Referrer-Policy",
		severity:    models.Low,
		description: "Reffered websites have access to the whole URL of the page referring the website, this may lead to sensitve parameters being given away.",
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
		val := headers.Get(rule.title)

		if rule.title == "Strict-Transport-Security" {
			res, err := url.Parse(t.URL)
			if err != nil {
				fmt.Println("Url could not be parsed. Skipping Strict-Transport-Security header check")
				continue
			}

			scheme := strings.ToLower(res.Scheme)
			switch scheme {
			case "https":
				break
			case "http":
				fmt.Println("The website is served in HTTP, Strict-Transport-Security header is ignored by browsers. Skipping the check")
				continue
			default:
				fmt.Printf("Unknown website scheme %v detected, skipping Strict-Transport-Security header check.\n", scheme)
				continue
			}
		}

		if rule.title == "X-Frame-Options" {
			res := headers.Get("Content-Security-Policy")

			if res != "" {
				for _, rawDir := range strings.Split(res, ";") {
					fields := strings.Fields(strings.TrimSpace(rawDir))
					if len(fields) == 0 {
						continue
					}
					name := strings.ToLower(fields[0])
					if name == "frame-ancestors" {
						val = strings.ToLower(fields[0])
					}
				}
			}
		}

		if val == "" {
			findings = append(findings, models.Finding{
				CheckID:     hc.ID(),
				Title:       fmt.Sprintf("Missing %s header.", rule.title),
				Severity:    models.Low,
				URL:         t.URL,
				Evidence:    fmt.Sprintf("Could not find header '%s' in the response header.", rule.title),
				Description: rule.description,
				Remediation: rule.remediation,
			})
		}
	}

	return findings, nil
}
