package checks

import (
	"context"
	"testing"

	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

type dummyCheck struct{}

func (d *dummyCheck) ID() string { return "dummy" }

func (d *dummyCheck) Run(ctx context.Context, c *httpx.Client, t models.Target) ([]models.Finding, error) {
	return []models.Finding{
		{CheckID: "dummy", Title: "dummy", Severity: models.Low, URL: "dummy", Parameter: "dummy", Evidence: "dummy", Description: "dummy", Remediation: "dummy"},
	}, nil
}

func TestDummyCheckThroughInterface(t *testing.T) {
	var c Check = &dummyCheck{}
	got, err := c.Run(context.Background(), &httpx.Client{}, models.Target{URL: "https://x"})
	if err != nil {
		t.Fatal("unexpected error: %w", err)
	}

	if len(got) != 1 || got[0].CheckID != "dummy" {
		t.Errorf("unexpected findings: %+v", got)
	}
}
