package checks

import (
	"context"

	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

type Check interface {
	ID() string
	Run(ctx context.Context, c *httpx.Client, t models.Target) ([]models.Finding, error)
}
