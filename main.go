package main

import (
	"context"
	"fmt"
	"os"

	"github.com/SkylerOnRadio/web-scanner/internal/checks"
	"github.com/SkylerOnRadio/web-scanner/internal/checks/passive"
	"github.com/SkylerOnRadio/web-scanner/internal/config"
	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

func main() {
	err := config.InitFlags()
	if err != nil {
		fmt.Fprint(os.Stderr, "error: ", err)
		os.Exit(1)
	}

	target := models.Target{
		URL:    *config.UrlFlag,
		Method: "GET",
	}

	var check checks.Check = &passive.HeaderChecker{}
	client, err := httpx.New()
	if err != nil {
		fmt.Fprint(os.Stderr, "error: ", err)
		os.Exit(1)

	}

	findings, err := check.Run(context.Background(), client, target)
	if err != nil {
		fmt.Fprint(os.Stderr, "error: ", err)
		os.Exit(1)
	}

	fmt.Printf("\nFound %v possible vulnerabilities.\n", len(findings))
	for i, finding := range findings {
		fmt.Printf("%v\n", i+1)
		fmt.Printf("ID: %v\n", finding.CheckID)
		fmt.Printf("Title: %v\n", finding.Title)
		fmt.Printf("Severity: %v\n", finding.Severity)
		fmt.Printf("Evidence: %v\n", finding.Evidence)
		fmt.Printf("Description: %v\n\n", finding.Description)
	}
}
