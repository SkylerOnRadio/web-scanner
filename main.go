package main

import (
	"context"
	"fmt"
	"time"

	"github.com/SkylerOnRadio/web-scanner/internal/checks"
	"github.com/SkylerOnRadio/web-scanner/internal/checks/passive"
	"github.com/SkylerOnRadio/web-scanner/internal/httpx"
	"github.com/SkylerOnRadio/web-scanner/internal/models"
)

func main() {
	target := models.Target{
		URL:    "http://127.0.0.1:4280/",
		Method: "GET",
	}

	var check checks.Check = &passive.HeaderChecker{}
	client := httpx.New(1_000_000, 5*time.Second)

	findings, err := check.Run(context.Background(), client, target)
	if err != nil {
		fmt.Printf("An error occured: %v\n", err)
		return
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
