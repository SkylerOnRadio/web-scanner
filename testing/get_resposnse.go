package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Enter the link to send http request to")
		os.Exit(2)
	}

	if len(os.Args) > 2 {
		fmt.Fprintln(os.Stderr, "Only enter the url of the site to send request to.")
		os.Exit(2)
	}

	url := os.Args[1]
	res, err := http.Get(url)
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println(res.StatusCode)
	fmt.Println("Final Url:", res.Request.URL)

	for key, val := range res.Header {
		fmt.Printf("%v: %v\n", key, val)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, 200))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(body))

	res.Body.Close()
}
