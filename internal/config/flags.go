package config

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
)

var (
	UrlFlag    = flag.String("url", "", "The url for the website to be scanned for vulnerabilities.")
	Permission = flag.String("permission", "", "Acknowledgement of permission to test the website.")
)

func validateUrl() error {
	*UrlFlag = strings.TrimSpace(*UrlFlag)
	if *UrlFlag == "" {
		return errors.New("no url was passed")
	}
	u, err := url.ParseRequestURI(*UrlFlag)
	if err != nil {
		return err
	}

	switch strings.ToLower(u.Scheme) {
	case "https", "http":
	default:
		return errors.New("the url must be a http or https url")
	}

	hostname := u.Hostname()
	switch {
	case net.ParseIP(hostname).IsLoopback(), hostname == "localhost":
	case hostname == "":
		return errors.New("hostname cannot be empty")
	default:
		return errors.New("only localhost and 127.0.0.1 websites can be scanned")
	}

	return nil
}

func promptPermission(in io.Reader, out io.Writer) (bool, error) {
	scanner := bufio.NewScanner(in)
	fmt.Fprintln(out, "Do you have explicit permission to run the tool on the site from the owner?")

	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return false, err
		}
		return false, errors.New("could not read input")
	}
	val := scanner.Text()
	switch val {
	case "yes":
		return true, nil
	case "no":
		return false, errors.New("cannot scan websites that have not be taken permission for")
	default:
		return false, nil
	}
}

func takeMissingPermissionVal() (bool, error) {
	return promptPermission(os.Stdin, os.Stdout)
}

func validatePermission() error {
	valid := false
	switch *Permission {
	case "no":
		return errors.New("cannot scan websites that have not be taken permission for")
	case "yes":
		valid = true
	case "":
		ans, err := takeMissingPermissionVal()
		if err != nil {
			return err
		}
		valid = ans

	default:
		return errors.New("not a validate value for permission either 'yes' or 'no'")
	}

	if !valid {
		return errors.New("invalid permission value, either 'yes' or 'no'")
	}
	return nil
}

func InitFlags() error {
	flag.Parse()

	err := validateUrl()
	if err != nil {
		return err
	}

	err = validatePermission()
	if err != nil {
		return err
	}

	return nil
}
