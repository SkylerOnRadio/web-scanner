package models

type Severity int

const (
	Low Severity = iota
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case 0:
		return "LOW"
	case 1:
		return "MEDIUM"
	case 2:
		return "HIGH"
	default:
		return "UNKNOWN"
	}
}

// not a part of check
type Target struct {
	URL    string
	Method string
	Params map[string]string
	IsForm bool
}

type Finding struct {
	CheckID     string
	Title       string
	Severity    Severity
	URL         string
	Parameter   string
	Payload     string
	Evidence    string
	Description string
	Remediation string
}
