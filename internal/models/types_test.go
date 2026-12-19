package models

import (
	"fmt"
	"testing"
)

func TestSeverityString(t *testing.T) {
	cases := []struct {
		s        Severity
		expected string
	}{
		{Low, "LOW"},
		{Medium, "MEDIUM"},
		{High, "HIGH"},
		{3, "UNKNOWN"},
	}

	for _, val := range cases {
		res := fmt.Sprint(val.s)
		if res != val.expected {
			t.Errorf("Severity struct on String function failed test. Expected: %v, Recived: %v, Input: %v", val.expected, res, val.s)
		}
	}
}
