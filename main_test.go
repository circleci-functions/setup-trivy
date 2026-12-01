package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"gotest.tools/v3/assert"

	"github.com/circleci-functions/setup-trivy/scan"
)

func TestVerdict(t *testing.T) {
	sev := []string{"CRITICAL", "HIGH"}
	assert.NilError(t, verdict(nil, sev, 1))

	failing := []scan.Finding{{ID: "CVE-1", Severity: "HIGH"}, {ID: "DS-2", Severity: "CRITICAL"}}
	assert.NilError(t, verdict(failing, sev, 0), "exit code 0 only reports")

	err := verdict(failing, sev, 3)
	var ee *exitError
	assert.Assert(t, errors.As(err, &ee))
	assert.Equal(t, ee.code, 3)
	assert.Equal(t, ee.msg, "setup-trivy: 2 findings at CRITICAL,HIGH (CRITICAL: 1, HIGH: 1): CVE-1, DS-2")
}

func TestVerdictListsAtMostMaxListed(t *testing.T) {
	var failing []scan.Finding
	for i := range maxListed + 5 {
		failing = append(failing, scan.Finding{ID: fmt.Sprintf("CVE-%d", i), Severity: "HIGH"})
	}
	err := verdict(failing, []string{"HIGH"}, 1)
	assert.Assert(t, strings.HasSuffix(err.Error(), "CVE-19, and 5 more"), err.Error())
}
