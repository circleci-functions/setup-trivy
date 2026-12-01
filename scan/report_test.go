package scan

import (
	"testing"

	"gotest.tools/v3/assert"
)

func TestParseSeverities(t *testing.T) {
	got, err := ParseSeverities(" high, critical ,HIGH")
	assert.NilError(t, err)
	assert.DeepEqual(t, got, []string{"CRITICAL", "HIGH"})

	_, err = ParseSeverities("CRITICAL,SEVERE")
	assert.ErrorContains(t, err, `not "SEVERE"`)
	_, err = ParseSeverities(" , ")
	assert.ErrorContains(t, err, "at least one")
}

func ids(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

func TestFindings(t *testing.T) {
	r, err := ReadReport("testdata/results.json")
	assert.NilError(t, err)
	fs := r.Findings()
	// The passing misconfiguration check is not a finding.
	assert.DeepEqual(t, ids(fs), []string{
		"CVE-2020-14040", "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003",
		"DS-0002", "github-pat", "AGPL-3.0",
	})
	assert.Equal(t, fs[1].Unfixed, true)
	assert.Equal(t, fs[0].Unfixed, false)
	assert.Equal(t, fs[3].Severity, "UNKNOWN", "a missing severity counts as UNKNOWN")
	assert.Equal(t, fs[0].Detail, "golang.org/x/text v0.3.0, fixed in 0.3.3")
	assert.Equal(t, Summary(fs, Severities), "CRITICAL: 2, HIGH: 3, MEDIUM: 0, LOW: 1, UNKNOWN: 1")
}

func TestGate(t *testing.T) {
	r, err := ReadReport("testdata/results.json")
	assert.NilError(t, err)
	fs := r.Findings()

	assert.DeepEqual(t, ids(Gate(fs, []string{"CRITICAL", "HIGH"}, false)),
		[]string{"CVE-2020-14040", "CVE-2099-0001", "DS-0002", "github-pat", "AGPL-3.0"})
	assert.DeepEqual(t, ids(Gate(fs, []string{"CRITICAL", "HIGH"}, true)),
		[]string{"CVE-2020-14040", "DS-0002", "github-pat", "AGPL-3.0"})
	assert.DeepEqual(t, ids(Gate(fs, []string{"CRITICAL"}, true)), []string{"github-pat"})
	assert.Equal(t, len(Gate(fs, []string{"MEDIUM"}, false)), 0)
}

func TestReadReportErrors(t *testing.T) {
	_, err := ReadReport("testdata/missing.json")
	assert.ErrorContains(t, err, "missing.json")
}
