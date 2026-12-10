package scan

import (
	"bytes"
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
)

func TestCheck(t *testing.T) {
	ok := Options{Type: "fs", Ref: ".", SBOM: "cyclonedx"}
	assert.NilError(t, ok.Check())

	bad := ok
	bad.Type = "k8s"
	assert.ErrorContains(t, bad.Check(), "--scan-type must be one of")
	bad = ok
	bad.SBOM = "xml"
	assert.ErrorContains(t, bad.Check(), "--sbom")
	bad = Options{Type: "config", Ref: ".", SBOM: "none", Scanners: "vuln"}
	assert.ErrorContains(t, bad.Check(), "--scanners can't be used with --scan-type config")
	bad = ok
	bad.Ref = ""
	assert.ErrorContains(t, bad.Check(), "--scan-ref")
}

func TestScanArgs(t *testing.T) {
	o := Options{Type: "image", Ref: "alpine:3.20", OutputDir: "out", Scanners: "vuln", SkipDirs: "a,b", Args: []string{"--timeout", "15m"}}
	assert.DeepEqual(t, o.ScanArgs(), []string{
		"image", "--format", "json", "--output", filepath.Join("out", JSONFile), "--exit-code", "0",
		"--no-progress", "--scanners", "vuln", "--skip-dirs", "a,b", "--timeout", "15m", "alpine:3.20",
	})
	c := Options{Type: "config", Ref: "tf", OutputDir: "out"}
	assert.DeepEqual(t, c.ScanArgs(), []string{
		"config", "--format", "json", "--output", filepath.Join("out", JSONFile), "--exit-code", "0", "tf",
	})
}

// fakeTrivy writes a script standing in for trivy: a scan copies the fixture
// report to --output, and convert writes "<format>" to --output, or prints
// the table. Every call is logged to calls.
func fakeTrivy(t *testing.T) (bin, calls string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake trivy is a shell script")
	}
	dir := t.TempDir()
	fixture, err := filepath.Abs("testdata/results.json")
	assert.NilError(t, err)
	calls = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> '` + calls + `'
cmd=$1; shift
out=""; format=""
while [ $# -gt 0 ]; do
  case $1 in
    --output) out=$2; shift ;;
    --format) format=$2; shift ;;
  esac
  shift
done
if [ "$cmd" = convert ]; then
  if [ -n "$out" ]; then echo "$format" > "$out"; else echo TABLE; fi
else
  cp '` + fixture + `' "$out"
fi
`
	bin = filepath.Join(dir, "trivy")
	assert.NilError(t, os.WriteFile(bin, []byte(script), 0o755)) //nolint:gosec // an executable test script
	return bin, calls
}

func TestRun(t *testing.T) {
	bin, calls := fakeTrivy(t)
	out := filepath.Join(t.TempDir(), "reports")
	var stdout, stderr bytes.Buffer
	o := Options{
		Trivy: bin, Type: "fs", Ref: ".", Severities: []string{"CRITICAL"}, IgnoreUnfixed: true,
		SBOM: "spdx-json", OutputDir: out, Stdout: &stdout, Stderr: &stderr,
	}
	outcome, err := Run(context.Background(), o)
	assert.NilError(t, err)
	assert.DeepEqual(t, ids(outcome.Failing), []string{"github-pat"})
	assert.Equal(t, len(outcome.Findings), 7)

	for name, want := range map[string]string{SARIFFile: "sarif\n", "sbom.spdx.json": "spdx-json\n"} {
		got, err := os.ReadFile(filepath.Join(out, name))
		assert.NilError(t, err)
		assert.Equal(t, string(got), want)
	}
	assert.Assert(t, strings.Contains(stdout.String(), "TABLE"))
	assert.Assert(t, strings.Contains(stderr.String(), "all findings: CRITICAL: 2, HIGH: 3"))

	log, err := os.ReadFile(calls)
	assert.NilError(t, err)
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	assert.Equal(t, len(lines), 4, string(log))
	assert.Assert(t, strings.HasPrefix(lines[0], "fs --format json"), "the scan runs once, to JSON")
	assert.Assert(t, strings.Contains(lines[3], "--format table --scanners vuln,misconfig,secret,license --severity CRITICAL"))

	var doc junitSuites
	data, err := os.ReadFile(filepath.Join(out, JUnitFile))
	assert.NilError(t, err)
	assert.NilError(t, xml.Unmarshal(data, &doc))
	assert.Equal(t, len(doc.Suites), 5, "one suite per target, clean ones included")
	assert.Equal(t, doc.Suites[2].Name, "config/app.env")
	assert.Equal(t, doc.Suites[2].Failures, 1)
	assert.Equal(t, doc.Suites[0].Failures, 0)
}

func TestRunConfigWritesNoSBOM(t *testing.T) {
	bin, _ := fakeTrivy(t)
	out := filepath.Join(t.TempDir(), "reports")
	o := Options{Trivy: bin, Type: "config", Ref: ".", Severities: []string{"HIGH"}, SBOM: "cyclonedx", OutputDir: out, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	_, err := Run(context.Background(), o)
	assert.NilError(t, err)
	_, err = os.Stat(filepath.Join(out, "sbom.cdx.json"))
	assert.Assert(t, os.IsNotExist(err))
}

func TestRunTrivyFails(t *testing.T) {
	o := Options{Trivy: filepath.Join(t.TempDir(), "missing"), Type: "fs", Ref: ".", OutputDir: t.TempDir(), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	_, err := Run(context.Background(), o)
	assert.ErrorContains(t, err, "trivy fs .")
}

func TestSBOMFile(t *testing.T) {
	cases := []struct {
		typ, sbom, want string
	}{
		{"fs", "cyclonedx", "sbom.cdx.json"},
		{"image", "spdx-json", "sbom.spdx.json"},
		{"fs", "none", ""},
		{"config", "cyclonedx", ""},
		{"config", "none", ""},
	}
	for _, tc := range cases {
		assert.Equal(t, Options{Type: tc.typ, SBOM: tc.sbom}.SBOMFile(), tc.want, "%s %s", tc.typ, tc.sbom)
	}
}
