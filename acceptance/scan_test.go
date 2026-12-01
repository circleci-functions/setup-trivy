//go:build acceptance

package setuptrivy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/circleci-functions/toolkit/testing/runner"
	"gotest.tools/v3/assert"
)

// testdata/vulnerable requires golang.org/x/text v0.3.0, which has HIGH
// vulnerabilities with fixes (CVE-2020-14040 among them), and has a Dockerfile
// that runs as root (DS-0002, HIGH).
func fixture(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("testdata/vulnerable")
	assert.NilError(t, err)
	return dir
}

func TestScanFailsOnHigh(t *testing.T) {
	out := filepath.Join(t.TempDir(), "reports")
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(sandbox(t)))
	// Run reports the non-zero exit as an error too; the code is what matters.
	code, _ := r.Run("scan", "--scan-ref", fixture(t), "--scanners", "vuln,misconfig", "--output-dir", out)
	logs := r.StdoutString() + r.StderrString()
	assert.Equal(t, code, 1, logs)
	assert.Assert(t, strings.Contains(logs, "CVE-2020-14040"), logs)
	assert.Assert(t, strings.Contains(logs, "DS-0002"), logs)

	for _, name := range []string{"results.json", "results.sarif", "junit.xml", "sbom.cdx.json"} {
		info, err := os.Stat(filepath.Join(out, name))
		assert.NilError(t, err, name)
		assert.Assert(t, info.Size() > 0, name)
	}
	sarif, err := os.ReadFile(filepath.Join(out, "results.sarif"))
	assert.NilError(t, err)
	assert.Assert(t, strings.Contains(string(sarif), "CVE-2020-14040"))
	sbom, err := os.ReadFile(filepath.Join(out, "sbom.cdx.json"))
	assert.NilError(t, err)
	assert.Assert(t, strings.Contains(string(sbom), "golang.org/x/text"))
}

func TestScanReportOnly(t *testing.T) {
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(sandbox(t)))
	code, err := r.Run("scan", "--scan-ref", fixture(t), "--exit-code", "0", "--sbom", "none",
		"--output-dir", filepath.Join(t.TempDir(), "reports"))
	assert.NilError(t, err)
	assert.Equal(t, code, 0, r.StderrString())
	assert.Assert(t, strings.Contains(r.StderrString(), "not failing, since --exit-code is 0"), r.StderrString())
}

func TestScanConfig(t *testing.T) {
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(sandbox(t)))
	code, err := r.Run("scan", "--scan-type", "config", "--scan-ref", fixture(t), "--severity", "CRITICAL",
		"--output-dir", filepath.Join(t.TempDir(), "reports"))
	assert.NilError(t, err)
	assert.Equal(t, code, 0, "the Dockerfile's finding is HIGH, below CRITICAL: %s", r.StderrString())
}

func TestScanImage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "reports")
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(sandbox(t)))
	code, err := r.Run("scan", "--scan-type", "image", "--scan-ref", "alpine:3.20", "--exit-code", "0", "--output-dir", out)
	assert.NilError(t, err)
	assert.Equal(t, code, 0, r.StdoutString()+r.StderrString())
	sbom, err := os.ReadFile(filepath.Join(out, "sbom.cdx.json"))
	assert.NilError(t, err)
	assert.Assert(t, strings.Contains(string(sbom), "alpine"))
}
