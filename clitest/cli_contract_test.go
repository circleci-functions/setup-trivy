package setuptrivy_clitest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/circleci-functions/toolkit/sdk/sdktest"
	"github.com/circleci-functions/toolkit/testing/runner"
	"gotest.tools/v3/assert"
)

func run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	s := sdktest.NewSandbox(t)
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(s.Env()))
	code, _ := r.Run(args...)
	return code, r.StdoutString() + r.StderrString()
}

func TestHelp(t *testing.T) {
	code, out := run(t, "--help")
	assert.Equal(t, code, 0, out)
	assert.Assert(t, strings.Contains(out, "install"), out)
	assert.Assert(t, strings.Contains(out, "scan"), out)

	code, out = run(t, "scan", "--help")
	assert.Equal(t, code, 0, out)
	for _, want := range []string{
		"--version", "--sha256-file", "--cache", "--scan-type", "--scan-ref", "--severity",
		"--exit-code", "--ignore-unfixed", "--scanners", "--skip-dirs", "--sbom", "--output-dir", "--args",
	} {
		assert.Assert(t, strings.Contains(out, want), "scan help missing %q:\n%s", want, out)
	}
}

func checksumsFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "checksums.txt")
	assert.NilError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// Every case fails before a download, so none needs the network.
func TestFlagErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "unknown flag", args: []string{"--nope"}, want: "unknown flag"},
		{name: "latest", args: []string{"--version", "latest"}, want: "must be an exact Trivy version"},
		{name: "prefix", args: []string{"--version", "0.77"}, want: "must be an exact Trivy version"},
		{name: "malicious release", args: []string{"--version", "0.69.4"}, want: "published by an attacker"},
		{name: "unknown version", args: []string{"--version", "9.9.9"}, want: "pass --sha256-file"},
		{name: "missing sha256 file", args: []string{"--sha256-file", "does-not-exist"}, want: "read sha256 file"},
		{name: "malformed sha256 file", args: []string{"--sha256-file", checksumsFile(t, "nope\n")}, want: "line 1"},
		{name: "sha256 file without the archive", args: []string{"--sha256-file", checksumsFile(t, strings.Repeat("a", 64)+"  other.tar.gz\n")}, want: "has no line for"},
		{name: "scan: bad type", args: []string{"scan", "--scan-type", "k8s"}, want: "--scan-type"},
		{name: "scan: bad severity", args: []string{"scan", "--severity", "SEVERE"}, want: `not "SEVERE"`},
		{name: "scan: bad sbom", args: []string{"scan", "--sbom", "xml"}, want: "--sbom"},
		{name: "scan: scanners with config", args: []string{"scan", "--scan-type", "config", "--scanners", "vuln"}, want: "--scanners can't be used"},
		{name: "scan: args sets format", args: []string{"scan", "--args=--format table"}, want: "--args can't set --format"},
		{name: "scan: args unclosed quote", args: []string{"scan", `--args=--x "a`}, want: "unclosed"},
		{name: "scan: blocked version", args: []string{"scan", "--version", "0.69.5"}, want: "published by an attacker"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out := run(t, tc.args...)
			assert.Assert(t, code != 0, "expected failure, got 0:\n%s", out)
			assert.Assert(t, strings.Contains(out, tc.want), "want %q in:\n%s", tc.want, out)
		})
	}
}
