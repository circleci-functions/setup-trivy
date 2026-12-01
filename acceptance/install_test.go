//go:build acceptance

package setuptrivy_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/circleci-functions/toolkit/testing/runner"
	"gotest.tools/v3/assert"

	"github.com/circleci-functions/setup-trivy/trivy"
)

func TestInstall(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{name: "default version", want: "Version: " + trivy.DefaultVersion},
		{name: "older pinned version", version: "0.76.2", want: "Version: 0.76.2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := sandbox(t)
			var args []string
			if tc.version != "" {
				args = append(args, "--version", tc.version)
			}
			r := runner.New(t, binaryPath, runner.WithSandboxEnv(env))
			code, err := r.Run(args...)
			assert.NilError(t, err, r.StdoutString()+r.StderrString())
			assert.Equal(t, code, 0, r.StdoutString()+r.StderrString())

			out := laterStep(t, env, "trivy --version")
			assert.Assert(t, strings.Contains(out, tc.want), "later step output: %s", out)
		})
	}
}

func platform() trivy.Platform { return trivy.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH} }

// A --sha256-file that disagrees with the built-in table is refused, and one
// that pins a version the table doesn't have is what lets it install.
func TestInstallSHA256File(t *testing.T) {
	name := trivy.ArchiveName(trivy.DefaultVersion, platform())
	sums := filepath.Join(t.TempDir(), "sums.txt")

	assert.NilError(t, os.WriteFile(sums, []byte(strings.Repeat("0", 64)+"  "+name+"\n"), 0o600))
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(sandbox(t)))
	code, _ := r.Run("--sha256-file", sums)
	assert.Assert(t, code != 0)
	assert.Assert(t, strings.Contains(r.StderrString(), "but setup-trivy knows it as"), r.StderrString())

	assert.NilError(t, os.WriteFile(sums, []byte(trivy.Builtin()[name]+"  "+name+"\n"), 0o600))
	r = runner.New(t, binaryPath, runner.WithSandboxEnv(sandbox(t)))
	code, _ = r.Run("--sha256-file", sums)
	assert.Equal(t, code, 0, r.StderrString())
}
