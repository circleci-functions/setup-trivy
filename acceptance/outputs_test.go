//go:build acceptance

package setuptrivy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/circleci-functions/toolkit/testing/runner"
	"gotest.tools/v3/assert"

	"github.com/circleci-functions/setup-trivy/trivy"
)

func TestInstallSetsVersionOutput(t *testing.T) {
	s, env := sandboxWithOutputs(t)
	r := runner.New(t, binaryPath, runner.WithSandboxEnv(env))
	code, err := r.Run("--version", "0.76.2")
	assert.NilError(t, err, r.StdoutString()+r.StderrString())
	assert.Equal(t, code, 0, r.StderrString())
	assert.DeepEqual(t, s.Cache.Outputs(), map[string]any{"version": "0.76.2"})
}

func TestScanSetsOutputs(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		sbomFile string
	}{
		{name: "default sbom, failing findings", wantCode: 1, sbomFile: "sbom.cdx.json"},
		{name: "spdx sbom", args: []string{"--exit-code", "0", "--sbom", "spdx-json"}, sbomFile: "sbom.spdx.json"},
		{name: "no sbom", args: []string{"--exit-code", "0", "--sbom", "none"}},
		{name: "config scan writes no sbom", args: []string{"--scan-type", "config", "--severity", "HIGH", "--exit-code", "0"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, env := sandboxWithOutputs(t)
			out := filepath.Join(t.TempDir(), "reports")
			args := append([]string{"scan", "--scan-ref", fixture(t), "--output-dir", out}, tc.args...)
			r := runner.New(t, binaryPath, runner.WithSandboxEnv(env))
			code, _ := r.Run(args...)
			assert.Equal(t, code, tc.wantCode, r.StdoutString()+r.StderrString())

			got := s.Cache.Outputs()
			assert.Equal(t, got["version"], trivy.DefaultVersion)
			findings, ok := got["findings"].(int)
			assert.Assert(t, ok, "findings is %T", got["findings"])
			assert.Assert(t, findings > 0, "the fixture has failing findings: %d", findings)
			assert.Equal(t, got["sarif-file"], filepath.Join(out, "results.sarif"))

			want := 4
			if tc.sbomFile == "" {
				want = 3
				assert.Assert(t, got["sbom-file"] == nil, "sbom-file is set: %v", got["sbom-file"])
			} else {
				assert.Equal(t, got["sbom-file"], filepath.Join(out, tc.sbomFile))
				_, err := os.Stat(filepath.Join(out, tc.sbomFile))
				assert.NilError(t, err)
			}
			assert.Equal(t, len(got), want, "got: %v", got)
			_, err := os.Stat(filepath.Join(out, "results.sarif"))
			assert.NilError(t, err)
		})
	}
}
