package main

import (
	"context"
	"path/filepath"
	"testing"

	"gotest.tools/v3/assert"
	"gotest.tools/v3/assert/cmp"

	"github.com/circleci-functions/toolkit/functionyaml"
	"github.com/circleci-functions/toolkit/sdk/sdktest"

	"github.com/circleci-functions/setup-trivy/scan"
)

func TestSetInstallOutputs(t *testing.T) {
	srv := sdktest.NewServer(t)
	bin := filepath.Join("cache", "setup-trivy", "0.77.0", "trivy")
	inst := installed{Version: "0.77.0", Bin: bin}
	assert.NilError(t, setInstallOutputs(context.Background(), srv.Client(), inst))
	assert.Check(t, cmp.DeepEqual(srv.Outputs(), map[string]any{
		"version": "0.77.0",
		"path":    filepath.Dir(bin),
	}))
}

func TestSetScanOutputs(t *testing.T) {
	cases := []struct {
		name    string
		failing []scan.Finding
		want    int
	}{
		{name: "findings", failing: []scan.Finding{{ID: "CVE-1"}, {ID: "DS-2"}}, want: 2},
		{name: "none", want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := sdktest.NewServer(t)
			dir := t.TempDir()
			err := setScanOutputs(context.Background(), srv.Client(), dir, scan.Outcome{Failing: tc.failing})
			assert.NilError(t, err)
			assert.Check(t, cmp.DeepEqual(srv.Outputs(), map[string]any{
				"findings":   tc.want,
				"sarif-file": filepath.Join(dir, scan.SARIFFile),
			}))
		})
	}
}

func TestOutputsAreDeclared(t *testing.T) {
	declared := map[string]string{}
	for _, o := range outputs {
		declared[o.Name] = o.Type
	}
	srv := sdktest.NewServer(t)
	ctx := context.Background()
	assert.NilError(t, setInstallOutputs(ctx, srv.Client(), installed{Version: "0.77.0", Bin: "trivy"}))
	assert.NilError(t, setScanOutputs(ctx, srv.Client(), t.TempDir(), scan.Outcome{}))
	for name := range srv.Outputs() {
		_, ok := declared[name]
		assert.Check(t, ok, "output %q is set but not declared", name)
	}
	assert.Check(t, cmp.Len(srv.Outputs(), len(declared)))
}

func TestOutputsAreValid(t *testing.T) {
	err := functionyaml.Validate(functionyaml.Descriptor{Name: "setup-trivy", Outputs: outputs})
	assert.NilError(t, err)
}

func TestSetOutput_OutputsUnavailable(t *testing.T) {
	srv := sdktest.NewServer(t)
	srv.RefuseOutputs()

	err := setOutput(context.Background(), srv.Client(), outputs[0].Name, "value")
	assert.NilError(t, err)
	assert.Check(t, cmp.Len(srv.Outputs(), 0))
}
