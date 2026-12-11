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
	inst := installed{Version: "0.77.0", Bin: filepath.Join("cache", "setup-trivy", "0.77.0", "trivy")}
	assert.NilError(t, setInstallOutputs(context.Background(), srv.Client(), inst))
	assert.Check(t, cmp.DeepEqual(srv.Outputs(), map[string]any{
		"version": "0.77.0",
	}))
}

func TestSetScanOutputs(t *testing.T) {
	cases := []struct {
		name     string
		failing  []scan.Finding
		scanType string
		sbom     string
		want     int
		wantSBOM string
	}{
		{name: "findings", failing: []scan.Finding{{ID: "CVE-1"}, {ID: "DS-2"}}, scanType: "fs", sbom: "cyclonedx", want: 2, wantSBOM: "sbom.cdx.json"},
		{name: "none", scanType: "fs", sbom: "cyclonedx", wantSBOM: "sbom.cdx.json"},
		{name: "spdx", scanType: "image", sbom: "spdx-json", wantSBOM: "sbom.spdx.json"},
		{name: "sbom none", scanType: "fs", sbom: "none"},
		{name: "config scan writes no sbom", scanType: "config", sbom: "cyclonedx"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := sdktest.NewServer(t)
			dir := t.TempDir()
			opts := scan.Options{Type: tc.scanType, SBOM: tc.sbom, OutputDir: dir}
			err := setScanOutputs(context.Background(), srv.Client(), opts, scan.Outcome{Failing: tc.failing})
			assert.NilError(t, err)
			want := map[string]any{
				"findings":   tc.want,
				"sarif-file": filepath.Join(dir, scan.SARIFFile),
			}
			if tc.wantSBOM != "" {
				want["sbom-file"] = filepath.Join(dir, tc.wantSBOM)
			}
			assert.Check(t, cmp.DeepEqual(srv.Outputs(), want))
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
	assert.NilError(t, setScanOutputs(ctx, srv.Client(), scan.Options{Type: "fs", SBOM: "cyclonedx", OutputDir: t.TempDir()}, scan.Outcome{}))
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
