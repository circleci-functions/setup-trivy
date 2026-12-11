package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/circleci-functions/toolkit/functionyaml"
	"github.com/circleci-functions/toolkit/sdk"

	"github.com/circleci-functions/setup-trivy/scan"
)

// outputs are the values install and scan hand to later steps in the job, read
// with ${{ steps.<id>.outputs.<name> }}.
var outputs = []functionyaml.Output{
	{Name: "version", Type: "string", Description: "The exact Trivy version that was installed."},
	{Name: "findings", Type: "int", Description: "The number of findings that fail the scan step: those at the --severity levels, leaving out unfixed vulnerabilities when --ignore-unfixed is set. Findings the scan ignores, such as those in .trivyignore, are not counted."},
	{Name: "sarif-file", Type: "string", Description: "Path to the SARIF report, which covers every severity."},
	{Name: "sbom-file", Type: "string", Description: "Path to the SBOM the scan wrote. Not set when no SBOM is written: with --sbom none, or for --scan-type config."},
}

// installed is a Trivy installation.
type installed struct {
	Version string
	Bin     string
}

// setInstallOutputs sets the outputs that describe the Trivy installation.
func setInstallOutputs(ctx context.Context, client *sdk.Client, inst installed) error {
	return setOutput(ctx, client, "version", inst.Version)
}

// setScanOutputs sets the outputs of a completed scan. It runs before the step
// fails on findings, so a later step that always runs can still read them.
func setScanOutputs(ctx context.Context, client *sdk.Client, opts scan.Options, outcome scan.Outcome) error {
	if err := setOutput(ctx, client, "findings", len(outcome.Failing)); err != nil {
		return err
	}
	if err := setOutput(ctx, client, "sarif-file", filepath.Join(opts.OutputDir, scan.SARIFFile)); err != nil {
		return err
	}
	if name := opts.SBOMFile(); name != "" {
		return setOutput(ctx, client, "sbom-file", filepath.Join(opts.OutputDir, name))
	}
	return nil
}

// setOutput sets one output. A run outside a job, or from a run step rather
// than as a function step, has nowhere to publish it and is not an error.
func setOutput(ctx context.Context, client *sdk.Client, name string, value any) error {
	err := client.SetOutput(ctx, name, value)
	if err != nil && !errors.Is(err, sdk.ErrNoServer) && !errors.Is(err, sdk.ErrOutputsUnavailable) {
		return fmt.Errorf("set output %s: %w", name, err)
	}
	return nil
}
