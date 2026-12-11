// Package scan runs one Trivy scan, writes its reports, and decides whether
// the findings fail the step.
//
// The target is scanned once, to JSON with every severity. SARIF, the SBOM
// and the log table are converted from that JSON with `trivy convert`, and the
// pass/fail decision is made here, so the reports are complete whatever
// --severity says.
package scan

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// Types are the scan types setup-trivy runs, each a trivy subcommand.
var Types = []string{"fs", "image", "config", "repo", "rootfs"}

// SBOMFormats are the values --sbom takes, with the file each writes.
var SBOMFormats = map[string]string{
	"cyclonedx": "sbom.cdx.json",
	"spdx-json": "sbom.spdx.json",
	"none":      "",
}

// File names written into the output directory.
const (
	JSONFile  = "results.json"
	SARIFFile = "results.sarif"
	JUnitFile = "junit.xml"
)

// Options configures a scan.
type Options struct {
	Trivy         string // path to the trivy binary
	Type          string
	Ref           string
	Severities    []string
	IgnoreUnfixed bool
	Scanners      string
	SkipDirs      string
	SBOM          string
	OutputDir     string
	// Args are extra flags for `trivy <type>`, placed before Ref.
	Args   []string
	Stdout io.Writer
	Stderr io.Writer
}

// SBOMFile is the name of the SBOM file a scan with these options writes, or
// "" when it writes none: --sbom none, and every config scan.
func (o Options) SBOMFile() string {
	if o.Type == "config" {
		return ""
	}
	return SBOMFormats[o.SBOM]
}

// Check validates the options that need no scan.
func (o Options) Check() error {
	if !slices.Contains(Types, o.Type) {
		return fmt.Errorf("--scan-type must be one of %s, not %q", strings.Join(Types, ", "), o.Type)
	}
	if _, ok := SBOMFormats[o.SBOM]; !ok {
		return fmt.Errorf("--sbom must be cyclonedx, spdx-json or none, not %q", o.SBOM)
	}
	if o.Type == "config" && o.Scanners != "" {
		return fmt.Errorf("--scanners can't be used with --scan-type config, which only checks for misconfigurations")
	}
	if o.Ref == "" {
		return fmt.Errorf("--scan-ref can't be empty")
	}
	return nil
}

// ScanArgs are the arguments for the one `trivy` scan.
func (o Options) ScanArgs() []string {
	args := []string{o.Type, "--format", "json", "--output", filepath.Join(o.OutputDir, JSONFile), "--exit-code", "0"}
	if o.Type != "config" {
		// config has no database to download, so no progress bar flag.
		args = append(args, "--no-progress")
	}
	if o.Scanners != "" {
		args = append(args, "--scanners", o.Scanners)
	}
	if o.SkipDirs != "" {
		args = append(args, "--skip-dirs", o.SkipDirs)
	}
	args = append(args, o.Args...)
	return append(args, o.Ref)
}

// tableScanners are the findings the log table summarises. convert needs them
// named, since it doesn't know what the scan ran.
const tableScanners = "vuln,misconfig,secret,license"

// Outcome is what a scan found.
type Outcome struct {
	Report   Report
	Findings []Finding
	// Failing are the findings at the failing severities.
	Failing []Finding
}

// Run scans, writes every report into OutputDir, and prints a table of the
// failing severities and a count line. It returns an error only when Trivy
// or a report could not run; whether the findings fail the step is left to the
// caller, from Outcome.Failing.
func Run(ctx context.Context, o Options) (Outcome, error) {
	if err := os.MkdirAll(o.OutputDir, 0o750); err != nil {
		return Outcome{}, err
	}
	if err := o.trivy(ctx, o.ScanArgs()...); err != nil {
		return Outcome{}, fmt.Errorf("trivy %s %s: %w", o.Type, o.Ref, err)
	}
	jsonPath := filepath.Join(o.OutputDir, JSONFile)
	report, err := ReadReport(jsonPath)
	if err != nil {
		return Outcome{}, err
	}
	out := Outcome{Report: report, Findings: report.Findings()}
	out.Failing = Gate(out.Findings, o.Severities, o.IgnoreUnfixed)

	if err := o.convert(ctx, jsonPath, "sarif", SARIFFile); err != nil {
		return out, err
	}
	if name := o.SBOMFile(); name != "" {
		if err := o.convert(ctx, jsonPath, o.SBOM, name); err != nil {
			return out, err
		}
	}
	targets := make([]string, 0, len(report.Results))
	for _, r := range report.Results {
		targets = append(targets, r.Target)
	}
	if err := WriteJUnit(filepath.Join(o.OutputDir, JUnitFile), targets, out.Failing); err != nil {
		return out, fmt.Errorf("write JUnit report: %w", err)
	}

	// The table shows only the failing severities, so a long tail of low
	// findings doesn't bury them; the reports have everything.
	if err := o.trivy(ctx, "convert", "--format", "table", "--scanners", tableScanners,
		"--severity", strings.Join(o.Severities, ","), jsonPath); err != nil {
		return out, fmt.Errorf("print table: %w", err)
	}
	fmt.Fprintf(o.Stderr, "setup-trivy: all findings: %s\n", Summary(out.Findings, Severities))
	return out, nil
}

func (o Options) convert(ctx context.Context, jsonPath, format, name string) error {
	err := o.trivy(ctx, "convert", "--format", format, "--output", filepath.Join(o.OutputDir, name), jsonPath)
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func (o Options) trivy(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, o.Trivy, args...)
	cmd.Stdout = o.Stdout
	cmd.Stderr = o.Stderr
	return cmd.Run()
}
