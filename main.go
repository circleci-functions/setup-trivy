// Command setup-trivy installs a pinned Trivy release, verified against
// checksums compiled into this binary, and puts it on PATH. Its scan command
// then scans an image, directory, repository or IaC, stores JSON, SARIF, SBOM
// and JUnit reports, and fails the step when findings reach a severity.
//
// Supported platforms: linux on amd64, arm64, arm, ppc64le and s390x; darwin on
// amd64 and arm64; windows on amd64.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/alecthomas/kong"

	"github.com/circleci-functions/toolkit/functionyaml"
	"github.com/circleci-functions/toolkit/sdk"

	"github.com/circleci-functions/setup-trivy/dbcache"
	"github.com/circleci-functions/setup-trivy/scan"
	"github.com/circleci-functions/setup-trivy/trivy"
)

type cli struct {
	Install installCmd `cmd:"" default:"withargs" help:"Install Trivy and put it on PATH for later steps. Runs when no command is given."`
	Scan    scanCmd    `cmd:"" help:"Install Trivy, scan once, store the reports, and fail the step on findings at --severity."`
}

// installFlags are shared by both commands.
type installFlags struct {
	Version    string `help:"Exact Trivy version to install, such as \"0.77.0\". Defaults to the newest version this release of setup-trivy knows the checksums of. Versions it doesn't know need --sha256-file." example:"0.77.0"`
	SHA256File string `name:"sha256-file" help:"Path to a file in the form of Trivy's trivy_<version>_checksums.txt that the download must match. Needed for a version newer than setup-trivy knows; checked as well when given."`
	Cache      bool   `help:"Cache Trivy's vulnerability databases and checks: restore them now and save them at the end of the job. Set to false to turn caching off." default:"true"`
}

type installCmd struct {
	installFlags `embed:""`
}

type scanCmd struct {
	installFlags `embed:""`

	ScanType      string `name:"scan-type" help:"What to scan: fs (a directory), image, config (IaC misconfigurations only), repo (a git repository URL) or rootfs." default:"fs" enum:"fs,image,config,repo,rootfs" example:"image"`
	ScanRef       string `name:"scan-ref" help:"The directory, image reference or repository URL to scan." default:"." example:"myapp:latest"`
	Severity      string `help:"Comma-separated severities that fail the step and appear in the log table: CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN. The reports always include every severity." default:"CRITICAL,HIGH" example:"CRITICAL"`
	ExitCode      int    `name:"exit-code" help:"Exit code when findings at --severity are found. Set to 0 to report without failing." default:"1"`
	IgnoreUnfixed bool   `name:"ignore-unfixed" help:"Don't fail on vulnerabilities with no fixed version yet. They stay in the reports."`
	Scanners      string `help:"Comma-separated scanners to run, such as vuln,secret,misconfig,license. Defaults to Trivy's choice for the scan type."`
	SkipDirs      string `name:"skip-dirs" help:"Comma-separated directories to skip." example:"node_modules,vendor"`
	SBOM          string `name:"sbom" help:"SBOM format to write: cyclonedx, spdx-json, or none. Not written for --scan-type config." default:"cyclonedx" enum:"cyclonedx,spdx-json,none"`
	OutputDir     string `name:"output-dir" help:"Directory for results.json, results.sarif, junit.xml and the SBOM. Stored as job artifacts under trivy/, with junit.xml as test results." default:"trivy-reports"`
	Args          string `help:"Extra flags for the trivy scan, such as \"--timeout 15m\". Trivy also reads .trivyignore, trivy.yaml and TRIVY_* environment variables as usual." example:"--timeout 15m"`
}

func (c *installCmd) Run(ctx context.Context, client *sdk.Client) error {
	inst, err := c.install(ctx, client)
	if err != nil {
		return err
	}
	return setInstallOutputs(ctx, client, inst)
}

// install installs Trivy and returns what was installed.
func (c *installFlags) install(ctx context.Context, client *sdk.Client) (installed, error) {
	opts := trivy.Options{
		BaseURL:    trivy.DefaultBaseURL,
		Version:    c.Version,
		Platform:   trivy.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH},
		InstallDir: installDir(),
		Link:       true,
	}
	if c.SHA256File != "" {
		data, err := os.ReadFile(c.SHA256File)
		if err != nil {
			return installed{}, fmt.Errorf("read sha256 file: %w", err)
		}
		if opts.Pinned, err = trivy.ParseSums(string(data)); err != nil {
			return installed{}, fmt.Errorf("%s: %w", c.SHA256File, err)
		}
	}
	if _, _, err := trivy.Resolve(opts); err != nil {
		return installed{}, err
	}
	if c.Cache {
		cacheDatabases(ctx, client)
	}
	version, bin, err := trivy.Install(ctx, opts)
	if err != nil {
		return installed{}, err
	}
	fmt.Fprintf(os.Stderr, "setup-trivy: installed Trivy %s\n", version)
	return installed{Version: version, Bin: bin}, nil
}

// cacheDatabases restores Trivy's databases now and saves them at the end of
// the job. Caching is a convenience, so a problem with it never fails the step.
func cacheDatabases(ctx context.Context, client *sdk.Client) {
	dir, err := dbcache.Dir(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "setup-trivy: not caching Trivy's databases: %v\n", err)
		return
	}
	now := time.Now()
	dbcache.Restore(ctx, client, sdk.OSArch(), now)
	dbcache.Save(ctx, client.AtTeardown(), sdk.OSArch(), dir, now)
}

func (c *scanCmd) Run(ctx context.Context, client *sdk.Client) error {
	severities, err := scan.ParseSeverities(c.Severity)
	if err != nil {
		return err
	}
	extra, err := scan.SplitArgs(c.Args)
	if err != nil {
		return err
	}
	if err := scan.CheckArgs(extra); err != nil {
		return err
	}
	outputDir, err := filepath.Abs(c.OutputDir)
	if err != nil {
		return err
	}
	opts := scan.Options{
		Type: c.ScanType, Ref: c.ScanRef, Severities: severities, IgnoreUnfixed: c.IgnoreUnfixed,
		Scanners: c.Scanners, SkipDirs: c.SkipDirs, SBOM: c.SBOM, OutputDir: outputDir, Args: extra,
		Stdout: os.Stdout, Stderr: os.Stderr,
	}
	if err := opts.Check(); err != nil {
		return err
	}
	inst, err := c.install(ctx, client)
	if err != nil {
		return err
	}
	opts.Trivy = inst.Bin
	if err := setInstallOutputs(ctx, client, inst); err != nil {
		return err
	}

	outcome, err := scan.Run(ctx, opts)
	// Store whatever was written, so a failed step still has its reports.
	storeReports(ctx, client, outputDir)
	if err != nil {
		return err
	}
	if err := setScanOutputs(ctx, client, outputDir, outcome); err != nil {
		return err
	}
	return verdict(outcome.Failing, severities, c.ExitCode)
}

func storeReports(ctx context.Context, client *sdk.Client, dir string) {
	if _, err := os.Stat(dir); err != nil {
		return
	}
	logErr("store reports", client.StoreArtifacts(ctx, dir, "trivy"))
	junit := filepath.Join(dir, scan.JUnitFile)
	if _, err := os.Stat(junit); err == nil {
		logErr("store test results", client.StoreTestResults(ctx, junit))
	}
}

func logErr(op string, err error) {
	if err != nil && !errors.Is(err, sdk.ErrNoServer) {
		fmt.Fprintf(os.Stderr, "setup-trivy: %s: %v\n", op, err)
	}
}

// maxListed bounds how many failing findings the error lists by ID.
const maxListed = 20

// exitError ends the process with a chosen exit code.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// verdict fails the step with exitCode when there are failing findings.
func verdict(failing []scan.Finding, severities []string, exitCode int) error {
	if len(failing) == 0 {
		fmt.Fprintf(os.Stderr, "setup-trivy: no findings at %s\n", strings.Join(severities, ","))
		return nil
	}
	var ids []string
	for i, f := range failing {
		if i == maxListed {
			ids = append(ids, fmt.Sprintf("and %d more", len(failing)-maxListed))
			break
		}
		ids = append(ids, f.ID)
	}
	msg := fmt.Sprintf("setup-trivy: %d findings at %s (%s): %s",
		len(failing), strings.Join(severities, ","), scan.Summary(failing, severities), strings.Join(ids, ", "))
	if exitCode == 0 {
		fmt.Fprintln(os.Stderr, msg+"; not failing, since --exit-code is 0")
		return nil
	}
	return &exitError{code: exitCode, msg: msg}
}

// installDir is where Trivy binaries are placed before being linked onto PATH:
// under the user cache directory, apart from Trivy's own cache.
func installDir() string {
	if d := os.Getenv("XDG_CACHE_HOME"); d != "" {
		return filepath.Join(d, "setup-trivy")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".cache", "setup-trivy")
	}
	return filepath.Join(os.TempDir(), "setup-trivy")
}

func main() {
	sdk.Run(func(ctx context.Context, client *sdk.Client) error {
		err := run(ctx, client)
		var ee *exitError
		if errors.As(err, &ee) {
			fmt.Fprintln(os.Stderr, ee.msg)
			os.Exit(ee.code)
		}
		return err
	})
}

func run(ctx context.Context, client *sdk.Client) error {
	var flags cli
	kCtx := kong.Parse(&flags,
		kong.Name("setup-trivy"),
		kong.Description("Install a pinned, checksum-verified Trivy and put it on PATH, or scan with it and fail the step on findings."),
		kong.UsageOnError(),
		functionyaml.Embed(outputs...),
	)
	kCtx.BindTo(ctx, (*context.Context)(nil))
	kCtx.Bind(client)
	return kCtx.Run(ctx)
}
