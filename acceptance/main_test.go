//go:build acceptance

// Package setuptrivy_test runs setup-trivy against the real Trivy releases and
// vulnerability database: it installs Trivy over the network, confirms a later
// step resolves it on PATH, and scans a fixture with known findings. Tagged
// out of `task test` because it needs network. The CLI contract is covered
// hermetically by clitest/.
package setuptrivy_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/circleci-functions/toolkit/sdk/sdktest"
	"github.com/circleci-functions/toolkit/testing/compiler"
	"gotest.tools/v3/assert"
)

var binaryPath string

func TestMain(m *testing.M) {
	status, err := runTests(m)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	os.Exit(status)
}

func runTests(m *testing.M) (int, error) {
	p := compiler.NewParallel(1)
	defer p.Cleanup()

	p.Add(compiler.Work{
		Result: &binaryPath,
		Name:   "setup-trivy",
		Target: "..",
		Source: ".",
	})

	if err := p.Run(context.Background()); err != nil {
		return 0, err
	}
	return m.Run(), nil
}

// sandbox returns a sandbox's environment with its bin directory first on
// PATH, so the link setup-trivy makes lands in a temp directory.
func sandbox(t *testing.T) map[string]string {
	t.Helper()
	_, env := sandboxWithOutputs(t)
	return env
}

// sandboxWithOutputs is sandbox, and also returns the sandbox so a test can
// read the outputs the run set.
func sandboxWithOutputs(t *testing.T) (*sdktest.Sandbox, map[string]string) {
	t.Helper()
	s := sdktest.NewSandbox(t)
	env := s.Env()
	env["PATH"] = s.BinDir + string(os.PathListSeparator) + os.Getenv("PATH")
	return s, env
}

func envSlice(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

// laterStep runs script in a fresh shell with env, standing in for a later
// CircleCI step that shares no shell with the install.
func laterStep(t *testing.T, env map[string]string, script string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = envSlice(env)
	out, err := cmd.CombinedOutput()
	assert.NilError(t, err, string(out))
	return string(out)
}
