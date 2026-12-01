package scan

import (
	"testing"

	"gotest.tools/v3/assert"
)

func TestSplitArgs(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"  --timeout 15m ", []string{"--timeout", "15m"}},
		{`--skip-files "a b.txt" --ignorefile='x y'`, []string{"--skip-files", "a b.txt", "--ignorefile=x y"}},
		{"--a\n--b\t''", []string{"--a", "--b", ""}},
	}
	for _, tc := range tests {
		got, err := SplitArgs(tc.in)
		assert.NilError(t, err, tc.in)
		assert.DeepEqual(t, got, tc.want)
	}
	_, err := SplitArgs(`--x "open`)
	assert.ErrorContains(t, err, "unclosed")
}

func TestCheckArgs(t *testing.T) {
	assert.NilError(t, CheckArgs([]string{"--timeout", "15m", "--list-all-pkgs"}))
	assert.ErrorContains(t, CheckArgs([]string{"--format", "table"}), "--args can't set --format")
	assert.ErrorContains(t, CheckArgs([]string{"--exit-code=2"}), "use --exit-code")
	assert.ErrorContains(t, CheckArgs([]string{"-s", "LOW"}), "use --severity")
}
