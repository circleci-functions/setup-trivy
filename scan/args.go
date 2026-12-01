package scan

import (
	"fmt"
	"strings"
)

// owned are trivy flags setup-trivy sets itself. Passing them through --args
// would break the reports or the pass/fail decision, so each names the flag to
// use instead.
var owned = map[string]string{
	"--format":    "setup-trivy writes JSON, SARIF and SBOM reports itself",
	"-f":          "setup-trivy writes JSON, SARIF and SBOM reports itself",
	"--output":    "use --output-dir",
	"-o":          "use --output-dir",
	"--exit-code": "use --exit-code",
	"--severity":  "use --severity",
	"-s":          "use --severity",
}

// SplitArgs splits s into arguments the way a shell would for plain words and
// single- or double-quoted strings, without expanding anything. Shell
// variables are already expanded by the time a function sees its flags.
func SplitArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inArg := false
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inArg = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("--args has an unclosed %c quote", quote)
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args, nil
}

// CheckArgs rejects extra arguments that set a flag setup-trivy owns.
func CheckArgs(args []string) error {
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		if why, ok := owned[name]; ok {
			return fmt.Errorf("--args can't set %s: %s", name, why)
		}
	}
	return nil
}
