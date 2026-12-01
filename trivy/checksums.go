package trivy

import (
	_ "embed"
	"fmt"
	"strings"
)

// DefaultVersion is installed when no --version is given: the newest release
// in checksums.txt. A test keeps the two in step.
const DefaultVersion = "0.77.0"

// builtin holds the SHA-256 of every archive installable without a
// --sha256-file, in checksums-file form. See internal/cmd/update-checksums.
//
//go:embed checksums.txt
var builtin string

// Sums is a parsed checksums file: archive name to lowercase hex SHA-256.
type Sums map[string]string

// ParseSums parses a file in the form of Trivy's trivy_<version>_checksums.txt
// (and sha256sum's output): "<hex sha256>  <file name>" per line. Blank lines
// and lines starting with # are skipped.
func ParseSums(data string) (Sums, error) {
	sums := Sums{}
	for i, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 {
			return nil, fmt.Errorf("line %d: want \"<sha256>  <file>\", got %q", i+1, line)
		}
		sums[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
	}
	return sums, nil
}

// Builtin returns the checksums compiled into setup-trivy.
func Builtin() Sums {
	sums, err := ParseSums(builtin)
	if err != nil {
		panic("checksums.txt: " + err.Error())
	}
	return sums
}
