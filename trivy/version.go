package trivy

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version is an exact Trivy release version.
type Version struct{ Major, Minor, Patch int }

var exactVersion = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

// ParseVersion parses an exact version such as 0.77.0 or v0.77.0. Prefixes
// and "latest" are rejected: what gets installed must be decided before the
// job runs, not by whatever is newest when it does.
func ParseVersion(s string) (Version, error) {
	m := exactVersion.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Version{}, fmt.Errorf("--version must be an exact Trivy version such as %q, not %q", DefaultVersion, s)
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	return Version{n(1), n(2), n(3)}, nil
}

// MustParseVersion is ParseVersion for constants.
func MustParseVersion(s string) Version {
	v, err := ParseVersion(s)
	if err != nil {
		panic(err)
	}
	return v
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Compare returns -1, 0 or 1 as v is older than, the same as, or newer than w.
func (v Version) Compare(w Version) int {
	return cmp.Or(cmp.Compare(v.Major, w.Major), cmp.Compare(v.Minor, w.Minor), cmp.Compare(v.Patch, w.Patch))
}

// Less reports whether v is older than w.
func (v Version) Less(w Version) bool { return v.Compare(w) < 0 }

// blocked are versions that were published by an attacker, with why.
var blocked = map[string]string{
	"0.69.4": "published by an attacker on 2026-03-19 (GHSA-69fq-xp46-6x23)",
	"0.69.5": "published by an attacker on 2026-03-22 (GHSA-69fq-xp46-6x23)",
	"0.69.6": "published by an attacker on 2026-03-22 (GHSA-69fq-xp46-6x23)",
}

// Blocked returns why version must never be installed, or "" if it may be.
func Blocked(version string) string {
	return blocked[version]
}
