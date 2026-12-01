package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

// Severities are Trivy's severities, most severe first.
var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// ParseSeverities parses a comma-separated list such as "critical,high",
// returning it uppercased and in Severities order.
func ParseSeverities(s string) ([]string, error) {
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.ToUpper(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if !slices.Contains(Severities, part) {
			return nil, fmt.Errorf("--severity takes a comma-separated list of %s, not %q", strings.Join(Severities, ", "), part)
		}
		seen[part] = true
	}
	var out []string
	for _, sev := range Severities {
		if seen[sev] {
			out = append(out, sev)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--severity needs at least one of %s", strings.Join(Severities, ", "))
	}
	return out, nil
}

// Report is the part of Trivy's JSON report setup-trivy reads.
type Report struct {
	ArtifactName string   `json:"ArtifactName"`
	Results      []Result `json:"Results"`
}

// Result is one scanned target, such as a lock file or an image layer's OS.
type Result struct {
	Target            string          `json:"Target"`
	Vulnerabilities   []Vulnerability `json:"Vulnerabilities"`
	Misconfigurations []Misconfig     `json:"Misconfigurations"`
	Secrets           []Secret        `json:"Secrets"`
	Licenses          []License       `json:"Licenses"`
}

// Vulnerability is a vulnerable package.
type Vulnerability struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Status           string `json:"Status"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	PrimaryURL       string `json:"PrimaryURL"`
}

// Misconfig is a misconfiguration check result.
type Misconfig struct {
	ID         string `json:"ID"`
	Title      string `json:"Title"`
	Message    string `json:"Message"`
	Severity   string `json:"Severity"`
	Status     string `json:"Status"`
	PrimaryURL string `json:"PrimaryURL"`
}

// Secret is a secret found in a file.
type Secret struct {
	RuleID    string `json:"RuleID"`
	Title     string `json:"Title"`
	Severity  string `json:"Severity"`
	StartLine int    `json:"StartLine"`
}

// License is a package or file license Trivy classifies as risky.
type License struct {
	Name     string `json:"Name"`
	PkgName  string `json:"PkgName"`
	FilePath string `json:"FilePath"`
	Severity string `json:"Severity"`
}

// ReadReport reads a Trivy JSON report.
func ReadReport(path string) (Report, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the report this function just asked Trivy to write
	if err != nil {
		return Report{}, err
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return Report{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return r, nil
}

// Finding is one thing a scan found, in a form common to every scanner.
type Finding struct {
	Target   string
	Kind     string // vulnerability, misconfiguration, secret or license
	ID       string
	Severity string
	Title    string
	Detail   string
	URL      string
	// Unfixed is set for a vulnerability with no fixed version.
	Unfixed bool
}

// Findings lists every finding in r, in report order. Misconfiguration checks
// that passed are not findings.
func (r Report) Findings() []Finding {
	var out []Finding
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			detail := fmt.Sprintf("%s %s", v.PkgName, v.InstalledVersion)
			if v.FixedVersion != "" {
				detail += ", fixed in " + v.FixedVersion
			}
			out = append(out, Finding{
				Target: res.Target, Kind: "vulnerability", ID: v.VulnerabilityID,
				Severity: sev(v.Severity), Title: v.Title, Detail: detail, URL: v.PrimaryURL,
				Unfixed: v.Status != "fixed",
			})
		}
		for _, m := range res.Misconfigurations {
			if m.Status != "FAIL" {
				continue
			}
			out = append(out, Finding{
				Target: res.Target, Kind: "misconfiguration", ID: m.ID,
				Severity: sev(m.Severity), Title: m.Title, Detail: m.Message, URL: m.PrimaryURL,
			})
		}
		for _, s := range res.Secrets {
			out = append(out, Finding{
				Target: res.Target, Kind: "secret", ID: s.RuleID,
				Severity: sev(s.Severity), Title: s.Title, Detail: fmt.Sprintf("line %d", s.StartLine),
			})
		}
		for _, l := range res.Licenses {
			target := res.Target
			if l.FilePath != "" {
				target = l.FilePath
			}
			out = append(out, Finding{
				Target: target, Kind: "license", ID: l.Name,
				Severity: sev(l.Severity), Title: "License " + l.Name, Detail: l.PkgName,
			})
		}
	}
	return out
}

func sev(s string) string {
	if s == "" {
		return "UNKNOWN"
	}
	return strings.ToUpper(s)
}

// Gate picks the findings that fail the step: those at one of severities,
// leaving out unfixed vulnerabilities when ignoreUnfixed is set.
func Gate(findings []Finding, severities []string, ignoreUnfixed bool) []Finding {
	var out []Finding
	for _, f := range findings {
		if !slices.Contains(severities, f.Severity) || (ignoreUnfixed && f.Unfixed) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// Counts tallies findings by severity.
func Counts(findings []Finding) map[string]int {
	c := map[string]int{}
	for _, f := range findings {
		c[f.Severity]++
	}
	return c
}

// Summary is one line counting findings at each of severities, in that order,
// such as "CRITICAL: 1, HIGH: 3".
func Summary(findings []Finding, severities []string) string {
	c := Counts(findings)
	parts := make([]string, len(severities))
	for i, s := range severities {
		parts[i] = fmt.Sprintf("%s: %d", s, c[s])
	}
	return strings.Join(parts, ", ")
}
