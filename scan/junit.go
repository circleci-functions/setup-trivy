package scan

import (
	"encoding/xml"
	"fmt"
	"os"
	"slices"
	"strings"
)

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

// WriteJUnit writes the gating findings as JUnit XML, one suite per scanned
// target and one failed test case per finding, so CircleCI shows them as
// failed tests. A target with none gets a single passing case. targets are
// every target the scan covered, so clean ones still appear.
func WriteJUnit(path string, targets []string, failing []Finding) error {
	byTarget := map[string][]Finding{}
	for _, f := range failing {
		byTarget[f.Target] = append(byTarget[f.Target], f)
		if !slices.Contains(targets, f.Target) {
			targets = append(targets, f.Target)
		}
	}
	var doc junitSuites
	for _, t := range targets {
		s := junitSuite{Name: t}
		for _, f := range byTarget[t] {
			s.Cases = append(s.Cases, junitCase{
				Name:      fmt.Sprintf("%s %s", f.ID, f.Title),
				Classname: t,
				Failure: &junitFailure{
					Message: fmt.Sprintf("%s %s %s", f.Severity, f.Kind, f.ID),
					Type:    f.Severity,
					Body:    strings.TrimSpace(strings.Join([]string{f.Detail, f.URL}, "\n")),
				},
			})
		}
		s.Failures = len(s.Cases)
		if len(s.Cases) == 0 {
			s.Cases = []junitCase{{Name: "no findings at the failing severities", Classname: t}}
		}
		s.Tests = len(s.Cases)
		doc.Suites = append(doc.Suites, s)
	}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(xml.Header), append(out, '\n')...), 0o600)
}
