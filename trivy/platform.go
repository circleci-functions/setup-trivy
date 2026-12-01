package trivy

import (
	"fmt"
	"slices"
	"strings"
)

// Platform is an os/arch pair Trivy publishes an archive for.
type Platform struct{ OS, Arch string }

func (p Platform) String() string { return p.OS + "/" + p.Arch }

// assets maps each supported platform to its name in Trivy's release archives.
// Trivy publishes no Windows arm64 build.
var assets = map[Platform]string{
	{"linux", "amd64"}:   "Linux-64bit",
	{"linux", "arm64"}:   "Linux-ARM64",
	{"linux", "arm"}:     "Linux-ARM",
	{"linux", "ppc64le"}: "Linux-PPC64LE",
	{"linux", "s390x"}:   "Linux-s390x",
	{"darwin", "amd64"}:  "macOS-64bit",
	{"darwin", "arm64"}:  "macOS-ARM64",
	{"windows", "amd64"}: "windows-64bit",
}

// Platforms returns every supported platform.
func Platforms() []Platform {
	out := make([]Platform, 0, len(assets))
	for p := range assets {
		out = append(out, p)
	}
	return out
}

// CheckPlatform returns an error naming the supported platforms when p is not
// one of them.
func CheckPlatform(p Platform) error {
	if _, ok := assets[p]; ok {
		return nil
	}
	names := make([]string, 0, len(assets))
	for q := range assets {
		names = append(names, q.String())
	}
	slices.Sort(names)
	return fmt.Errorf("trivy has no build for %s; supported: %s", p, strings.Join(names, ", "))
}

// ArchiveName is the release archive for version on p, for example
// trivy_0.77.0_Linux-64bit.tar.gz.
func ArchiveName(version string, p Platform) string {
	ext := ".tar.gz"
	if p.OS == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("trivy_%s_%s%s", version, assets[p], ext)
}

// binaryName is the executable inside the archive for p.
func binaryName(p Platform) string {
	if p.OS == "windows" {
		return "trivy.exe"
	}
	return "trivy"
}
