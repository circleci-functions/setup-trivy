// Package trivy installs a pinned, checksum-verified Trivy release.
package trivy

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/circleci-functions/toolkit/archive"
	"github.com/circleci-functions/toolkit/pathlink"
)

// DefaultBaseURL serves Trivy's GitHub release assets.
const DefaultBaseURL = "https://github.com/aquasecurity/trivy/releases/download"

// maxArchiveSize bounds a download, well above any Trivy archive so far.
const maxArchiveSize = 512 << 20

// Options configures an Install.
type Options struct {
	// BaseURL is where release archives are downloaded from; DefaultBaseURL
	// in production.
	BaseURL string
	// Version is an exact version, or "" for DefaultVersion.
	Version  string
	Platform Platform
	// Pinned, when not nil, holds checksums the caller trusts. The archive
	// must match its line there, and it is what lets a version newer than
	// the built-in table be installed.
	Pinned Sums
	// InstallDir is where the binary is placed. It must persist for the rest
	// of the job.
	InstallDir string
	// Link puts the binary on PATH. Tests leave it off.
	Link bool
}

// Resolve checks the requested version and returns it with the checksum its
// archive must have. It needs no network.
func Resolve(opts Options) (string, string, error) {
	spec := opts.Version
	if spec == "" {
		spec = DefaultVersion
	}
	v, err := ParseVersion(spec)
	if err != nil {
		return "", "", err
	}
	version := v.String()
	if why := Blocked(version); why != "" {
		return "", "", fmt.Errorf("refusing to install Trivy %s: it was %s", version, why)
	}
	if err := CheckPlatform(opts.Platform); err != nil {
		return "", "", err
	}

	name := ArchiveName(version, opts.Platform)
	known, inTable := Builtin()[name]
	pinned, inPinned := opts.Pinned[name]
	switch {
	case opts.Pinned != nil && !inPinned:
		return "", "", fmt.Errorf("--sha256-file has no line for %s", name)
	case inTable && inPinned && known != pinned:
		return "", "", fmt.Errorf("--sha256-file pins %s to %s, but setup-trivy knows it as %s", name, pinned, known)
	case inPinned:
		return version, pinned, nil
	case inTable:
		return version, known, nil
	default:
		return "", "", fmt.Errorf("setup-trivy has no checksum for Trivy %s; pass --sha256-file with the line for %s, or use a version up to %s", version, name, DefaultVersion)
	}
}

// Install downloads the Trivy archive for opts, checks it against the
// expected checksum, extracts the binary and, with opts.Link, puts it on PATH.
// It returns the installed version and the binary's path.
func Install(ctx context.Context, opts Options) (string, string, error) {
	version, want, err := Resolve(opts)
	if err != nil {
		return "", "", err
	}
	name := ArchiveName(version, opts.Platform)
	data, err := get(ctx, opts.BaseURL+"/v"+version+"/"+name)
	if err != nil {
		return "", "", err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return "", "", fmt.Errorf("checksum mismatch for %s: expected %s, got %x; the download is not the release setup-trivy trusts", name, want, got)
	}

	dir := filepath.Join(opts.InstallDir, version)
	bin, err := extract(data, opts.Platform, dir)
	if err != nil {
		return "", "", err
	}
	if opts.Link {
		if err := link(dir, version); err != nil {
			return "", "", err
		}
	}
	return version, bin, nil
}

func get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxArchiveSize+1))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	if len(data) > maxArchiveSize {
		return nil, fmt.Errorf("download %s: larger than %d bytes", url, maxArchiveSize)
	}
	return data, nil
}

// extract writes the trivy binary from a release archive into dir and returns
// its path. Only that one entry is read, so the archive's other paths never
// reach the filesystem.
func extract(data []byte, p Platform, dir string) (string, error) {
	name := binaryName(p)
	var r io.Reader
	var err error
	if p.OS == "windows" {
		r, err = fromZip(data, name)
	} else {
		r, err = fromTarGz(data, name)
	}
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, name)
	if err := archive.WriteFile(dest, io.LimitReader(r, maxArchiveSize), 0o755); err != nil {
		return "", fmt.Errorf("write %s: %w", dest, err)
	}
	return dest, nil
}

var errNoBinary = errors.New("no trivy binary in the archive")

func fromTarGz(data []byte, name string) (io.Reader, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errNoBinary
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		if h.Typeflag == tar.TypeReg && strings.TrimPrefix(h.Name, "./") == name {
			return tr, nil
		}
	}
}

func fromZip(data []byte, name string) (io.Reader, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			return f.Open()
		}
	}
	return nil, errNoBinary
}

// link makes trivy in dir resolvable by name in later steps, and checks PATH
// then finds this version rather than a copy already there.
func link(dir, version string) error {
	_, err := pathlink.Ensure(pathlink.Options{
		Names:     []string{"trivy"},
		FromDir:   dir,
		Preferred: pathlink.UserBinDirs(),
		Verify: func(bin string) error {
			out, err := pathlink.Command(bin, "--version").CombinedOutput()
			if err != nil {
				return fmt.Errorf("run trivy --version: %w", err)
			}
			if !strings.Contains(string(out), "Version: "+version) {
				return fmt.Errorf("linked trivy is not %s: %s", version, strings.TrimSpace(string(out)))
			}
			return nil
		},
	})
	if err != nil {
		return fmt.Errorf("put trivy on PATH: %w", err)
	}
	return nil
}
