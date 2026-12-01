package trivy

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
)

var linux = Platform{"linux", "amd64"}

func TestParseVersion(t *testing.T) {
	for _, ok := range []string{"0.77.0", "v0.77.0", " 1.2.3 "} {
		_, err := ParseVersion(ok)
		assert.NilError(t, err, ok)
	}
	for _, bad := range []string{"", "latest", "0.77", "0", "0.77.0-rc1", "~0.77"} {
		_, err := ParseVersion(bad)
		assert.ErrorContains(t, err, "must be an exact Trivy version", bad)
	}
	assert.Equal(t, MustParseVersion("v0.9.10").String(), "0.9.10")
	assert.Assert(t, MustParseVersion("0.9.10").Less(MustParseVersion("0.10.0")))
}

// The built-in table is what makes installs safe without a --sha256-file, so
// every version in it must cover every platform, and the default must be its
// newest.
func TestBuiltinTable(t *testing.T) {
	sums := Builtin()
	versions := map[string]bool{}
	for name := range sums {
		v := strings.Split(name, "_")[1]
		versions[v] = true
	}
	newest := MustParseVersion("0.0.0")
	for v := range versions {
		assert.Equal(t, Blocked(v), "", "blocked version %s is in the table", v)
		for _, p := range Platforms() {
			_, ok := sums[ArchiveName(v, p)]
			assert.Assert(t, ok, "no checksum for %s on %s", v, p)
		}
		if pv := MustParseVersion(v); newest.Less(pv) {
			newest = pv
		}
	}
	assert.Equal(t, newest.String(), DefaultVersion)
}

func TestArchiveName(t *testing.T) {
	assert.Equal(t, ArchiveName("0.77.0", linux), "trivy_0.77.0_Linux-64bit.tar.gz")
	assert.Equal(t, ArchiveName("0.77.0", Platform{"darwin", "arm64"}), "trivy_0.77.0_macOS-ARM64.tar.gz")
	assert.Equal(t, ArchiveName("0.77.0", Platform{"windows", "amd64"}), "trivy_0.77.0_windows-64bit.zip")
}

func TestParseSums(t *testing.T) {
	sha := strings.Repeat("a", 64)
	sums, err := ParseSums("# comment\n\n" + strings.ToUpper(sha) + "  trivy_1.0.0_Linux-64bit.tar.gz\n" + sha + " *b.zip\n")
	assert.NilError(t, err)
	assert.DeepEqual(t, sums, Sums{"trivy_1.0.0_Linux-64bit.tar.gz": sha, "b.zip": sha})

	_, err = ParseSums("abc  file\n")
	assert.ErrorContains(t, err, "line 1")
}

func TestResolve(t *testing.T) {
	defaultName := ArchiveName(DefaultVersion, linux)
	known := Builtin()[defaultName]
	other := strings.Repeat("b", 64)

	tests := []struct {
		name        string
		opts        Options
		wantVersion string
		wantSum     string
		wantErr     string
	}{
		{name: "default", opts: Options{Platform: linux}, wantVersion: DefaultVersion, wantSum: known},
		{name: "v prefix", opts: Options{Version: "v" + DefaultVersion, Platform: linux}, wantVersion: DefaultVersion, wantSum: known},
		{name: "pinned agrees", opts: Options{Platform: linux, Pinned: Sums{defaultName: known}}, wantVersion: DefaultVersion, wantSum: known},
		{name: "pinned disagrees", opts: Options{Platform: linux, Pinned: Sums{defaultName: other}}, wantErr: "but setup-trivy knows it as"},
		{name: "pinned lacks the archive", opts: Options{Platform: linux, Pinned: Sums{"x": other}}, wantErr: "--sha256-file has no line for " + defaultName},
		{name: "unknown version", opts: Options{Version: "9.9.9", Platform: linux}, wantErr: "pass --sha256-file"},
		{
			name:        "unknown version pinned",
			opts:        Options{Version: "9.9.9", Platform: linux, Pinned: Sums{ArchiveName("9.9.9", linux): other}},
			wantVersion: "9.9.9", wantSum: other,
		},
		{name: "blocked", opts: Options{Version: "0.69.4", Platform: linux, Pinned: Sums{ArchiveName("0.69.4", linux): other}}, wantErr: "published by an attacker"},
		{name: "latest", opts: Options{Version: "latest", Platform: linux}, wantErr: "exact Trivy version"},
		{name: "windows arm64", opts: Options{Platform: Platform{"windows", "arm64"}}, wantErr: "trivy has no build for windows/arm64"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, sum, err := Resolve(tc.opts)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			assert.NilError(t, err)
			assert.Equal(t, v, tc.wantVersion)
			assert.Equal(t, sum, tc.wantSum)
		})
	}
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		assert.NilError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(body))
		assert.NilError(t, err)
	}
	assert.NilError(t, tw.Close())
	assert.NilError(t, gz.Close())
	return buf.Bytes()
}

func zipped(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		assert.NilError(t, err)
		_, err = w.Write([]byte(body))
		assert.NilError(t, err)
	}
	assert.NilError(t, zw.Close())
	return buf.Bytes()
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// serve answers the one archive path for version on p with data.
func serve(t *testing.T, version string, p Platform, data []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v"+version+"/"+ArchiveName(version, p) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestInstall(t *testing.T) {
	windows := Platform{"windows", "amd64"}
	tests := []struct {
		name     string
		platform Platform
		archive  []byte
		wantBin  string
	}{
		{name: "tar.gz", platform: linux, archive: tarGz(t, map[string]string{"LICENSE": "x", "contrib/a.tpl": "y", "trivy": "linux binary"}), wantBin: "trivy"},
		{name: "zip", platform: windows, archive: zipped(t, map[string]string{"LICENSE": "x", "trivy.exe": "windows binary"}), wantBin: "trivy.exe"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			version, bin, err := Install(context.Background(), Options{
				BaseURL:    serve(t, "9.9.9", tc.platform, tc.archive),
				Version:    "9.9.9",
				Platform:   tc.platform,
				Pinned:     Sums{ArchiveName("9.9.9", tc.platform): sum(tc.archive)},
				InstallDir: dir,
			})
			assert.NilError(t, err)
			assert.Equal(t, version, "9.9.9")
			assert.Equal(t, bin, filepath.Join(dir, "9.9.9", tc.wantBin))
			entries, err := os.ReadDir(filepath.Join(dir, "9.9.9"))
			assert.NilError(t, err)
			assert.Equal(t, len(entries), 1, "only the binary is extracted")
		})
	}
}

func TestInstallRejectsAnotherArchive(t *testing.T) {
	good := tarGz(t, map[string]string{"trivy": "real"})
	evil := tarGz(t, map[string]string{"trivy": "swapped"})
	_, _, err := Install(context.Background(), Options{
		BaseURL:    serve(t, "9.9.9", linux, evil),
		Version:    "9.9.9",
		Platform:   linux,
		Pinned:     Sums{ArchiveName("9.9.9", linux): sum(good)},
		InstallDir: t.TempDir(),
	})
	assert.ErrorContains(t, err, "checksum mismatch")
}

func TestInstallArchiveWithoutBinary(t *testing.T) {
	data := tarGz(t, map[string]string{"README.md": "x"})
	_, _, err := Install(context.Background(), Options{
		BaseURL:    serve(t, "9.9.9", linux, data),
		Version:    "9.9.9",
		Platform:   linux,
		Pinned:     Sums{ArchiveName("9.9.9", linux): sum(data)},
		InstallDir: t.TempDir(),
	})
	assert.ErrorIs(t, err, errNoBinary)
}

func TestInstallNotFound(t *testing.T) {
	_, _, err := Install(context.Background(), Options{
		BaseURL:    serve(t, "1.0.0", linux, nil),
		Version:    "9.9.9",
		Platform:   linux,
		Pinned:     Sums{ArchiveName("9.9.9", linux): strings.Repeat("a", 64)},
		InstallDir: t.TempDir(),
	})
	assert.ErrorContains(t, err, "404")
}
