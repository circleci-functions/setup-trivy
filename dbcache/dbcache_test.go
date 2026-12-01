package dbcache

import (
	"path/filepath"
	"testing"
	"time"

	"gotest.tools/v3/assert"
)

func TestKeys(t *testing.T) {
	now := time.Date(2026, 12, 1, 23, 30, 0, 0, time.FixedZone("x", -5*3600))
	assert.Equal(t, SaveKey("linux-amd64", now), "setup-trivy-db-v1-linux-amd64-20261202")
	assert.DeepEqual(t, RestoreKeys("linux-amd64", now), []string{
		"setup-trivy-db-v1-linux-amd64-20261202",
		"setup-trivy-db-v1-linux-amd64-",
	})
}

func TestDir(t *testing.T) {
	want := t.TempDir()
	env := map[string]string{"TRIVY_CACHE_DIR": want}
	dir, err := Dir(func(k string) string { return env[k] })
	assert.NilError(t, err)
	assert.Equal(t, dir, want)

	dir, err = Dir(func(string) string { return "" })
	assert.NilError(t, err)
	assert.Equal(t, filepath.Base(dir), "trivy")
}

func TestPaths(t *testing.T) {
	assert.DeepEqual(t, Paths("/c"), []string{
		filepath.Join("/c", "db"), filepath.Join("/c", "java-db"), filepath.Join("/c", "policy"),
	})
}
