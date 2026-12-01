// Package dbcache keeps Trivy's vulnerability databases and misconfiguration
// checks in the CircleCI cache, so each job doesn't download them again.
//
// Trivy refreshes a database that has gone stale, so restoring an old entry is
// harmless: at worst Trivy downloads as it would have without the cache.
package dbcache

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/circleci-functions/toolkit/sdk"
)

// version changes when the cache layout does, so old entries are not reused.
const version = "v1"

// subdirs are the parts of Trivy's cache directory that are worth keeping:
// the vulnerability DB, the Java index DB and the misconfiguration checks. The
// rest is per-target scan cache.
var subdirs = []string{"db", "java-db", "policy"}

// Dir is the cache directory Trivy uses: TRIVY_CACHE_DIR when set, else
// trivy under the user cache directory, as Trivy works it out itself.
func Dir(getenv func(string) string) (string, error) {
	if d := getenv("TRIVY_CACHE_DIR"); d != "" {
		return filepath.Abs(d)
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find the user cache directory: %w", err)
	}
	return filepath.Join(base, "trivy"), nil
}

// Paths are the directories under dir to save.
func Paths(dir string) []string {
	out := make([]string, len(subdirs))
	for i, s := range subdirs {
		out[i] = filepath.Join(dir, s)
	}
	return out
}

// Saver saves paths under a key. *sdk.Client and *sdk.Teardown both satisfy it.
type Saver interface {
	SaveCache(ctx context.Context, key string, paths []string, opts ...sdk.CacheOption) error
}

// Restore restores the newest entry for platform: today's, or else any older
// one. Errors are logged, never returned.
func Restore(ctx context.Context, client *sdk.Client, platform string, now time.Time) {
	_, err := client.RestoreCache(ctx, RestoreKeys(platform, now),
		sdk.WithStepName("Restoring Trivy database cache"))
	sdk.LogCacheErr("restore trivy db", err)
}

// Save registers dir's databases to be saved. Pass client.AtTeardown() so the
// save runs once the job's scans have downloaded them.
func Save(ctx context.Context, saver Saver, platform, dir string, now time.Time) {
	err := saver.SaveCache(ctx, SaveKey(platform, now), Paths(dir),
		sdk.WithStepName("Saving Trivy database cache"))
	sdk.LogCacheErr("save trivy db", err)
}

// SaveKey is setup-trivy-db-v1-<os>-<arch>-<yyyymmdd>. Trivy publishes its DB
// several times a day; one entry per day keeps it fresh without saving after
// every job. The platform is in the key because a cache restores to the
// absolute paths it was saved from, and those differ between operating
// systems.
func SaveKey(platform string, now time.Time) string {
	return prefix(platform) + now.UTC().Format("20060102")
}

// RestoreKeys try today's entry, then the most recent one.
func RestoreKeys(platform string, now time.Time) []string {
	return []string{SaveKey(platform, now), prefix(platform)}
}

func prefix(platform string) string {
	return "setup-trivy-db-" + version + "-" + platform + "-"
}
