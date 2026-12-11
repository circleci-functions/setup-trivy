# setup-trivy

Installs [Trivy](https://trivy.dev), puts it on `PATH` for the rest of the job, and caches its
vulnerability databases. With `setup-trivy/scan`, it also scans an image, a directory, a git
repository or infrastructure-as-code, stores JSON, SARIF, SBOM and JUnit reports, and fails the
step when it finds anything at the severities you choose.

Every Trivy download is checked against a SHA-256 [compiled into setup-trivy](#how-trivy-is-verified),
never against a checksum fetched alongside the download.

```yaml
version: 2.1

functions:
  setup-trivy: github.com/circleci-functions/setup-trivy@v0.1.0

jobs:
  # Scan the checkout for vulnerabilities and secrets; fail on HIGH or CRITICAL.
  scan-source:
    docker:
      - image: cimg/base:stable
    steps:
      - checkout
      - setup-trivy/scan

  # Scan an image built earlier in the job; fail only on fixable CRITICALs.
  scan-image:
    docker:
      - image: cimg/base:stable
    steps:
      - checkout
      - setup_remote_docker
      - run: docker build -t myapp:${CIRCLE_SHA1} .
      - setup-trivy/scan:
          with:
            scan-type: image
            scan-ref: myapp:${CIRCLE_SHA1}
            severity: CRITICAL
            ignore-unfixed: true

  # Check Terraform for misconfigurations.
  scan-iac:
    docker:
      - image: cimg/base:stable
    steps:
      - checkout
      - setup-trivy/scan:
          with:
            scan-type: config
            scan-ref: terraform/

  # Just install Trivy and run it yourself.
  custom:
    docker:
      - image: cimg/base:stable
    steps:
      - checkout
      - setup-trivy
      - run: trivy fs --scanners license --format table .
```

`circleci function add setup-trivy` writes the `functions:` entry for you, pinned to the
latest release. Each [flag](#flags) is a `with:` key, named without its leading `--`.

## Commands

- **`setup-trivy`** (or `setup-trivy/install`) installs Trivy and links it onto `PATH`. Later
  steps find `trivy` in whatever shell they run, with nothing to source.
- **`setup-trivy/scan`** installs Trivy the same way, then runs one scan.

## Scanning

`setup-trivy/scan` runs Trivy once, writing JSON that includes **every** severity. The other
reports are converted from that JSON, so the target is never scanned twice:

| File | What it is |
|------|------------|
| `results.json` | Trivy's full JSON report |
| `results.sarif` | SARIF 2.1.0, every severity |
| `sbom.cdx.json` / `sbom.spdx.json` | The SBOM, per `--sbom` (not for `config`) |
| `junit.xml` | One failed test per finding at `--severity`, one suite per scanned target |

They are written to `--output-dir` (default `trivy-reports`) and stored as job artifacts under
`trivy/`, and `junit.xml` is also stored as test results, so the findings show in the job's
**Tests** tab. All of this happens before the step fails, so a red step still has its reports.

Then setup-trivy decides the outcome itself. Findings at one of the `--severity` levels
(default `CRITICAL,HIGH`) fail the step with `--exit-code` (default `1`). The log shows a
table of those findings and a count of everything found. To report without failing, set
`exit-code: 0`.

`--ignore-unfixed` leaves vulnerabilities with no fixed version out of the decision, but not out
of the reports.

What counts as a finding is what Trivy's own `--exit-code` counts: vulnerabilities, failed
misconfiguration checks, secrets and licenses.

### Configuring Trivy

Trivy reads its usual configuration, so these work as they do anywhere else:

- `.trivyignore` in the working directory, to accept findings.
- `trivy.yaml` in the working directory.
- `TRIVY_*` environment variables on the job, such as `TRIVY_USERNAME` and `TRIVY_PASSWORD`
  for a private registry, or `TRIVY_DB_REPOSITORY` for a mirror.

Anything else goes in `--args`, which is passed to the scan as is:

```yaml
- setup-trivy/scan:
    with:
      args: --timeout 15m --skip-files "**/*_test.go"
```

`--args` can't set `--format`, `--output`, `--exit-code` or `--severity`, since setup-trivy uses
those itself.

### Scanning images

`scan-type: image` scans a local image when there is a Docker daemon (after
`setup_remote_docker`, or on a machine executor), and otherwise pulls it from the registry.
For a private registry, log in with `docker login` in an earlier step or set
`TRIVY_USERNAME` and `TRIVY_PASSWORD`.

## How Trivy is verified

setup-trivy installs exact versions only. `latest` and prefixes such as `0.77` are refused, so
what gets installed is decided when you pin setup-trivy, not when the job runs.

Each release of setup-trivy carries the SHA-256 of every Trivy archive from 0.69.2 up to its
default version, and a download must match. A release replaced on the server along with its
checksums file and signature still fails, because neither is consulted. Versions 0.69.4 to
0.69.6, which were published by an attacker
([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)),
are always refused.

Without `--version`, setup-trivy installs its default (0.77.0 in v0.1.0). To install a Trivy
release newer than your setup-trivy knows, either update setup-trivy or pass a checksums file
you trust, such as a reviewed copy of that release's `trivy_<version>_checksums.txt`:

```yaml
- setup-trivy:
    with:
      version: "0.78.0"
      sha256-file: .trivy-checksums.txt
```

When you pass `--sha256-file` for a version setup-trivy already knows, both must agree.

## Caching

Trivy downloads its vulnerability database, its Java index database and its misconfiguration
checks on first use. setup-trivy restores them from the CircleCI cache before the scan and
saves them when the job ends, under a key that changes daily. Trivy updates a stale database
itself, so an older entry is never worse than no cache.

The cache follows `TRIVY_CACHE_DIR` when it's set. Set `cache: false` to turn it off.

## Outputs

Give a step an `id` and a later step in the same job can read what it set:

| Output | Type | Set by | What it holds |
|--------|------|--------|---------------|
| `version` | string | `setup-trivy`, `setup-trivy/scan` | The exact Trivy version that was installed |
| `findings` | int | `setup-trivy/scan` | The number of findings that fail the step: those at the `--severity` levels, leaving out unfixed vulnerabilities when `--ignore-unfixed` is set. Findings the scan ignores, such as those in `.trivyignore`, are not counted |
| `sarif-file` | string | `setup-trivy/scan` | Path to the SARIF report, which has every severity |
| `sbom-file` | string | `setup-trivy/scan` | Path to the SBOM, `sbom.cdx.json` or `sbom.spdx.json` by `--sbom`. Set only when an SBOM is written, so not with `sbom: none` or `scan-type: config` |

`setup-trivy/scan` sets `findings`, `sarif-file` and `sbom-file` before it fails on findings, so a later step
with `when: always` can still read them. With `exit-code: 0` the step reports without failing,
and a later step can upload the SARIF file or act on the count:

```yaml
- setup-trivy/scan:
    id: scan
    with:
      exit-code: 0
- run:
    when: always
    command: echo "${{ steps.scan.outputs.findings }} findings, report at ${{ steps.scan.outputs.sarif-file }}"
```

## Flags

Both commands take:

| Flag | Default | Description |
|------|---------|-------------|
| `version` | `0.77.0` in v0.1.0 | Exact Trivy version to install |
| `sha256-file` | | Checksums file the download must also match; needed for versions setup-trivy doesn't know |
| `cache` | `true` | Restore and save Trivy's databases |

`setup-trivy/scan` also takes:

| Flag | Default | Description |
|------|---------|-------------|
| `scan-type` | `fs` | `fs`, `image`, `config`, `repo` or `rootfs` |
| `scan-ref` | `.` | Directory, image reference or repository URL |
| `severity` | `CRITICAL,HIGH` | Severities that fail the step |
| `exit-code` | `1` | Exit code on findings at `severity`; `0` reports only |
| `ignore-unfixed` | `false` | Don't fail on vulnerabilities with no fix |
| `scanners` | Trivy's default | Comma-separated, such as `vuln,secret,misconfig,license`; not for `config` |
| `skip-dirs` | | Comma-separated directories to skip |
| `sbom` | `cyclonedx` | `cyclonedx`, `spdx-json` or `none` |
| `output-dir` | `trivy-reports` | Where the reports are written |
| `args` | | Extra flags for the Trivy scan |

Quote versions (`"0.77.0"`) so YAML keeps them as strings.

## Platform support

Linux on amd64, arm64, arm, ppc64le and s390x; macOS on amd64 and arm64; Windows on amd64.
Trivy publishes no build for Windows on arm64.

## Migrating from trivy-action

Most `with:` keys carry over: `scan-type`, `scan-ref`, `severity`, `exit-code`, `ignore-unfixed`,
`scanners` and `skip-dirs` mean the same, except that:

- `image-ref` becomes `scan-ref`.
- `scan-type` defaults to `fs`, not `image`.
- `exit-code` defaults to `1` and `severity` to `CRITICAL,HIGH`, so the step fails by default.
- `severity` decides what fails, but the reports always have everything.
- `format`, `output` and `template` are gone: every report is written each time.
- `trivyignores` is gone: Trivy reads `.trivyignore` itself.

## Development

`task ci` runs lint, the unit tests and a cross-compile. `task acceptance` installs real Trivy
releases and scans a fixture (needs network). `task update-checksums` regenerates the built-in
checksums after a Trivy release; review the diff before committing it. See
[RELEASE.md](RELEASE.md) for how releases are made.

## License

[Apache 2.0](LICENSE)
