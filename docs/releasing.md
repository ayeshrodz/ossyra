# Versioning and releases

## Version numbers

`MAJOR.MINOR.PATCH`, following [Semantic Versioning](https://semver.org). The public interface is
the configuration files, the admin API, the CLI and the on-disk database.

Before 1.0:

- **minor** (`0.2.0`) adds features and may make breaking changes, listed under **Changed** or
  **Removed** with upgrade steps;
- **patch** (`0.1.1`) is fixes only.

Pre-releases are tagged `vX.Y.Z-rc.N`.

## Cutting a release

1. Open a pull request named `chore(release): X.Y.Z` that sets `version` in the workspace
   `Cargo.toml`, updates `Cargo.lock`, and turns `Unreleased` in `CHANGELOG.md` into
   `## [X.Y.Z] - YYYY-MM-DD`.
2. Merge it once CI is green.
3. Tag the merge commit and push the tag:

   ```bash
   git tag -a vX.Y.Z -m "Ossyra X.Y.Z" && git push origin vX.Y.Z
   ```

4. The `Release` workflow checks that the tag is on `main` and matches the version, builds the
   Linux archives, writes `SHA256SUMS` and publishes the release with the changelog section as
   notes.

The archives need glibc 2.35 or newer (Ubuntu 22.04, Debian 12 or later).

Tags are never moved or reused. A broken release is fixed by a new patch release.
