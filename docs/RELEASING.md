# Releasing

Releases are published from GitHub Actions with
[trusted publishing](https://docs.pypi.org/trusted-publishers/): no API token exists anywhere.
The workflow is [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Steps

1. **Prepare a pull request** that:
   - sets `__version__` in `src/prohori/version.py` (for example `0.2.0`);
   - sets the same version in `extensions/*/package.json` (`npm version 0.2.0 --no-git-tag-version` in each folder); a test compares them;
   - turns `## [Unreleased]` in `CHANGELOG.md` into `## [0.2.0] - YYYY-MM-DD`, adds a new empty
     `## [Unreleased]` above it and updates the comparison links at the bottom;
   - takes "not out yet", "next release" and the like out of README, `docs/`, `website/pages/` and
     `scripts/site_features.py`: what is said there goes into the tag and onto PyPI;
   - regenerates what records the version: the sample incident
     (`prohori incidents samples/logs/account-takeover.jsonl -f json`, saved to
     `samples/incidents/`), the golden files (`PROHORI_UPDATE_GOLDEN=1 uv run pytest`) and the
     examples (`uv run python scripts/generate_examples.py`).
2. **Merge it** once CI is green.
3. **Tag the merge commit** on `main` with a signed tag and push it (one-time set-up in
   [Signing tags](#signing-tags)):

   ```bash
   git switch main && git pull
   git tag -s v0.2.0 -m "Prohori 0.2.0"
   git push origin v0.2.0
   ```

   Only the owner can create `v*` tags (a repository ruleset), and a signed tag shows as
   *Verified* on GitHub, so anyone can tell an official release from a copy.

4. **The workflow then:**
   1. checks that the tag matches the package version and that the changelog has the section;
   2. builds the sdist and wheel and runs `twine check`;
   3. installs the wheel alone in fresh environments on Linux, Windows and macOS and runs
      `prohori demo` (which must finish within a minute) and `prohori rules test`;
   4. signs a provenance attestation for the wheel and sdist (Sigstore, through GitHub's
      attestations) and keeps the bundle as the `provenance` artifact;
   5. writes a **CycloneDX SBOM** of the package from `uv.lock` (`sbom-package`: every package
      the base install and the extras can install, with versions and hashes, not development
      tools) and signs it as an SBOM attestation bound to the wheel and sdist;
   6. publishes to **TestPyPI**;
   7. **waits for approval** of the `pypi` environment: open the run under *Actions*, review it
      and click *Approve and deploy*;
   8. publishes to **PyPI** (with build attestations);
   9. installs the release from PyPI on Linux, Windows and macOS and runs `prohori demo`
      (within a minute);
   10. publishes the Docker image to GitHub Packages as `ghcr.io/utshabasak/prohori:X.Y.Z`,
      `:X.Y` and `:latest`, for linux/amd64 and linux/arm64, with a provenance attestation
      (`gh attestation verify oci://ghcr.io/utshabasak/prohori:X.Y.Z --owner UtshaBasak`).
      Before PyPI, a job builds the image, runs it and checks it holds only the package; pull
      requests that change `pipeline/Dockerfile` run that job too. It also writes a CycloneDX
      SBOM of the image (syft, linux/amd64; `sbom-image`), and the publishing job writes one of
      the published image, attests it and pushes the attestation next to the image
      (`sbom-image-published`). A dry run (by hand or on a pull request) produces both SBOMs as
      artifacts but signs nothing.

5. **Create the GitHub release** from the same files and their signed provenance, with the
   changelog section as notes (`<run-id>` is the release run's id, shown in its URL):

   ```bash
   gh run download <run-id> --name dist --dir dist
   gh run download <run-id> --name provenance --dir dist
   gh run download <run-id> --name sbom-package --dir dist
   gh run download <run-id> --name sbom-image-published --dir dist
   gh run download <live-run-id> --name prohori-service-windows-x64 --dir dist
   for name in windows-x64 macos-arm64 macos-x64 linux-x64; do
     gh run download <app-run-id> --name "prohori-$name" --dir dist
   done
   gh run download <extensions-run-id> --name prohori-vscode --dir dist
   gh run download <extensions-run-id> --name prohori-browser --dir dist
   uv run python scripts/release_files.py dist 0.2.0   # stops if one that the documents promise is missing
   uv run python scripts/release_notes.py 0.2.0 > notes.md
   gh release create v0.2.0 dist/* --title "Prohori 0.2.0" --notes-file notes.md --verify-tag
   ```

   Anyone can then check a downloaded file:
   `gh attestation verify prohori-0.2.0-py3-none-any.whl --owner UtshaBasak`, and that its SBOM
   is the signed one: add `--predicate-type https://cyclonedx.org/bom`. For the image:
   `gh attestation verify oci://ghcr.io/utshabasak/prohori:0.2.0 --owner UtshaBasak
   --predicate-type https://cyclonedx.org/bom`.

   `<live-run-id>` is the *Endpoint live (Windows)* run of the tag: a `v*` tag builds the
   Windows service and attests it (`gh attestation verify prohori-service-windows-x64.zip
   --repo UtshaBasak/Prohori`); wait for it to succeed before creating the release.

   `<app-run-id>` and `<extensions-run-id>` are the runs *Desktop app* and *Extensions* of the tag. They build and attest the
   installers, the archives and the extensions. `prohori-firefox.zip` is only what Mozilla signs: hand it in at
   [addons.mozilla.org](https://addons.mozilla.org/developers/) ("On your own"), and attach the signed `.xpi` in its place.

   The workflow does not do this itself on purpose: creating a release needs a token that can
   write to the repository, and no job in the release workflow has one.

6. **Tell the package managers**, once the release has the installers. Download them from the release, then:

   ```bash
   gh release download v2.0.0 --pattern "prohori-setup-*" --pattern "prohori-portable-*" --pattern "*.dmg" --dir packed
   uv run python scripts/package_managers.py 2.0.0 --files packed --out .
   ```

   - `bucket/prohori.json` and `Casks/prohori.rb` go into this repository with a pull request. Scoop and Homebrew read them from
     there, so no other repository and no token is needed.
   - `winget/2.0.0/` is not committed. The owner checks it with `winget validate --manifest winget\2.0.0` and opens a pull request
     with it at [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs), in the folder
     `manifests/u/UtshaBasak/Prohori/2.0.0`. `wingetcreate submit winget\2.0.0` does that with one command.

7. **The GitHub Action:** when the release is created on GitHub, tick **Publish this Action to the GitHub Marketplace** (the owner, in the browser; the first
   time GitHub asks to accept its terms). The tag is what others write after `UtshaBasak/Prohori@`.

8. **Afterwards**, bring up to date what does not follow by itself:
   - the website, which is not published between the merge and the release: start it with
     `gh workflow run website.yml --ref main`. "Comes with version X" turns into "Works today" by itself; take new pictures if the app looks different (`website/test/pictures.ts`);
   - the wiki: Home, Installation, Quick Start, FAQ, Roadmap, and "not released yet" notes;
   - the repository's description and topics on GitHub, when the number of rules or the scope changed;
   - the PyPI badge: shields.io and GitHub each keep a copy for up to six hours, so it may show the previous version for
     some hours. It follows by itself; a change to the badge's address in the README (for example `&label=pypi`) shows the
     new one at once.

Running the workflow by hand (*Actions > Release > Run workflow*), or on a pull request that
changes packaging, only builds and tests; it never publishes.

## Verifying a release

Official Prohori releases come only from this repository's release workflow (see
[TRADEMARKS.md](../TRADEMARKS.md) for the official channels). To check that a file really is
one:

```bash
# A wheel, sdist or other file attached to a GitHub release (needs the GitHub CLI):
gh attestation verify prohori-2.0.0-py3-none-any.whl --owner UtshaBasak
# The container image:
gh attestation verify oci://ghcr.io/utshabasak/prohori:2.0.0 --owner UtshaBasak
# The release tag (after git fetch --tags):
git verify-tag v2.0.0
```

Without the GitHub CLI, compare the file's SHA-256 with the one GitHub shows next to the asset
on the release page: `Get-FileHash .\prohori-2.0.0-py3-none-any.whl` in PowerShell, or
`sha256sum prohori-2.0.0-py3-none-any.whl` on Linux and macOS. PyPI shows the same attestation
under the file's *Verified details*.

## Signing tags

Tags are signed with an SSH key (free, no extra tools). One-time set-up on the owner's machine:

1. Create a signing key with a passphrase:
   `ssh-keygen -t ed25519 -C "prohori tag signing" -f "$HOME/.ssh/prohori_signing"`.
2. Add `prohori_signing.pub` on GitHub under *Settings > SSH and GPG keys > New SSH key*, with
   *Key type: Signing Key*.
3. Tell git to use it:

   ```bash
   git config --global gpg.format ssh
   git config --global user.signingkey "$HOME/.ssh/prohori_signing.pub"
   git config --global tag.gpgSign true
   ```

4. Let `git verify-tag` check signatures locally: add a line
   `<your GitHub email> <contents of prohori_signing.pub>` to `~/.ssh/allowed_signers` and run
   `git config --global gpg.ssh.allowedSignersFile "$HOME/.ssh/allowed_signers"`.
5. On Windows, start the OpenSSH agent once (PowerShell as administrator:
   `Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent`), then
   `ssh-add "$HOME\.ssh\prohori_signing"` so tagging does not ask for the passphrase every time.

## Things to know

- **A version can be published only once.** PyPI and TestPyPI never accept the same version
  twice, even after a deletion. If publishing fails after TestPyPI, fix the problem and release
  the next patch version.
- **Yanking, not deleting:** a broken release is *yanked* on PyPI (it stays installable when pinned
  but is skipped otherwise), and a fixed version follows.
- **The image's visibility:** a package that is pushed for the first time can be private.
  Make it public once under the package's *Package settings > Change visibility*; later
  versions keep that setting.
- **One-time setup** (done for this repository): pending publishers on PyPI and TestPyPI for
  project `prohori`, owner `UtshaBasak`, repository `Prohori`, workflow `release.yml`, and GitHub
  environments `testpypi` and `pypi`, the latter with a required reviewer.
