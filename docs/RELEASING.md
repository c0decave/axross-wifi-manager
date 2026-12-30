# Releasing axross-wifi-manager

A release is built by CI and signed by the maintainer. The signing key never goes to CI, into a repository or into
a package.

## The key

The public half is pinned in `security/release-keys.txt` and in `release.toml` (`[keys] field_keys`);
`release.yml` stops at its first job when they are missing or differ (`scripts/ci/check_release_key.py`).
The private half is held by the maintainer, outside every checkout; keep a backup offline. A new key is made
with `python3 -I scripts/sign_release.py keygen --key PATH --encrypt`.

## Steps

1. On `main`: the version in `Cargo.toml` and `Cargo.lock`; the `## X.Y.Z - DATE` heading in `CHANGELOG.md`; a
   `<release>` entry in the metainfo; the version and date in `dist/man/`; `THIRD_PARTY_LICENSES.md` made again if
   the lock changed:

   ```sh
   python3 -I scripts/kit/third_party_licenses.py --config scripts/third_party_licenses.json --licenses-dir scripts/licenses --root crates/axross-wifi-gui --target x86_64-unknown-linux-gnu --output THIRD_PARTY_LICENSES.md
   ```

   Then the gates: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
   `cargo test --workspace`, `python3 -I -m unittest discover -s tests/packaging`, `scripts/kit/kit_sync.py check`,
   the catalogue check and the supply-chain gate (ci.yml), a dependency audit against the last tag. CI green.
2. Tag `vX.Y.Z` and push the tag. `.github/workflows/release.yml` runs the tests and the gate again, builds in
   AlmaLinux 9 (glibc 2.34, checked), packs the archive, the `.deb` and the `.rpm`, installs and removes them in
   fresh Debian, Ubuntu, Fedora and AlmaLinux containers, starts and kills the helper under a real systemd, writes
   `SHA256SUMS`, attests the files and makes a **draft pre-release**. Protect `v*` tags with a GitHub ruleset.
3. Sign (GitHub CLI 2.49+ logged in):

   ```sh
   python3 -I scripts/sign_release.py release vX.Y.Z --key PATH/axross-wifi-signing.pem
   ```


   **Without `--publish`.** The signer takes only tags like `vX.Y.Z-rc.1` for pre-releases: its `--publish`
   would turn the draft of `v0.1.0` into a full, "Latest" release. Signing alone leaves the flag alone.
4. Look at the draft, then publish it as a pre-release:

   ```sh
   gh release edit vX.Y.Z --draft=false --prerelease --latest=false
   ```

## Updates

The programs do not look for new releases and never replace themselves: the helper runs as root, and packages are
the package manager's business. A later check may only say that a newer version exists (off unless switched on),
against a `SHA256SUMS` signed by the key above.

## What is not pinned

The `dnf` and `apt` packages of the runners and the build image, and the images of the install tests (named by tag:
they produce nothing that is released). Actions, the Rust toolchain, `rustup-init`, the build image and every crate
are pinned.
