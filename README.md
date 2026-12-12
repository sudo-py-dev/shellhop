# Shellhop

Save, search, and open SSH connections on Linux. Shellhop uses Rust and Slint for the desktop interface and opens each connection in the system terminal.

- Search by connection name, host, or username. Switch between list and grid views.
- Save a port and optional SSH key path with each profile. OpenSSH handles host verification, SSH agents, passwords, and key passphrases.
- Use the system color scheme or choose light or dark.
- Choose the interface language in **Settings > General > Language**: English, Hebrew, Arabic, Russian, Spanish, French, or German. **System** follows your desktop locale. Hebrew and Arabic use a right-to-left layout.

## Updates

When Shellhop is installed from the Debian package, **Settings > Updates** can check GitHub for a newer release. Turn on **Automatic updates** to check shortly after start and once a day, and download new releases in the background. Shellhop verifies the package's Minisign signature, its signed version and file name, and its SHA-256 checksum before it opens the package in your software installer. You confirm the installation there. AppImage, Flatpak, and Snap builds don't offer updates.

Releases are built and signed by the `Release` workflow when a `v*.*.*` tag is pushed. It needs the `SHELLHOP_SIGNING_KEY` Actions secret, and `packaging/release-key.pub` must hold the matching public key. Keep an offline backup of the signing key.

## Build and run

Use Rust 1.95 or newer, Linux-PAM (`libpam0g` on Debian-based systems), the OpenSSH client, and a desktop terminal. Shellhop tries `xdg-terminal-exec` first and falls back to `x-terminal-emulator` when it is unavailable.

```bash
cargo build --locked --release
./target/release/shellhop
```

Select **New connection**, enter the server details, and select **Save**. Use **Connect** to open a session. Set terminal fonts and colors in your terminal emulator.

## App Lock

App Lock encrypts connection profiles with AES-256-GCM. It derives the encryption key from your Linux login password using Argon2id. Disable App Lock before changing your login password, then enable it again with the new password.

Shellhop was called SSH Snap. On first start it moves saved profiles and settings from the old `ssh-snap` configuration folder to `shellhop`, once SSH Snap is closed. The Shellhop Debian package replaces the `ssh-snap` package. App Lock covers saved connection profiles. OpenSSH manages authentication separately.

## Checks

```bash
cargo fmt --all --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

## License

Shellhop source is licensed under [Apache License 2.0](LICENSE). Slint is a separately licensed dependency. Review [Slint's licensing options](https://slint.dev/legal/) before distributing a binary.
