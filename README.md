<div align="center">
  <img src="assets/icons/shellhop.svg" width="96" alt="Shellhop app icon">
  <h1>Shellhop</h1>
  <p><strong>Save, search, and open SSH connections.</strong></p>
  <p>Keep every server one click away: save the host, user, port and key path once, then open a session in your terminal.<br>Free, open source, for Linux, in 7 languages including Hebrew and Arabic.</p>

[**Download Shellhop**](#install) · [Website](https://sudopydev.vercel.app/tool/shellhop) · [Save a connection](#save-a-connection) · [App Lock](#app-lock) · [Build it yourself](#build-it-yourself)

[![Latest release](https://img.shields.io/github/v/release/sudo-py-dev/shellhop?color=3584e4)](https://github.com/sudo-py-dev/shellhop/releases/latest)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-9141ac)](#license)

<a href="https://slint.dev/"><img src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png" width="125" alt="Made with Slint"></a>

</div>

![Shellhop connection list with saved SSH servers in dark mode](docs/media/shellhop-connections.webp)

## Install

Get the file for your computer from the **[latest release](https://github.com/sudo-py-dev/shellhop/releases/latest)**:

| Computer | File | Then |
| --- | --- | --- |
| **Ubuntu / Debian** (amd64) | `…_amd64.deb` | Double-click it, or run `sudo apt install ./shellhop_*_amd64.deb` |

Every file has a `.minisig` signature, and releases include `SHA256SUMS`. The [public key](packaging/release-key.pub) is in this repository.

## Save a connection

1. Select **New connection** and enter the server details: name, host, user, port and an optional SSH key path.
2. Select **Save**, then use **Connect** to open the session in your terminal.

Search by connection name, host or username, and switch between list and grid views. OpenSSH handles host verification, SSH agents, passwords and key passphrases. Shellhop tries `xdg-terminal-exec` first and falls back to `x-terminal-emulator` when it is unavailable.

## Updates

When Shellhop is installed from the Debian package, **Settings > Updates** can check GitHub for a newer release. Turn on **Automatic updates** to check shortly after start and once a day, and download new releases in the background. Shellhop verifies the package's Minisign signature, its signed version and file name, and its SHA-256 checksum before it opens the package in your software installer. You confirm the installation there. AppImage, Flatpak, and Snap builds don't offer updates.

Releases are built and signed by the `Release` workflow when a `v*.*.*` tag is pushed. It needs the `SHELLHOP_SIGNING_KEY` Actions secret, and `packaging/release-key.pub` must hold the matching public key. Keep an offline backup of the signing key.

## App Lock

App Lock encrypts connection profiles with AES-256-GCM. It derives the encryption key from your Linux login password using Argon2id. Disable App Lock before changing your login password, then enable it again with the new password.

Shellhop was called SSH Snap. On first start it moves saved profiles and settings from the old `ssh-snap` configuration folder to `shellhop`, once SSH Snap is closed. The Shellhop Debian package replaces the `ssh-snap` package. App Lock covers saved connection profiles. OpenSSH manages authentication separately.

## Settings and language

Use the system color scheme or choose light or dark. Choose the interface language in **Settings > General > Language**: English, Hebrew, Arabic, Russian, Spanish, French, or German. **System** follows your desktop locale. Hebrew and Arabic use a right-to-left layout.

## Build it yourself

Use Rust 1.95 or newer, Linux-PAM (`libpam0g` on Debian-based systems), the OpenSSH client, and a desktop terminal.

```sh
git clone https://github.com/sudo-py-dev/shellhop.git
cd shellhop
cargo run --locked
cargo test --locked
```

Checks:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
```

[Report a problem](https://github.com/sudo-py-dev/shellhop/issues/new) with your system, app version and steps to reproduce.

## License

Shellhop source is licensed under [Apache License 2.0](LICENSE). Slint is a separately licensed dependency. Review [Slint's licensing options](https://slint.dev/legal/) before distributing a binary.
