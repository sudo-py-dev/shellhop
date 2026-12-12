# SSH Snap

Save, search, and open SSH connections on Linux. SSH Snap uses Rust and Slint for the desktop interface and opens each connection in the system terminal.

- Search by connection name, host, or username. Switch between list and grid views.
- Save a port and optional SSH key path with each profile. OpenSSH handles host verification, SSH agents, passwords, and key passphrases.
- Use the system color scheme or choose light or dark. The interface follows English, Hebrew, and Arabic locale settings.

## Build and run

Use Rust 1.95 or newer, the PAM development library and libclang (`libpam0g-dev` and `libclang-dev` on Debian-based systems), the OpenSSH client, and a desktop terminal. SSH Snap tries `xdg-terminal-exec` first and falls back to `x-terminal-emulator` when it is unavailable.

```bash
cargo build --locked --release
./target/release/ssh-snap
```

Select **New connection**, enter the server details, and select **Save**. Use **Connect** to open a session. Set terminal fonts and colors in your terminal emulator.

## App Lock

App Lock encrypts connection profiles with AES-256-GCM. It derives the encryption key from your Linux login password using Argon2id. Disable App Lock before changing your login password, then enable it again with the new password.

Existing SSH Snap profiles and appearance settings load from the same configuration directory. App Lock covers saved connection profiles. OpenSSH manages authentication separately.

## Checks

```bash
cargo fmt --all --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

## License

SSH Snap source is licensed under [Apache License 2.0](LICENSE). Slint is a separately licensed dependency. Review [Slint's licensing options](https://slint.dev/legal/) before distributing a binary.
