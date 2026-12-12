//! Fetches, stages, and verifies official Shellhop Debian packages.
//! Adapted from the Fast Workflows updater.

use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::TempDir;
use ureq::{Agent, Body, http::Response};
use url::Url;

type Result<T> = std::result::Result<T, Error>;

const REPOSITORY: &str = "sudo-py-dev/shellhop";
const LATEST: &str = "https://api.github.com/repos/sudo-py-dev/shellhop/releases/latest";
const KEY: &str = include_str!("../packaging/release-key.pub");
const MAX_INSTALLER: u64 = 64 * 1024 * 1024;
const STAGE_PREFIX: &str = "pending-";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Network,
    Release,
    Integrity,
    Storage,
    Installer,
}

#[derive(Clone, Copy)]
pub enum Installer {
    Deb,
}

impl Installer {
    /// Debian package installs only. Flatpak, Snap and AppImage builds update through
    /// their own channels, so they never see an update offer.
    pub fn detect() -> Option<Self> {
        if Path::new("/.flatpak-info").exists()
            || std::env::var_os("SNAP").is_some()
            || std::env::var_os("APPIMAGE").is_some()
        {
            return None;
        }
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") if Path::new("/usr/bin/dpkg").is_file() => Some(Self::Deb),
            _ => None,
        }
    }

    fn filename(self, version: &Version) -> String {
        match self {
            Self::Deb => format!("shellhop_{version}_amd64.deb"),
        }
    }
}

pub fn cache_root() -> Option<PathBuf> {
    let home = || {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home().map(|path| path.join(".cache")))?;
    Some(base.join("shellhop/updates"))
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    filename: String,
    size: u64,
}

impl Release {
    fn url(&self, filename: &str) -> String {
        format!(
            "https://github.com/{REPOSITORY}/releases/download/v{}/{filename}",
            self.version
        )
    }
}

#[derive(Deserialize)]
struct ReleaseMetadata {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
}

fn newer_release(data: &[u8], current: &Version, installer: Installer) -> Result<Option<Release>> {
    let latest: ReleaseMetadata = serde_json::from_slice(data).map_err(|_| Error::Release)?;
    if latest.draft || latest.prerelease {
        return Ok(None);
    }
    let tag = latest.tag_name.strip_prefix('v').ok_or(Error::Release)?;
    let version = Version::parse(tag).map_err(|_| Error::Release)?;
    if !version.pre.is_empty() || !version.build.is_empty() || version <= *current {
        return Ok(None);
    }
    let filename = installer.filename(&version);
    let size = |name: &str, limit| {
        let mut assets = latest.assets.iter().filter(|asset| asset.name == name);
        let size = assets.next().ok_or(Error::Release)?.size;
        if assets.next().is_some() || size == 0 || size > limit {
            return Err(Error::Release);
        }
        Ok(size)
    };
    let installer_size = size(&filename, MAX_INSTALLER)?;
    size(&format!("{filename}.minisig"), 4096)?;
    size("SHA256SUMS", 16 * 1024)?;
    Ok(Some(Release {
        version,
        filename,
        size: installer_size,
    }))
}

/// Lowercase hex of a digest. sha2 0.11 digests no longer implement `LowerHex`.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn client() -> Agent {
    Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(Duration::from_secs(90)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .build()
        .into()
}

fn trusted_url(url: &Url, download: bool) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && match url.host_str() {
            Some("api.github.com") => !download,
            Some(
                "github.com"
                | "release-assets.githubusercontent.com"
                | "objects.githubusercontent.com",
            ) => download,
            _ => false,
        }
}

fn request(agent: &Agent, address: &str, download: bool) -> Result<Response<Body>> {
    let mut url = Url::parse(address).map_err(|_| Error::Network)?;
    for _ in 0..3 {
        if !trusted_url(&url, download) {
            return Err(Error::Network);
        }
        let response = agent
            .get(url.as_str())
            .header(
                "User-Agent",
                concat!("shellhop/", env!("CARGO_PKG_VERSION")),
            )
            .header(
                "Accept",
                if download {
                    "application/octet-stream"
                } else {
                    "application/vnd.github+json"
                },
            )
            .call()
            .map_err(|_| Error::Network)?;
        if response.status().as_u16() == 200 {
            return Ok(response);
        }
        if !download || !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Err(Error::Network);
        }
        let location = response.headers().get("location").ok_or(Error::Network)?;
        url = url
            .join(location.to_str().map_err(|_| Error::Network)?)
            .map_err(|_| Error::Network)?;
    }
    Err(Error::Network)
}

pub fn check(installer: Installer) -> Result<Option<Release>> {
    let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|_| Error::Release)?;
    latest_release(&current, installer)
}

fn latest_release(current: &Version, installer: Installer) -> Result<Option<Release>> {
    let data = request(&client(), LATEST, false)?
        .body_mut()
        .with_config()
        .limit(256 * 1024)
        .read_to_vec()
        .map_err(|_| Error::Network)?;
    newer_release(&data, current, installer)
}

fn checksum(sums: &str, filename: &str) -> Result<String> {
    let mut matching = sums.lines().filter_map(|line| {
        let (hash, name) = line.split_once("  ")?;
        (name == filename).then_some(hash)
    });
    let hash = matching.next().ok_or(Error::Integrity)?;
    if matching.next().is_some() || hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(Error::Integrity);
    }
    Ok(hash.to_ascii_lowercase())
}

struct Proof {
    signature: Signature,
    key: PublicKey,
    checksum: String,
}

impl Proof {
    fn new(release: &Release, key: &str, signature: &str, sums: &str) -> Result<Self> {
        let key = PublicKey::decode(key).map_err(|_| Error::Integrity)?;
        let signature = Signature::decode(signature).map_err(|_| Error::Integrity)?;
        let expected_comment = format!("shellhop {} {}", release.version, release.filename);
        if signature.trusted_comment() != expected_comment {
            return Err(Error::Integrity);
        }
        Ok(Self {
            signature,
            key,
            checksum: checksum(sums, &release.filename)?,
        })
    }

    fn verify(&self, mut source: impl Read, mut dest: impl Write, size: u64) -> Result<()> {
        let mut verifier = self
            .key
            .verify_stream(&self.signature)
            .map_err(|_| Error::Integrity)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        let mut remaining = size;
        loop {
            let count = source.read(&mut buffer).map_err(|_| Error::Network)?;
            if count == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(count as u64)
                .ok_or(Error::Integrity)?;
            let chunk = &buffer[..count];
            verifier.update(chunk);
            hash.update(chunk);
            dest.write_all(chunk).map_err(|_| Error::Storage)?;
        }
        if remaining != 0 || hex(&hash.finalize()) != self.checksum {
            return Err(Error::Integrity);
        }
        // Finalization authenticates the file and the trusted version/filename comment.
        verifier.finalize().map_err(|_| Error::Integrity)
    }
}

pub struct Staged {
    directory: TempDir,
    path: PathBuf,
    proof: Proof,
    size: u64,
}

impl Staged {
    /// The OS owns the installation and any privileges it requests.
    pub fn open(self) -> Result<()> {
        if !fs::symlink_metadata(&self.path).is_ok_and(|meta| meta.file_type().is_file()) {
            return Err(Error::Storage);
        }
        let mut installer = OpenOptions::new()
            .read(true)
            .open(&self.path)
            .map_err(|_| Error::Storage)?;
        self.proof
            .verify(&mut installer, io::sink(), self.size)
            .map_err(|error| {
                if error == Error::Network {
                    Error::Storage
                } else {
                    error
                }
            })?;
        // The desktop's package installer asks for the privileges it needs.
        let mut opener = std::process::Command::new("xdg-open")
            .arg(&self.path)
            .spawn()
            .map_err(|_| Error::Installer)?;
        std::thread::spawn(move || {
            let _ = opener.wait();
        });
        // A detached installer may still be reading the file after the app exits.
        let _ = self.directory.keep();
        Ok(())
    }
}

pub fn prepare(root: &Path, release: &Release) -> Result<Staged> {
    let agent = client();
    let read = |name: &str, limit| {
        request(&agent, &release.url(name), true)?
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_string()
            .map_err(|_| Error::Network)
    };
    let signature = read(&format!("{}.minisig", release.filename), 4096)?;
    let sums = read("SHA256SUMS", 16 * 1024)?;
    let proof = Proof::new(release, KEY, &signature, &sums)?;
    let mut cache = fs::DirBuilder::new();
    cache.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        cache.mode(0o700);
    }
    cache.create(root).map_err(|_| Error::Storage)?;
    let root = protected_cache(root)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(STAGE_PREFIX);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        builder.permissions(fs::Permissions::from_mode(0o700));
        options.mode(0o600);
    }
    let directory = builder.tempdir_in(root).map_err(|_| Error::Storage)?;
    let path = directory.path().join(&release.filename);
    let mut file = options.open(&path).map_err(|_| Error::Storage)?;
    let mut response = request(&agent, &release.url(&release.filename), true)?;
    proof.verify(response.body_mut().as_reader(), &mut file, release.size)?;
    file.sync_all().map_err(|_| Error::Storage)?;
    Ok(Staged {
        directory,
        path,
        proof,
        size: release.size,
    })
}

fn protected_cache(root: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(root).map_err(|_| Error::Storage)?;
    if !metadata.file_type().is_dir() {
        return Err(Error::Storage);
    }
    {
        use std::os::unix::fs::MetadataExt;

        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            return Err(Error::Storage);
        }
        let path = root.canonicalize().map_err(|_| Error::Storage)?;
        // Writable ancestors can replace a private directory. A trusted sticky
        // directory, such as the OS temp folder, protects its owned children.
        for ancestor in path.ancestors().skip(1) {
            let meta = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
            if !meta.is_dir()
                || (meta.uid() != 0 && meta.uid() != uid)
                || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
            {
                return Err(Error::Storage);
            }
        }
        Ok(path)
    }
}

/// Only the updater's own old staging directories are eligible for cleanup.
pub fn clean_cache(root: &Path) {
    let Ok(root) = protected_cache(root) else {
        return;
    };
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGE_PREFIX)
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|time| time.elapsed().ok())
                .is_some_and(|age| age > Duration::from_hours(24 * 7))
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chooses_only_new_stable_releases_with_complete_platform_assets() {
        let current = Version::new(2, 0, 0);
        for installer in [Installer::Deb] {
            let name = installer.filename(&Version::new(2, 1, 0));
            let mut release = json!({
                "tag_name": "v2.1.0",
                "draft": false,
                "prerelease": false,
                "assets": [
                    {"name": name, "size": 42, "browser_download_url": "https://example.invalid"},
                    {"name": format!("{name}.minisig"), "size": 400},
                    {"name": "SHA256SUMS", "size": 700}
                ]
            });
            let parse = |data: &serde_json::Value| {
                newer_release(data.to_string().as_bytes(), &current, installer)
            };
            let update = parse(&release).unwrap().unwrap();
            assert_eq!(update.filename, name);
            assert_eq!(update.size, 42);
            assert_eq!(
                update.url(&name),
                format!("https://github.com/{REPOSITORY}/releases/download/v2.1.0/{name}")
            );
            for tag in ["v1.9.0", "v2.0.0", "v2.1.0-rc.1", "v2.1.0+other"] {
                release["tag_name"] = json!(tag);
                assert!(parse(&release).unwrap().is_none());
            }
            release["tag_name"] = json!("v2.1.0");
            release["prerelease"] = json!(true);
            assert!(parse(&release).unwrap().is_none());
            release["prerelease"] = json!(false);
            release["assets"][0]["size"] = json!(MAX_INSTALLER + 1);
            assert!(matches!(parse(&release), Err(Error::Release)));
            release["assets"][0]["size"] = json!(42);
            release["assets"].as_array_mut().unwrap().pop();
            assert!(matches!(parse(&release), Err(Error::Release)));
        }
    }

    #[test]
    fn permits_only_expected_https_destinations() {
        assert!(trusted_url(&Url::parse(LATEST).unwrap(), false));
        assert!(trusted_url(
            &Url::parse("https://release-assets.githubusercontent.com/path").unwrap(),
            true
        ));
        for url in [
            "http://github.com/path",
            "https://github.com.example.org/path",
            "https://github.com:444/path",
            "https://account@github.com/path",
            "https://api.github.com/path",
        ] {
            assert!(!trusted_url(&Url::parse(url).unwrap(), true), "{url}");
        }
        assert!(!trusted_url(
            &Url::parse("https://github.com/path").unwrap(),
            false
        ));
    }

    #[test]
    fn verifies_installer_bytes_checksum_and_signed_version() {
        // Synthetic installer signed by a disposable fixture key.
        let key = "untrusted comment: updater test key\nRWRmaXh0dXJlISpKvbS3JuFElbZ7oMEKAv6udz7OAk3MX9XxdTNSJna/";
        let signature = concat!(
            "untrusted comment: updater test signature\n",
            "RURmaXh0dXJlISHvp/sTWj20ZddgZ17Tc6fCd/R68YraKJBBVtWa307J0+ohW6/JZOo1iuFWbDn1aoyOWBMbTjgGz8Q/SPhLuAg=\n",
            "trusted comment: shellhop 9.8.7 shellhop_9.8.7_amd64.deb\n",
            "Z9jv/ExrDknYZQh6AlETq5/koo/Vvx1d5Sb3FWTofZ7hKV3nrkuyfsO/3e5Wnz65siE4um6yJvqMMpfYC2JcAg=="
        );
        let payload = b"Shellhop updater test fixture\n";
        let version = Version::new(9, 8, 7);
        let mut release = Release {
            filename: Installer::Deb.filename(&version),
            version,
            size: payload.len() as u64,
        };
        let sums = format!("{}  {}\n", hex(&Sha256::digest(payload)), release.filename);
        let proof = Proof::new(&release, key, signature, &sums).unwrap();
        let mut output = Vec::new();
        proof
            .verify(payload.as_slice(), &mut output, release.size)
            .unwrap();
        assert_eq!(output, payload);
        assert_eq!(
            proof.verify(&payload[..2], io::sink(), release.size),
            Err(Error::Integrity)
        );
        assert_eq!(
            proof.verify(payload.as_slice(), io::sink(), release.size - 1),
            Err(Error::Integrity)
        );
        let bad_checksum = format!("{}  {}\n", "0".repeat(64), release.filename);
        let wrong_hash = Proof::new(&release, key, signature, &bad_checksum).unwrap();
        assert_eq!(
            wrong_hash.verify(payload.as_slice(), io::sink(), release.size),
            Err(Error::Integrity)
        );
        assert!(matches!(
            Proof::new(&release, KEY, signature, &sums).and_then(|proof| proof.verify(
                payload.as_slice(),
                io::sink(),
                release.size
            )),
            Err(Error::Integrity)
        ));
        release.version = Version::new(9, 8, 8);
        assert!(matches!(
            Proof::new(&release, key, signature, &sums),
            Err(Error::Integrity)
        ));
        let forged_comment = signature.replace("9.8.7 ", "9.8.8 ");
        let forged = Proof::new(&release, key, &forged_comment, &sums).unwrap();
        assert_eq!(
            forged.verify(payload.as_slice(), io::sink(), release.size),
            Err(Error::Integrity)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_shared_or_linked_update_cache() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().unwrap();
        let shared = root.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(protected_cache(&shared), Err(Error::Storage));
        let link = root.path().join("linked");
        symlink(root.path(), &link).unwrap();
        assert_eq!(protected_cache(&link), Err(Error::Storage));
    }

    #[test]
    #[ignore = "downloads the latest published Debian package from GitHub without opening it"]
    fn live_release_can_be_staged_and_verified() {
        let release = latest_release(&Version::new(0, 0, 0), Installer::Deb)
            .unwrap()
            .expect("a published release");
        let builder = tempfile::Builder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::PermissionsExt;

            let mut builder = builder;
            builder.permissions(fs::Permissions::from_mode(0o700));
            builder
        };
        let root = builder.tempdir().unwrap();
        let staged = prepare(&root.path().join("updates"), &release).unwrap();
        assert_eq!(staged.path.metadata().unwrap().len(), release.size);
    }
}
