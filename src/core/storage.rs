use crate::models::{AppSettings, SshProfile};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::Result;
use argon2::{Argon2, password_hash::phc::SaltString};
use rand::TryRng;
use rand::rngs::SysRng;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use thiserror::Error;

pub(crate) type ProfileKey = SecretBox<[u8; 32]>;

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Encryption error: {0}")]
    Encryption(String),
    #[error("Decryption error: {0}")]
    Decryption(String),
    #[error("Security error: {0}")]
    Security(String),
    #[error("Lock poisoned")]
    Poisoned,
    #[error("Connection profiles need to be unlocked")]
    Locked,
}

pub struct Storage {
    pub config_dir: PathBuf,
    encryption_key: RwLock<Option<ProfileKey>>,
    _instance: File,
}

impl Storage {
    pub fn new(custom_path: Option<PathBuf>) -> Result<Self, StorageError> {
        let config_dir = match custom_path {
            Some(path) => path,
            None => {
                let folder = |name| {
                    directories::ProjectDirs::from("com", "sudopydev", name)
                        .map(|p| p.config_dir().to_path_buf())
                };
                let config_dir = folder("shellhop").unwrap_or_else(|| ".config/shellhop".into());
                if let Some(legacy) = folder("ssh-snap") {
                    move_legacy_folder(&legacy, &config_dir)?;
                }
                config_dir
            }
        };

        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&config_dir)?;

        let instance = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(config_dir.join(".instance.lock"))?;
        instance.try_lock().map_err(|error| StorageError::Security(format!(
            "Could not lock the configuration folder. Check whether Shellhop is already running: {error}"
        )))?;

        Ok(Self {
            config_dir,
            encryption_key: RwLock::new(None),
            _instance: instance,
        })
    }
}

/// Moves profiles and settings saved under the app's old name (SSH Snap) to `target`, once.
/// The old folder's instance lock is held during the move, so a running SSH Snap is never
/// moved out from under itself.
pub fn move_legacy_folder(legacy: &Path, target: &Path) -> Result<(), StorageError> {
    if target.exists() || !legacy.is_dir() {
        return Ok(());
    }
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(legacy.join(".instance.lock"))?;
    lock.try_lock().map_err(|error| {
        StorageError::Security(format!(
            "Close SSH Snap so Shellhop can move its saved connections: {error}"
        ))
    })?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(legacy, target) {
        Ok(()) => Ok(()),
        // Another Shellhop window finished the move first.
        Err(_) if target.is_dir() => Ok(()),
        Err(error) => Err(error.into()),
    }
}

impl Storage {
    fn get_salt(&self) -> Result<SaltString, StorageError> {
        let salt_path = self.config_dir.join(".salt");
        match fs::read_to_string(&salt_path) {
            Ok(salt) => {
                SaltString::from_b64(&salt).map_err(|e| StorageError::Security(e.to_string()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let salt = SaltString::generate();
                let file = Self::prepare_write(&salt_path, salt.as_bytes())?;
                match file.persist_noclobber(&salt_path) {
                    Ok(_) => Ok(salt),
                    Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                        let existing = fs::read_to_string(&salt_path)?;
                        SaltString::from_b64(&existing)
                            .map_err(|e| StorageError::Security(e.to_string()))
                    }
                    Err(e) => Err(e.error.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Derives the profile key without installing it. Argon2 is slow, so callers run this
    /// before taking any lock, then check the key and install it in one locked step.
    pub(crate) fn derive_key(&self, password: &SecretString) -> Result<ProfileKey, StorageError> {
        let salt = self.get_salt()?;
        // Derived straight into zeroize-on-drop memory, so no copy of the key stays behind.
        let mut key = ProfileKey::new(Box::new([0u8; 32]));
        Argon2::default()
            .hash_password_into(
                password.expose_secret().as_bytes(),
                salt.as_bytes(),
                key.expose_secret_mut(),
            )
            .map_err(|e| StorageError::Security(format!("KDF error: {}", e)))?;
        Ok(key)
    }

    pub(crate) fn install_key(&self, key: ProfileKey) -> Result<(), StorageError> {
        *self
            .encryption_key
            .write()
            .map_err(|_| StorageError::Poisoned)? = Some(key);
        Ok(())
    }

    pub(crate) fn clear_encryption_key(&self) -> Result<(), StorageError> {
        *self
            .encryption_key
            .write()
            .map_err(|_| StorageError::Poisoned)? = None;
        Ok(())
    }

    fn prepare_write(path: &Path, content: &[u8]) -> io::Result<tempfile::NamedTempFile> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(content)?;
        file.as_file().sync_all()?;
        Ok(file)
    }

    fn write_secure_file(path: &Path, content: &[u8]) -> Result<(), StorageError> {
        Self::prepare_write(path, content)?
            .persist(path)
            .map_err(|e| e.error)?;
        Ok(())
    }

    pub fn save_profiles(&self, profiles: &[SshProfile]) -> Result<(), StorageError> {
        self.write_profiles(profiles, self.load_settings()?.lock_enabled)
    }

    pub(crate) fn write_profiles(
        &self,
        profiles: &[SshProfile],
        encrypted: bool,
    ) -> Result<(), StorageError> {
        let path = self.config_dir.join("profiles.json");
        let json = serde_json::to_string_pretty(profiles)?;

        if encrypted {
            let key_opt = self
                .encryption_key
                .read()
                .map_err(|_| StorageError::Poisoned)?;
            if let Some(key) = key_opt.as_ref() {
                let cipher = {
                    let k: &[u8; 32] = key.expose_secret();
                    Aes256Gcm::new_from_slice(k)
                        .map_err(|e| StorageError::Encryption(e.to_string()))?
                };
                let mut nonce_bytes = [0u8; 12];
                SysRng
                    .try_fill_bytes(&mut nonce_bytes)
                    .map_err(|e| StorageError::Encryption(e.to_string()))?;
                let nonce = Nonce::from(nonce_bytes);

                let ciphertext = cipher
                    .encrypt(&nonce, json.as_bytes())
                    .map_err(|e| StorageError::Encryption(e.to_string()))?;

                let mut combined = nonce_bytes.to_vec();
                combined.extend_from_slice(&ciphertext);
                return Self::write_secure_file(&path, &combined);
            }
            return Err(StorageError::Locked);
        }

        Self::write_secure_file(&path, json.as_bytes())
    }

    pub fn load_profiles(&self) -> Result<Vec<SshProfile>, StorageError> {
        let key = self
            .encryption_key
            .read()
            .map_err(|_| StorageError::Poisoned)?;
        self.read_profiles(key.as_ref())
    }

    /// Reads profiles with `key` instead of the installed key, so a candidate key can be
    /// checked before any writer can use it.
    pub(crate) fn read_profiles(
        &self,
        key: Option<&ProfileKey>,
    ) -> Result<Vec<SshProfile>, StorageError> {
        let path = self.config_dir.join("profiles.json");
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };

        // Attempt plain JSON first
        if let Ok(p) = serde_json::from_slice::<Vec<SshProfile>>(&data) {
            return Ok(p);
        }

        if let Some(key) = key {
            if data.len() < 12 {
                return Err(StorageError::Decryption(
                    "Encrypted data too short".to_string(),
                ));
            }
            let (nonce_bytes, ciphertext) = data.split_at(12);
            let nonce = Nonce::try_from(nonce_bytes)
                .map_err(|e| StorageError::Decryption(e.to_string()))?;
            let cipher = {
                let k: &[u8; 32] = key.expose_secret();
                Aes256Gcm::new_from_slice(k).map_err(|e| StorageError::Decryption(e.to_string()))?
            };

            let decrypted = cipher
                .decrypt(&nonce, ciphertext)
                .map_err(|e| StorageError::Decryption(format!("Decryption failure: {}", e)))?;

            let profiles = serde_json::from_slice(&decrypted)?;
            Ok(profiles)
        } else {
            Err(StorageError::Locked)
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), StorageError> {
        let path = self.config_dir.join("settings.json");
        let json = serde_json::to_string_pretty(settings)?;
        Self::write_secure_file(&path, json.as_bytes())
    }

    pub fn load_settings(&self) -> Result<AppSettings, StorageError> {
        let path = self.config_dir.join("settings.json");
        match fs::read_to_string(path) {
            Ok(json) => Ok(serde_json::from_str(&json)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AppSettings::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn verify_system_password(&self, user: &str, password: &SecretString) -> bool {
        super::pam::verify(user, password.expose_secret())
    }
}
