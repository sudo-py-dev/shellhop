use crate::models::{AppSettings, SshProfile};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::Result;
use argon2::{Argon2, password_hash::SaltString};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, Secret, SecretString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use thiserror::Error;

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
    encryption_key: RwLock<Option<Secret<[u8; 32]>>>,
    _instance: File,
}

impl Storage {
    pub fn new(custom_path: Option<PathBuf>) -> Result<Self, StorageError> {
        let config_dir = custom_path.unwrap_or_else(|| {
            directories::ProjectDirs::from("com", "sudopydev", "ssh-snap")
                .map(|p| p.config_dir().to_path_buf())
                .unwrap_or_else(|| PathBuf::from(".config/ssh-snap"))
        });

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
            "Could not lock the configuration folder. Check whether SSH Snap is already running: {error}"
        )))?;

        Ok(Self {
            config_dir,
            encryption_key: RwLock::new(None),
            _instance: instance,
        })
    }

    fn get_salt(&self) -> Result<SaltString, StorageError> {
        let salt_path = self.config_dir.join(".salt");
        match fs::read_to_string(&salt_path) {
            Ok(salt) => {
                SaltString::from_b64(&salt).map_err(|e| StorageError::Security(e.to_string()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let salt = SaltString::generate(&mut OsRng);
                let file = Self::prepare_write(&salt_path, salt.as_str().as_bytes())?;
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

    pub fn setup_encryption(&self, password: &SecretString) -> Result<(), StorageError> {
        let salt = self.get_salt()?;
        let argon2 = Argon2::default();
        let mut key_bytes = [0u8; 32];
        argon2
            .hash_password_into(
                password.expose_secret().as_bytes(),
                salt.as_str().as_bytes(),
                &mut key_bytes,
            )
            .map_err(|e| StorageError::Security(format!("KDF error: {}", e)))?;

        let mut k_lock = self
            .encryption_key
            .write()
            .map_err(|_| StorageError::Poisoned)?;
        *k_lock = Some(Secret::new(key_bytes));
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
                OsRng.fill_bytes(&mut nonce_bytes);
                let nonce = Nonce::from_slice(&nonce_bytes);

                let ciphertext = cipher
                    .encrypt(nonce, json.as_bytes())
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

        // Attempt decryption
        let key_opt = self
            .encryption_key
            .read()
            .map_err(|_| StorageError::Poisoned)?;
        if let Some(key) = key_opt.as_ref() {
            if data.len() < 12 {
                return Err(StorageError::Decryption(
                    "Encrypted data too short".to_string(),
                ));
            }
            let (nonce_bytes, ciphertext) = data.split_at(12);
            let nonce = Nonce::from_slice(nonce_bytes);
            let cipher = {
                let k: &[u8; 32] = key.expose_secret();
                Aes256Gcm::new_from_slice(k).map_err(|e| StorageError::Decryption(e.to_string()))?
            };

            let decrypted = cipher
                .decrypt(nonce, ciphertext)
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
        use pam_client::{Context, Flag, conv_mock::Conversation};

        let conversation = Conversation::with_credentials(user, password.expose_secret());
        let Ok(mut auth) = Context::new("login", Some(user), conversation) else {
            return false;
        };
        auth.authenticate(Flag::DISALLOW_NULL_AUTHTOK)
            .and_then(|()| auth.acct_mgmt(Flag::NONE))
            .is_ok()
    }
}
