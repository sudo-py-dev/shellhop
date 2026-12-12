use crate::core::ssh::SshSession;
use crate::core::storage::{Storage, StorageError};
use crate::models::{AppSettings, SshProfile};
use anyhow::{Context, Result};
use std::path::PathBuf;
use std::sync::RwLock;

pub struct AppData {
    pub profiles: Vec<SshProfile>,
    pub settings: AppSettings,
}

pub struct AppState {
    pub data: RwLock<AppData>,
    pub storage: Storage,
}

impl AppState {
    pub fn new(custom_path: Option<PathBuf>) -> Result<Self> {
        let storage = Storage::new(custom_path).context("Failed to initialize storage")?;

        let mut settings = storage.load_settings().context("Failed to load settings")?;
        let profiles = if settings.lock_enabled {
            Vec::new()
        } else {
            match storage.load_profiles() {
                Ok(profiles) => profiles,
                Err(StorageError::Locked) => {
                    // Older releases could leave encrypted profiles after disabling App Lock.
                    settings.lock_enabled = true;
                    Vec::new()
                }
                Err(error) => return Err(error).context("Failed to load profiles"),
            }
        };

        let data = RwLock::new(AppData { profiles, settings });

        Ok(Self { data, storage })
    }

    pub fn update_preferences(&self, update: impl FnOnce(&mut AppSettings)) -> Result<()> {
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
        let mut settings = data.settings.clone();
        update(&mut settings);
        self.storage
            .save_settings(&settings)
            .context("Failed to persist settings")?;
        data.settings = settings;
        Ok(())
    }

    pub fn add_profile(&self, profile: SshProfile) -> Result<()> {
        Self::validate_profile(&profile)?;
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
        if data.profiles.iter().any(|p| p.id == profile.id) {
            anyhow::bail!("Profile already exists");
        }
        let mut profiles = data.profiles.clone();
        profiles.push(profile);
        self.storage.save_profiles(&profiles)?;
        data.profiles = profiles;
        Ok(())
    }

    pub fn update_profile(&self, profile: SshProfile) -> Result<()> {
        Self::validate_profile(&profile)?;
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
        let mut profiles = data.profiles.clone();
        let existing = profiles
            .iter_mut()
            .find(|p| p.id == profile.id)
            .context("Profile not found")?;
        *existing = profile;
        self.storage.save_profiles(&profiles)?;
        data.profiles = profiles;
        Ok(())
    }

    pub fn delete_profile(&self, id: &uuid::Uuid) -> Result<()> {
        {
            let mut data = self
                .data
                .write()
                .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
            let mut profiles = data.profiles.clone();
            profiles.retain(|p| p.id != *id);
            self.storage.save_profiles(&profiles)?;
            data.profiles = profiles;
        }
        Ok(())
    }

    fn validate_profile(profile: &SshProfile) -> Result<()> {
        anyhow::ensure!(!profile.name.trim().is_empty(), "Enter a connection name");
        SshSession::new(profile).get_arguments()?;
        Ok(())
    }

    /// Turns App Lock on with a key from `password`. The key is installed, used and, on
    /// failure, removed while holding the data lock, so no other writer sees a half state.
    pub fn enable_lock(&self, password: &secrecy::SecretString) -> Result<()> {
        let key = self.storage.derive_key(password)?;
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
        self.storage.install_key(key)?;
        let result = self.apply_lock(&mut data, true);
        if result.is_err() && !data.settings.lock_enabled {
            self.storage.clear_encryption_key()?;
        }
        result
    }

    pub fn set_lock_enabled(&self, enabled: bool) -> Result<()> {
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
        self.apply_lock(&mut data, enabled)
    }

    fn apply_lock(&self, data: &mut AppData, enabled: bool) -> Result<()> {
        let mut settings = data.settings.clone();
        settings.lock_enabled = enabled;

        if enabled {
            self.storage.save_settings(&settings)?;
            if let Err(error) = self.storage.write_profiles(&data.profiles, true) {
                self.storage
                    .save_settings(&data.settings)
                    .context("Failed to restore settings after encryption failed")?;
                return Err(error.into());
            }
        } else {
            self.storage.write_profiles(&data.profiles, false)?;
            if let Err(error) = self.storage.save_settings(&settings) {
                self.storage
                    .write_profiles(&data.profiles, true)
                    .context("Failed to restore profile encryption after saving settings failed")?;
                return Err(error.into());
            }
        }

        data.settings = settings;
        if !enabled {
            self.storage.clear_encryption_key()?;
        }
        Ok(())
    }

    /// Unlocks saved profiles. A wrong key is rejected before it is installed, so a
    /// concurrent save can never encrypt profiles with it.
    pub fn unlock_profiles(&self, password: &secrecy::SecretString) -> Result<()> {
        let key = self.storage.derive_key(password)?;
        let mut data = self
            .data
            .write()
            .map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
        let profiles = self.storage.read_profiles(Some(&key))?;
        self.storage.install_key(key)?;
        let saved = self
            .storage
            .write_profiles(&profiles, true)
            .and_then(|()| self.storage.save_settings(&data.settings));
        if let Err(error) = saved {
            self.storage.clear_encryption_key()?;
            return Err(error.into());
        }
        data.profiles = profiles;
        Ok(())
    }

    pub fn get_profile_at(&self, index: usize) -> Option<SshProfile> {
        self.data.read().ok()?.profiles.get(index).cloned()
    }
}
