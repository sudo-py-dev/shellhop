use anyhow::Result;
use secrecy::SecretString;
use ssh_snap::{app::AppState, models::SshProfile};

fn profile() -> SshProfile {
    SshProfile {
        id: uuid::Uuid::new_v4(),
        name: "Test server".into(),
        host: "server.example".into(),
        port: 22,
        username: "test".into(),
        identity_file: None,
    }
}

#[test]
fn lock_survives_restart_and_preserves_profiles_when_disabled() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().to_path_buf();
    let password = SecretString::new("test-only passphrase".into());
    let state = AppState::new(Some(path.clone()))?;
    let saved = profile();
    let id = saved.id;
    state.add_profile(saved)?;
    state.storage.setup_encryption(&password)?;
    state.set_lock_enabled(true)?;
    drop(state);

    let restarted = AppState::new(Some(path.clone()))?;
    assert!(restarted.get_profile_at(0).is_none());
    assert!(restarted.add_profile(profile()).is_err());
    assert!(restarted.get_profile_at(0).is_none());

    let profiles_file = path.join("profiles.json");
    let encrypted = std::fs::read(&profiles_file)?;
    assert!(serde_json::from_slice::<Vec<SshProfile>>(&encrypted).is_err());
    let wrong = SecretString::new("incorrect test passphrase".into());
    assert!(restarted.unlock_profiles(&wrong).is_err());
    assert_eq!(std::fs::read(&profiles_file)?, encrypted);
    restarted.unlock_profiles(&password)?;
    assert_eq!(
        restarted.get_profile_at(0).map(|profile| profile.id),
        Some(id)
    );
    restarted.set_lock_enabled(false)?;
    drop(restarted);
    assert_eq!(
        AppState::new(Some(path))?
            .get_profile_at(0)
            .map(|profile| profile.id),
        Some(id)
    );
    Ok(())
}

#[test]
fn invalid_settings_cannot_downgrade_a_profile_write() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = AppState::new(Some(dir.path().to_path_buf()))?;
    state.add_profile(profile())?;
    let profiles_file = dir.path().join("profiles.json");
    let original = std::fs::read(&profiles_file)?;
    std::fs::write(dir.path().join("settings.json"), b"{")?;

    assert!(state.add_profile(profile()).is_err());
    assert!(state.get_profile_at(1).is_none());
    assert_eq!(std::fs::read(profiles_file)?, original);
    Ok(())
}
