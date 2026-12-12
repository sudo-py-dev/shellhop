use anyhow::Result;
use secrecy::SecretString;
use shellhop::{app::AppState, models::SshProfile};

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
    let password = SecretString::from("test-only passphrase");
    let state = AppState::new(Some(path.clone()))?;
    let saved = profile();
    let id = saved.id;
    state.add_profile(saved)?;
    state.enable_lock(&password)?;
    drop(state);

    let restarted = AppState::new(Some(path.clone()))?;
    assert!(restarted.get_profile_at(0).is_none());
    assert!(restarted.add_profile(profile()).is_err());
    assert!(restarted.get_profile_at(0).is_none());

    let profiles_file = path.join("profiles.json");
    let encrypted = std::fs::read(&profiles_file)?;
    assert!(serde_json::from_slice::<Vec<SshProfile>>(&encrypted).is_err());
    let wrong = SecretString::from("incorrect test passphrase");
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

#[test]
fn wrong_password_never_reaches_a_concurrent_save() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().to_path_buf();
    let password = SecretString::from("test-only passphrase");
    let state = AppState::new(Some(path.clone()))?;
    state.add_profile(profile())?;
    state.enable_lock(&password)?;
    drop(state);

    let state = std::sync::Arc::new(AppState::new(Some(path))?);
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (state, done) = (state.clone(), done.clone());
        std::thread::spawn(move || {
            let mut saved = 0;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                // While locked, every save must fail. A save that succeeds used a key
                // from an unverified password.
                saved += usize::from(state.add_profile(profile()).is_ok());
            }
            saved
        })
    };
    let wrong = SecretString::from("incorrect test passphrase");
    for _ in 0..4 {
        assert!(state.unlock_profiles(&wrong).is_err());
    }
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(writer.join().unwrap(), 0);

    state.unlock_profiles(&password)?;
    assert!(state.get_profile_at(0).is_some());
    assert!(state.get_profile_at(1).is_none());
    Ok(())
}

#[test]
fn profiles_locked_by_release_1_0_still_unlock() -> Result<()> {
    // Written by the app before the argon2 0.6, aes-gcm 0.11 and rand 0.10 upgrade.
    // A change to the key derivation or file format would lock users out of their data.
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/locked-1.0");
    let dir = tempfile::tempdir()?;
    for name in [".salt", "settings.json", "profiles.json"] {
        std::fs::copy(fixture.join(name), dir.path().join(name))?;
    }
    let state = AppState::new(Some(dir.path().to_path_buf()))?;
    assert!(state.get_profile_at(0).is_none());
    let wrong = SecretString::from("incorrect test passphrase");
    assert!(state.unlock_profiles(&wrong).is_err());
    state.unlock_profiles(&SecretString::from("fixture passphrase, not a secret"))?;
    let profile = state.get_profile_at(0).expect("the fixture profile");
    assert_eq!(
        profile.id.to_string(),
        "6f1c2b9e-1d2a-4b4e-9a0b-7b9d7b1d2c3e"
    );
    assert_eq!(
        (profile.host.as_str(), profile.port),
        ("fixture.example", 2222)
    );
    Ok(())
}
