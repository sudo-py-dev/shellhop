use shellhop::core::storage::Storage;

#[test]
fn only_one_writer_can_open_a_configuration_directory() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().to_path_buf();
    let first = Storage::new(Some(path.clone()))?;
    assert!(Storage::new(Some(path.clone())).is_err());
    drop(first);
    Storage::new(Some(path))?;
    Ok(())
}

#[test]
fn saved_data_moves_from_the_old_name_once_and_never_while_ssh_snap_runs() -> anyhow::Result<()> {
    use shellhop::core::storage::move_legacy_folder;
    let root = tempfile::tempdir()?;
    let legacy = root.path().join("ssh-snap");
    let target = root.path().join("shellhop");
    std::fs::create_dir(&legacy)?;
    std::fs::write(legacy.join("profiles.json"), b"[]")?;

    // A running SSH Snap holds its instance lock: nothing moves.
    let running = Storage::new(Some(legacy.clone()))?;
    assert!(move_legacy_folder(&legacy, &target).is_err());
    assert!(legacy.join("profiles.json").exists() && !target.exists());
    drop(running);

    move_legacy_folder(&legacy, &target)?;
    assert!(!legacy.exists());
    assert_eq!(std::fs::read(target.join("profiles.json"))?, b"[]");

    // Once Shellhop has its own folder, an old one that reappears is left alone.
    std::fs::create_dir(&legacy)?;
    std::fs::write(legacy.join("profiles.json"), b"old")?;
    move_legacy_folder(&legacy, &target)?;
    assert_eq!(std::fs::read(target.join("profiles.json"))?, b"[]");
    assert!(legacy.join("profiles.json").exists());
    Ok(())
}
