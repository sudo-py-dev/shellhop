use ssh_snap::core::storage::Storage;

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
