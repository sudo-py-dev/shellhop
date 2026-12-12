//! Coordinates update checks, downloads, and installer consent with the UI.
//! Adapted from Fast Workflows.

use crate::{MainWindow, UpdateIssue, UpdatePhase};
use shellhop::updater::{self, Error, Installer, Release, Staged};
use slint::ComponentHandle;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Files {
    release: Option<Release>,
    staged: Option<Staged>,
}

/// Runs `job` on a named worker thread, then `done` with its result on the UI thread.
fn background<T: Send + 'static>(
    ui: &MainWindow,
    name: &str,
    job: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(MainWindow, T) + Send + 'static,
) -> std::io::Result<()> {
    let weak = ui.as_weak();
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let value = job();
            let _ = weak.upgrade_in_event_loop(move |ui| done(ui, value));
        })
        .map(drop)
}

fn fail(ui: &MainWindow, error: Error) {
    ui.set_update_pending(false);
    ui.set_update_issue(match error {
        Error::Network => UpdateIssue::Network,
        Error::Release => UpdateIssue::Release,
        Error::Integrity => UpdateIssue::Integrity,
        Error::Storage => UpdateIssue::Storage,
        Error::Installer => UpdateIssue::Installer,
    });
    ui.set_update_phase(UpdatePhase::Failed);
}

pub(crate) fn connect(ui: &MainWindow) {
    let Some((installer, root)) = Installer::detect().zip(updater::cache_root()) else {
        return;
    };
    let files = Arc::new(Mutex::new(Files::default()));
    ui.set_update_supported(true);

    let weak = ui.as_weak();
    let cache = root.clone();
    let state = files.clone();
    ui.on_check_update(move |automatic| {
        let Some(ui) = weak.upgrade() else { return };
        if automatic && !ui.get_auto_updates() {
            return;
        }
        if !automatic {
            ui.set_update_pending(false);
        }
        // One check, download or handoff at a time: a second request while one runs
        // only shows the panel.
        match ui.get_update_phase() {
            UpdatePhase::Checking
            | UpdatePhase::Available
            | UpdatePhase::Downloading
            | UpdatePhase::Ready
            | UpdatePhase::Opening => return,
            UpdatePhase::Opened if automatic => return,
            _ => {}
        }
        ui.set_update_issue(UpdateIssue::None);
        ui.set_update_version("".into());
        ui.set_update_pending(automatic);
        ui.set_update_phase(UpdatePhase::Checking);
        let cache = cache.clone();
        let state = state.clone();
        let started = background(
            &ui,
            "update-check",
            move || {
                updater::clean_cache(&cache);
                let Some(release) = updater::check(installer)? else {
                    return Ok(None);
                };
                let staged = automatic
                    .then(|| updater::prepare(&cache, &release))
                    .transpose()?;
                Ok(Some((release, staged)))
            },
            move |ui, result| match result {
                Ok(Some((release, staged))) => {
                    let Ok(mut files) = state.lock() else {
                        fail(&ui, Error::Storage);
                        return;
                    };
                    // Respect a preference change while an automatic download was running.
                    files.staged = staged.filter(|_| ui.get_auto_updates());
                    let ready = files.staged.is_some();
                    ui.set_update_version(release.version.to_string().into());
                    files.release = Some(release);
                    ui.set_update_phase(if ready {
                        UpdatePhase::Ready
                    } else {
                        UpdatePhase::Available
                    });
                    if !ready {
                        ui.set_update_pending(false);
                    }
                }
                Ok(None) => {
                    ui.set_update_pending(false);
                    ui.set_update_phase(UpdatePhase::Current);
                }
                Err(error) => fail(&ui, error),
            },
        );
        if started.is_err() {
            fail(&ui, Error::Network);
        }
    });

    let weak = ui.as_weak();
    let state = files.clone();
    ui.on_download_update(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_update_phase() != UpdatePhase::Available {
            return;
        }
        let Some(release) = state.lock().ok().and_then(|files| files.release.clone()) else {
            fail(&ui, Error::Release);
            return;
        };
        ui.set_update_phase(UpdatePhase::Downloading);
        let root = root.clone();
        let state = state.clone();
        let started = background(
            &ui,
            "update-download",
            move || updater::prepare(&root, &release),
            move |ui, result| match result {
                Ok(staged) => {
                    let Ok(mut files) = state.lock() else {
                        fail(&ui, Error::Storage);
                        return;
                    };
                    files.staged = Some(staged);
                    ui.set_update_phase(UpdatePhase::Ready);
                }
                Err(error) => fail(&ui, error),
            },
        );
        if started.is_err() {
            fail(&ui, Error::Network);
        }
    });

    let weak = ui.as_weak();
    ui.on_open_update(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_update_phase() != UpdatePhase::Ready {
            return;
        }
        let Some(staged) = files.lock().ok().and_then(|mut files| files.staged.take()) else {
            fail(&ui, Error::Storage);
            return;
        };
        ui.set_update_pending(false);
        ui.set_update_phase(UpdatePhase::Opening);
        let started = background(
            &ui,
            "update-installer",
            move || staged.open(),
            |ui, result| match result {
                Ok(()) => ui.set_update_phase(UpdatePhase::Opened),
                Err(error) => fail(&ui, error),
            },
        );
        if started.is_err() {
            fail(&ui, Error::Installer);
        }
    });
}
