use anyhow::{Context, Result};
use secrecy::SecretString;
use shellhop::app::AppState;
use shellhop::core::ssh::{SshError, SshSession, spawn_ssh_in_terminal};
use shellhop::i18n;
use shellhop::models::SshProfile;
use slint::{ComponentHandle, ModelRc, VecModel, language::ColorScheme};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

slint::include_modules!();

mod update_flow;

fn main() -> Result<()> {
    if let Err(error) = init_logging() {
        eprintln!("Could not initialize logging: {error}");
    }

    let state = Arc::new(AppState::new(None)?);
    let ui = MainWindow::new()?;
    ui.on_close_window(|| {
        if let Err(error) = slint::quit_event_loop() {
            log::warn!("Could not close window: {error}");
        }
    });
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    refresh_preferences(&ui, &state);
    if ui.get_lock_enabled() {
        ui.set_locked(true);
        ui.set_page(Page::Authenticate);
    } else {
        refresh_profiles(&ui, &state);
    }

    wire_profiles(&ui, &state);
    wire_preferences(&ui, &state);
    update_flow::connect(&ui);
    ui.run()?;
    Ok(())
}

fn init_logging() -> Result<(), log::SetLoggerError> {
    struct DesktopLogger(simple_logger::SimpleLogger);

    impl log::Log for DesktopLogger {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            self.0.enabled(metadata)
        }

        fn log(&self, record: &log::Record<'_>) {
            // Winit initializes its Wayland decoration frame even when Slint
            // supplies the title bar. Ignore empty and stray separator tokens.
            if record.level() == log::Level::Warn
                && record.target() == "sctk_adwaita::buttons"
                && record
                    .args()
                    .to_string()
                    .strip_prefix("Ignoring unknown button type:")
                    .is_some_and(|token| matches!(token.trim(), "" | "\\"))
            {
                return;
            }
            self.0.log(record);
        }

        fn flush(&self) {
            self.0.flush();
        }
    }

    let level = log::LevelFilter::Warn;
    log::set_boxed_logger(Box::new(DesktopLogger(
        simple_logger::SimpleLogger::new().with_level(level),
    )))?;
    log::set_max_level(level);
    Ok(())
}

fn apply_language(ui: &MainWindow, preference: &str) {
    let language = i18n::resolve(preference, |key| std::env::var(key).ok());
    if let Err(error) = slint::select_bundled_translation(language) {
        log::warn!("Could not select the {language} interface language: {error}");
    }
    ui.global::<Theme>()
        .set_rtl(i18n::is_right_to_left(language));
    ui.set_language_index(i18n::menu_index(preference) as i32);
}

fn wire_profiles(ui: &MainWindow, state: &Arc<AppState>) {
    let weak = ui.as_weak();
    ui.on_browse_identity(move |title| {
        if let Some(ui) = weak.upgrade() {
            browse_identity(&ui, title);
        }
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_filter(move |_| {
        if let Some(ui) = weak.upgrade() {
            refresh_profiles(&ui, &app);
        }
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_open_editor(move |id| {
        let Some(ui) = weak.upgrade() else { return };
        let draft = if id.is_empty() {
            ProfileForm {
                port: "22".into(),
                ..Default::default()
            }
        } else {
            let Some(profile) = find_profile(&app, &id) else {
                return;
            };
            ProfileForm {
                id,
                name: profile.name.into(),
                host: profile.host.into(),
                username: profile.username.into(),
                port: profile.port.to_string().into(),
                identity: profile
                    .identity_file
                    .as_deref()
                    .map_or("", |path| path.to_str().unwrap_or_default())
                    .into(),
            }
        };
        ui.set_draft(draft);
        ui.set_message(Message::None);
        ui.set_page(Page::Editor);
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_save_profile(move |draft| {
        let Some(ui) = weak.upgrade() else { return };
        let editing = !draft.id.is_empty();
        match profile_from_form(draft) {
            Ok(profile) => {
                let saved = if editing {
                    app.update_profile(profile)
                } else {
                    app.add_profile(profile)
                };
                finish_profile_edit(&ui, &app, saved);
            }
            Err(message) => ui.set_message(message),
        }
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_delete_profile(move |id| {
        if let Some(ui) = weak.upgrade() {
            let result = Uuid::parse_str(&id)
                .context("Invalid profile ID")
                .and_then(|id| app.delete_profile(&id));
            finish_profile_edit(&ui, &app, result);
        }
    });

    let weak = ui.as_weak();
    let app = state.clone();
    let launches = Arc::new(AtomicU64::new(0));
    ui.on_connect_profile(move |id| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(profile) = find_profile(&app, &id) else {
            return;
        };
        let args = match SshSession::new(&profile).get_arguments() {
            Ok(args) => args,
            Err(error) => {
                ui.set_message(ssh_message(error));
                return;
            }
        };
        let mut terminal = match spawn_ssh_in_terminal(&args) {
            Ok(terminal) => terminal,
            Err(error) => {
                log::warn!("Could not start terminal: {error}");
                ui.set_message(Message::Terminal);
                return;
            }
        };
        ui.set_message(Message::None);
        let weak = ui.as_weak();
        // Only the latest connection may report a failure; an older session that exits
        // later must not show an error over newer work.
        let attempt = launches.fetch_add(1, Ordering::SeqCst) + 1;
        let launches = launches.clone();
        std::thread::spawn(move || {
            if terminal.wait().is_ok_and(|status| status.success()) {
                return;
            }
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if launches.load(Ordering::SeqCst) == attempt
                    && ui.get_page() == Page::Connections
                    && ui.get_message() == Message::None
                {
                    ui.set_message(Message::TerminalFailed);
                }
            });
        });
    });
}

fn browse_identity(ui: &MainWindow, title: slint::SharedString) {
    if ui.get_key_picker_open() {
        return;
    }

    let mut dialog = rfd::AsyncFileDialog::new()
        .set_title(title.as_str())
        .set_parent(&ui.window().window_handle());
    let draft = ui.get_draft();
    let existing_folder = std::path::Path::new(draft.identity.as_str())
        .parent()
        .filter(|path| path.is_absolute() && path.is_dir());
    let base_dirs = directories::BaseDirs::new();
    let ssh_folder = base_dirs.as_ref().map(|dirs| dirs.home_dir().join(".ssh"));
    if let Some(folder) =
        existing_folder.or_else(|| ssh_folder.as_deref().filter(|path| path.is_dir()))
    {
        dialog = dialog.set_directory(folder);
    }

    ui.set_key_picker_open(true);
    let weak = ui.as_weak();
    if let Err(error) = slint::spawn_local(async move {
        let picked = dialog.pick_file().await;
        let Some(ui) = weak.upgrade() else { return };
        ui.set_key_picker_open(false);
        if let Some(file) = picked {
            if let Some(path) = file.path().to_str() {
                let mut draft = ui.get_draft();
                draft.identity = path.into();
                ui.set_draft(draft);
                ui.set_message(Message::None);
            } else {
                ui.set_message(Message::Identity);
            }
        }
    }) {
        ui.set_key_picker_open(false);
        ui.set_message(Message::Identity);
        log::warn!("Could not start the SSH key picker: {error}");
    }
}

fn wire_preferences(ui: &MainWindow, state: &Arc<AppState>) {
    let weak = ui.as_weak();
    let profile_folder = state.storage.config_dir.clone();
    ui.on_open_settings_link(move |link| {
        let target = match link {
            SettingsLink::Profiles => profile_folder.as_os_str(),
            SettingsLink::Source => std::ffi::OsStr::new("https://github.com/sudo-py-dev/shellhop"),
        };
        let mut command = Command::new("xdg-open");
        command.arg(target);
        let weak = weak.clone();
        std::thread::spawn(move || {
            if !command.status().is_ok_and(|status| status.success()) {
                let _ = weak.upgrade_in_event_loop(|ui| {
                    if ui.get_page() == Page::Settings {
                        ui.set_message(Message::OpenLink);
                    }
                });
            }
        });
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_change_theme(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        let theme = match index {
            1 => "light",
            2 => "dark",
            _ => "default",
        };
        report(
            &ui,
            app.update_preferences(|settings| settings.theme = theme.into()),
        );
        refresh_preferences(&ui, &app);
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_change_layout(move |cards| {
        let Some(ui) = weak.upgrade() else { return };
        report(
            &ui,
            app.update_preferences(|settings| {
                settings.layout_mode = if cards { "cards" } else { "sidebar" }.into();
            }),
        );
        refresh_preferences(&ui, &app);
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_change_language(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        let language = i18n::preference_at(usize::try_from(index).unwrap_or(0));
        report(
            &ui,
            app.update_preferences(|settings| settings.language = language.into()),
        );
        refresh_preferences(&ui, &app);
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_change_auto_updates(move |enabled| {
        let Some(ui) = weak.upgrade() else { return };
        report(
            &ui,
            app.update_preferences(|settings| settings.auto_updates = enabled),
        );
        refresh_preferences(&ui, &app);
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_disable_lock(move || {
        let Some(ui) = weak.upgrade() else { return };
        report(&ui, app.set_lock_enabled(false));
        refresh_preferences(&ui, &app);
    });

    let weak = ui.as_weak();
    let app = state.clone();
    ui.on_authenticate(move |password| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_busy() {
            return;
        }
        ui.set_busy(true);
        ui.set_message(Message::None);
        let unlocking = ui.get_locked();
        let password = SecretString::from(password.to_string());
        let weak = ui.as_weak();
        let app = app.clone();
        std::thread::spawn(move || {
            let result = authenticate(&app, &password, unlocking);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_busy(false);
                if let Err(message) = result {
                    ui.set_message(message);
                    return;
                }
                ui.set_locked(false);
                ui.set_page(if unlocking {
                    Page::Connections
                } else {
                    Page::Settings
                });
                refresh_preferences(&ui, &app);
                refresh_profiles(&ui, &app);
            });
        });
    });
}

fn authenticate(app: &AppState, password: &SecretString, unlocking: bool) -> Result<(), Message> {
    let user = Command::new("/usr/bin/id")
        .arg("-un")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .ok_or(Message::Password)?;
    if !app
        .storage
        .verify_system_password(user.trim_end(), password)
    {
        return Err(Message::Password);
    }
    let result = if unlocking {
        app.unlock_profiles(password)
    } else {
        app.enable_lock(password)
    };
    result.map_err(|error| {
        log::warn!("Could not update App Lock: {error:#}");
        Message::Storage
    })
}

fn profile_from_form(draft: ProfileForm) -> Result<SshProfile, Message> {
    let name = draft.name.trim();
    if name.is_empty() {
        return Err(Message::Name);
    }
    let port = draft
        .port
        .trim()
        .parse::<u16>()
        .map_err(|_| Message::Port)?;
    let key = draft.identity.as_str();
    let profile = SshProfile {
        id: if draft.id.is_empty() {
            Uuid::new_v4()
        } else {
            Uuid::parse_str(&draft.id).map_err(|_| Message::Storage)?
        },
        name: name.into(),
        host: draft.host.trim().into(),
        username: draft.username.trim().into(),
        port,
        identity_file: (!key.is_empty()).then(|| PathBuf::from(key)),
    };
    SshSession::new(&profile)
        .get_arguments()
        .map_err(ssh_message)?;
    Ok(profile)
}

fn ssh_message(error: SshError) -> Message {
    match error {
        SshError::InvalidHostname => Message::Host,
        SshError::InvalidUsername => Message::Username,
        SshError::InvalidPort => Message::Port,
        SshError::InvalidIdentity => Message::Identity,
    }
}

fn find_profile(app: &AppState, id: &str) -> Option<SshProfile> {
    let id = Uuid::parse_str(id).ok()?;
    app.data
        .read()
        .ok()?
        .profiles
        .iter()
        .find(|profile| profile.id == id)
        .cloned()
}

fn refresh_profiles(ui: &MainWindow, app: &AppState) {
    let Ok(data) = app.data.read() else {
        ui.set_message(Message::Storage);
        return;
    };
    let search = ui.get_search().trim().to_lowercase();
    let items: Vec<_> = data
        .profiles
        .iter()
        .filter(|profile| {
            search.is_empty()
                || [&profile.name, &profile.host, &profile.username]
                    .into_iter()
                    .any(|field| field.to_lowercase().contains(&search))
        })
        .map(|profile| Connection {
            id: profile.id.to_string().into(),
            name: profile.name.as_str().into(),
            destination: profile.destination().into(),
        })
        .collect();
    ui.set_connections(ModelRc::new(VecModel::from(items)));
}

fn refresh_preferences(ui: &MainWindow, app: &AppState) {
    let Ok(data) = app.data.read() else {
        ui.set_message(Message::Storage);
        return;
    };
    let settings = &data.settings;
    let (scheme, index) = match settings.theme.as_str() {
        "light" => (ColorScheme::Light, 1),
        "dark" => (ColorScheme::Dark, 2),
        _ => (ColorScheme::Unknown, 0),
    };
    ui.global::<Theme>().set_color_scheme(scheme);
    ui.set_theme_index(index);
    ui.set_cards(settings.layout_mode == "cards");
    ui.set_lock_enabled(settings.lock_enabled);
    ui.set_auto_updates(settings.auto_updates);
    apply_language(ui, &settings.language);
}

fn finish_profile_edit(ui: &MainWindow, app: &AppState, result: Result<()>) {
    if report(ui, result) {
        ui.set_page(Page::Connections);
        refresh_profiles(ui, app);
    }
}

fn report(ui: &MainWindow, result: Result<()>) -> bool {
    if let Err(error) = result {
        log::warn!("{error:#}");
        ui.set_message(Message::Storage);
        false
    } else {
        ui.set_message(Message::None);
        true
    }
}

#[cfg(test)]
mod ui_tests {
    use super::*;
    use i_slint_backend_testing::ElementHandle;
    use slint::Model;
    use std::time::Duration;

    #[test]
    fn connection_editor_lays_out_key_picker_in_both_directions() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(460., 540.));
        slint::select_bundled_translation("").unwrap();
        ui.show().unwrap();
        ui.set_page(Page::Editor);
        // Lets the `changed dialog-open` handler run and open the dialog popup.
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));

        for rtl in [false, true] {
            ui.global::<Theme>().set_rtl(rtl);
            let browse = ElementHandle::find_by_accessible_label(&ui, "Browse")
                .next()
                .expect("Browse button is visible in the connection editor");
            // The field caption carries the same label; pick the editable input.
            let input = ElementHandle::find_by_accessible_label(&ui, "SSH key path (optional)")
                .find(|element| {
                    element.accessible_role()
                        == Some(i_slint_backend_testing::AccessibleRole::TextInput)
                })
                .expect("The editable SSH key path is visible");
            assert!(browse.size().width > 0. && input.size().width > 0.);
            assert_eq!(
                browse.absolute_position().x < input.absolute_position().x,
                rtl
            );
        }
    }

    #[test]
    fn verified_update_waits_for_the_connection_list_and_can_be_dismissed() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        slint::select_bundled_translation("").unwrap();
        ui.show().unwrap();
        let tick = || i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(16));
        let offer = |ui: &MainWindow| {
            ElementHandle::find_by_accessible_label(ui, "Open installer")
                .next()
                .is_some()
        };
        ui.set_update_supported(true);
        ui.set_update_phase(UpdatePhase::Ready);
        ui.set_update_pending(true);

        // Not over another dialog.
        ui.set_page(Page::Editor);
        tick();
        assert!(!offer(&ui));
        // Not over App Lock.
        ui.set_page(Page::Connections);
        ui.set_locked(true);
        tick();
        assert!(!offer(&ui));
        ui.set_locked(false);
        tick();
        assert!(offer(&ui));

        ElementHandle::find_by_accessible_label(&ui, "Later")
            .next()
            .expect("Later is offered")
            .invoke_accessible_default_action();
        tick();
        assert!(!ui.get_update_pending());
        assert_eq!(ui.get_page(), Page::Connections);
        assert!(!offer(&ui));
    }

    #[test]
    fn language_menu_matches_catalogs_and_switches_at_runtime() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.show().unwrap();
        assert_eq!(
            ui.get_language_names().row_count(),
            i18n::LANGUAGES.len() + 1
        );
        for (code, settings, rtl) in [
            ("ru", "Настройки", false),
            ("he", "הגדרות", true),
            ("de", "Einstellungen", false),
            ("en", "Settings", false),
        ] {
            apply_language(&ui, code);
            assert!(
                ElementHandle::find_by_accessible_label(&ui, settings)
                    .next()
                    .is_some(),
                "{code} shows {settings}"
            );
            assert_eq!(ui.global::<Theme>().get_rtl(), rtl, "{code}");
            assert_eq!(
                ui.get_language_index() as usize,
                i18n::menu_index(code),
                "{code}"
            );
        }
    }
}
