use anyhow::{Context, Result};
use secrecy::SecretString;
use slint::{ComponentHandle, ModelRc, VecModel, language::ColorScheme};
use ssh_snap::app::AppState;
use ssh_snap::core::ssh::{SshError, SshSession, spawn_ssh_in_terminal};
use ssh_snap::models::SshProfile;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use uuid::Uuid;

slint::include_modules!();

fn main() -> Result<()> {
    if let Err(error) = simple_logger::init_with_level(log::Level::Warn) {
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
    let language = preferred_language();
    slint::select_bundled_translation(language)?;
    ui.global::<Theme>().set_rtl(!language.is_empty());
    refresh_preferences(&ui, &state);
    if ui.get_lock_enabled() {
        ui.set_locked(true);
        ui.set_page(Page::Authenticate);
    } else {
        refresh_profiles(&ui, &state);
    }

    wire_profiles(&ui, &state);
    wire_preferences(&ui, &state);
    ui.run()?;
    Ok(())
}

fn preferred_language() -> &'static str {
    ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .find(|locale| !locale.is_empty())
        .and_then(|locale| {
            locale
                .split([':', '_', '-', '.', '@'])
                .next()
                .map(str::to_owned)
        })
        .map_or("", |language| match language.as_str() {
            "ar" => "ar",
            "he" | "iw" => "he",
            _ => "",
        })
}

fn wire_profiles(ui: &MainWindow, state: &Arc<AppState>) {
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
        std::thread::spawn(move || {
            if terminal.wait().is_ok_and(|status| status.success()) {
                return;
            }
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if ui.get_page() == Page::Connections && ui.get_message() == Message::None {
                    ui.set_message(Message::TerminalFailed);
                }
            });
        });
    });
}

fn wire_preferences(ui: &MainWindow, state: &Arc<AppState>) {
    let weak = ui.as_weak();
    let profile_folder = state.storage.config_dir.clone();
    ui.on_open_settings_link(move |link| {
        let target = match link {
            SettingsLink::Profiles => profile_folder.as_os_str(),
            SettingsLink::Source => std::ffi::OsStr::new("https://github.com/sudo-py-dev/ssh-snap"),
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
        let password = SecretString::new(password.to_string());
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
        app.storage
            .setup_encryption(password)
            .map_err(anyhow::Error::from)
            .and_then(|()| app.set_lock_enabled(true))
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
