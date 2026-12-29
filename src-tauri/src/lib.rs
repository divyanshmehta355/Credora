mod backup;
mod ccie;
mod clipboard;
mod commands;
mod crypto;
mod db;
mod dpapi;
mod error;
mod favicon;
mod merkle;
mod models;
mod shamir;
mod vault;

use std::sync::Mutex;
use std::time::Duration;

use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Emitter, Manager, RunEvent,
};

use clipboard::ClipboardManager;
use commands::AppState;
use vault::VaultEngine;

fn resolve_vault_path(app: &tauri::App) -> std::path::PathBuf {
    let base = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| ".".into()));
    base.join("credora-vault.db")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let db_path = resolve_vault_path(app);
            let clipboard = ClipboardManager::new();
            let engine = VaultEngine::open(db_path, clipboard.clone())
                .expect("Failed to initialize Credora local vault database");

            app.manage(AppState {
                engine: Mutex::new(engine),
                clipboard,
            });

            // System tray: Show/Hide, Lock Vault, Quit (no auto-start, no background unlock).
            let show_item = MenuItem::with_id(app, "show", "Show Credora BLACKBOX", true, None::<&str>)?;
            let lock_item = MenuItem::with_id(app, "lock", "Lock Vault", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Credora BLACKBOX", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &lock_item, &quit_item])?;

            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Credora BLACKBOX")
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                    "lock" => {
                        let state = app.state::<AppState>();
                        if let Ok(mut engine) = state.engine.lock() {
                            let _ = engine.lock();
                        }
                        let _ = app.emit("vault-locked", ());
                    }
                    "quit" => {
                        let state = app.state::<AppState>();
                        if let Ok(mut engine) = state.engine.lock() {
                            engine.shutdown();
                        }
                        state.clipboard.clear_now();
                        app.exit(0);
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            tray.build(app)?;

            // Auto-lock inactivity watchdog.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(15));
                let state = handle.state::<AppState>();
                let locked = state
                    .engine
                    .lock()
                    .map(|mut e| e.check_auto_lock())
                    .unwrap_or(false);
                if locked {
                    let _ = handle.emit("vault-locked", ());
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::record_activity,
            commands::change_master_password,
            commands::recover_vault,
            commands::regenerate_recovery_key,
            commands::update_settings,
            commands::dashboard_stats,
            commands::list_records,
            commands::get_record_detail,
            commands::upsert_record,
            commands::delete_record,
            commands::toggle_favorite,
            commands::reveal_secret_field,
            commands::reveal_notes,
            commands::copy_secret_field,
            commands::copy_plain_field,
            commands::clear_clipboard_now,
            commands::clipboard_status,
            commands::list_categories,
            commands::upsert_category,
            commands::delete_category,
            commands::list_projects,
            commands::upsert_project,
            commands::delete_project,
            commands::list_tags,
            commands::list_providers,
            commands::list_custom_providers,
            commands::upsert_custom_provider,
            commands::delete_custom_provider,
            commands::list_custom_templates,
            commands::upsert_custom_template,
            commands::delete_custom_template,
            commands::add_attachment,
            commands::export_attachment,
            commands::delete_attachment,
            commands::list_audit_events,
            commands::create_backup,
            commands::verify_backup,
            commands::restore_backup,
            commands::import_records,
            commands::export_selected_plaintext,
            commands::fetch_favicon,
            commands::get_security_overview,
            commands::run_ccie_diagnostics,
            commands::get_record_key_info,
            commands::rotate_record_key,
            commands::upgrade_legacy_records,
            commands::update_argon2_params,
            commands::generate_recovery_shares,
            commands::validate_recovery_share,
            commands::recover_with_shares,
            commands::enable_dpapi_binding,
            commands::disable_dpapi_binding,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Credora application");

    app.run(|app_handle, event| {
        if let RunEvent::ExitRequested { .. } | RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            if let Ok(mut engine) = state.engine.lock() {
                engine.shutdown();
            }
            state.clipboard.clear_now();
        }
    });
}
