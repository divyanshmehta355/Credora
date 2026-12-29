use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arboard::Clipboard;

use crate::crypto::sha256_hex;
use crate::error::{CredoraError, Result};
use crate::models::ClipboardStatus;

#[derive(Default)]
struct ActiveCopy {
    generation: u64,
    secret_hash: Option<String>,
    clear_at: Option<Instant>,
}

/// Best-effort OS clipboard manager.
/// Keeps only the SHA-256 hash of the copied secret (never the plaintext secret)
/// so auto-clear only wipes the clipboard if it still holds the copied value.
/// Note: OS clipboard history managers or other apps may have already captured the value.
#[derive(Clone, Default)]
pub struct ClipboardManager {
    inner: Arc<Mutex<ActiveCopy>>,
}

impl ClipboardManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn copy_secret(&self, secret: &str, clear_after_seconds: u32) -> Result<()> {
        let mut cb = Clipboard::new().map_err(|e| CredoraError::Clipboard(e.to_string()))?;
        cb.set_text(secret.to_string())
            .map_err(|e| CredoraError::Clipboard(e.to_string()))?;

        let hash = sha256_hex(secret.as_bytes());
        let generation = {
            let mut state = self.inner.lock().map_err(|_| CredoraError::Clipboard("lock failed".into()))?;
            state.generation = state.generation.wrapping_add(1);
            if clear_after_seconds > 0 {
                state.secret_hash = Some(hash);
                state.clear_at = Some(Instant::now() + Duration::from_secs(clear_after_seconds as u64));
            } else {
                state.secret_hash = None;
                state.clear_at = None;
            }
            state.generation
        };

        if clear_after_seconds > 0 {
            let mgr = self.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(clear_after_seconds as u64));
                let _ = mgr.clear_if_matches_generation(generation);
            });
        }

        Ok(())
    }

    fn clear_if_matches_generation(&self, generation: u64) -> Result<()> {
        let expected_hash = {
            let mut state = self.inner.lock().map_err(|_| CredoraError::Clipboard("lock failed".into()))?;
            if state.generation != generation {
                return Ok(());
            }
            state.clear_at = None;
            state.secret_hash.take()
        };

        if let Some(hash) = expected_hash {
            clear_clipboard_if_hash_matches(&hash);
        }
        Ok(())
    }

    pub fn clear_now(&self) {
        let expected_hash = {
            let Ok(mut state) = self.inner.lock() else {
                return;
            };
            state.generation = state.generation.wrapping_add(1);
            state.clear_at = None;
            state.secret_hash.take()
        };

        if let Some(hash) = expected_hash {
            clear_clipboard_if_hash_matches(&hash);
        }
    }

    pub fn status(&self) -> ClipboardStatus {
        let Ok(state) = self.inner.lock() else {
            return ClipboardStatus {
                active: false,
                remaining_seconds: 0,
            };
        };
        if let Some(clear_at) = state.clear_at {
            let now = Instant::now();
            if clear_at > now {
                return ClipboardStatus {
                    active: true,
                    remaining_seconds: (clear_at - now).as_secs() + 1,
                };
            }
        }
        ClipboardStatus {
            active: false,
            remaining_seconds: 0,
        }
    }
}

fn clear_clipboard_if_hash_matches(expected_hash: &str) {
    if let Ok(mut cb) = Clipboard::new() {
        if let Ok(current) = cb.get_text() {
            if sha256_hex(current.as_bytes()) == expected_hash {
                let _ = cb.clear();
            }
        }
    }
}
