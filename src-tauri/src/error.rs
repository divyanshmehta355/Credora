use thiserror::Error;

#[derive(Debug, Error)]
pub enum CredoraError {
    #[error("No vault has been created yet.")]
    VaultNotInitialized,
    #[error("A vault already exists at this location.")]
    VaultAlreadyInitialized,
    #[error("Vault is locked. Unlock it to continue.")]
    VaultLocked,
    #[error("Invalid master password or corrupted vault key.")]
    InvalidCredentials,
    #[error("Invalid recovery key.")]
    InvalidRecoveryKey,
    #[error("Too many failed attempts. Try again in {0} seconds.")]
    LockedOut(i64),
    #[error("Record not found.")]
    NotFound(String),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Explicit confirmation is required before exporting plaintext credentials.")]
    PlaintextExportNotConfirmed,
    #[error("Cryptographic operation failed.")]
    Crypto,
    #[error("Invalid or corrupted backup file: {0}")]
    InvalidBackup(String),
    #[error("Clipboard error: {0}")]
    Clipboard(String),
    #[error("Database error: {0}")]
    Database(String),
    #[error("IO error: {0}")]
    Io(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

impl From<rusqlite::Error> for CredoraError {
    fn from(err: rusqlite::Error) -> Self {
        match err {
            rusqlite::Error::QueryReturnedNoRows => Self::NotFound("Item".to_string()),
            other => Self::Database(other.to_string()),
        }
    }
}

impl From<std::io::Error> for CredoraError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<serde_json::Error> for CredoraError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl serde::Serialize for CredoraError {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CredoraError>;
