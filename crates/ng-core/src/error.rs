use ng_protocol::types::{ErrorCode, IpcError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("database is in fail-safe degraded state: {0}")]
    DatabaseDegraded(String),
    #[error("administrator credentials are not initialized")]
    NotInitialized,
    #[error("administrator credentials are already initialized")]
    AlreadyInitialized,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("rate limited; retry after {retry_after_secs} seconds")]
    RateLimited { retry_after_secs: u64 },
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("authorization scope mismatch: required {required}, got {actual}")]
    ScopeMismatch { required: String, actual: String },
    #[error("password policy violation: {0}")]
    WeakPassword(String),
    #[error("path is forbidden for protection: {0}")]
    PathForbidden(String),
    #[error("entity not found: {0}")]
    NotFound(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type CoreResult<T> = Result<T, CoreError>;

impl CoreError {
    pub fn to_ipc_error(&self) -> IpcError {
        match self {
            Self::DatabaseDegraded(msg) => IpcError::new(ErrorCode::ErrDbDegraded, msg.clone()),
            Self::NotInitialized => IpcError::new(ErrorCode::ErrNotInitialized, self.to_string()),
            Self::AlreadyInitialized => {
                IpcError::new(ErrorCode::ErrAlreadyInitialized, self.to_string())
            }
            Self::InvalidCredentials => {
                IpcError::new(ErrorCode::ErrInvalidCredentials, self.to_string())
            }
            Self::RateLimited { retry_after_secs } => IpcError::rate_limited(*retry_after_secs),
            Self::Unauthorized(msg) => IpcError::new(ErrorCode::ErrUnauthorized, msg.clone()),
            Self::ScopeMismatch { .. } => {
                IpcError::new(ErrorCode::ErrScopeMismatch, self.to_string())
            }
            Self::WeakPassword(msg) | Self::InvalidInput(msg) => {
                IpcError::new(ErrorCode::ErrInvalidRequest, msg.clone())
            }
            Self::PathForbidden(msg) => IpcError::new(ErrorCode::ErrPathForbidden, msg.clone()),
            Self::NotFound(msg) => IpcError::new(ErrorCode::ErrNotFound, msg.clone()),
            Self::Database(_) | Self::Crypto(_) | Self::Io(_) | Self::Serialization(_) => {
                IpcError::new(ErrorCode::ErrInternal, self.to_string())
            }
        }
    }
}
