#![forbid(unsafe_code)]

//! NEXUS GUARD 1.0 core domain logic, transactional SQLite state store,
//! Argon2id authentication, hash-chained audit logging, and ACL planning.

pub const APP_NAME: &str = "NEXUS GUARD";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded SQLite initial migration (version 1).
pub const MIGRATION_0001_SQL: &str = include_str!("../../../database/migrations/0001_initial.sql");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_sql_is_embedded() {
        assert!(MIGRATION_0001_SQL.contains("CREATE TABLE IF NOT EXISTS admin_credentials"));
        assert!(MIGRATION_0001_SQL.contains("CREATE TABLE IF NOT EXISTS audit_events"));
    }
}
