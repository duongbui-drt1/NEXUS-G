#![forbid(unsafe_code)]

//! NEXUS GUARD 1.0 guard orchestration engine (FileGuard, ProcessGuard, TamperGuard).

use ng_core::APP_VERSION;

pub fn engine_banner() -> String {
    format!("NEXUS GUARD Engine v{APP_VERSION}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_version() {
        assert!(engine_banner().contains("1.0.0"));
    }
}
