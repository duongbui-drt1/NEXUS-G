#![forbid(unsafe_code)]

//! ngctl — NEXUS GUARD 1.0 Administrative, Diagnostics & Recovery CLI.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("ngctl {}", ng_core::APP_VERSION);
        return;
    }
    println!(
        "NEXUS GUARD CLI (ngctl v{}) — run `ngctl --version`",
        ng_core::APP_VERSION
    );
}
