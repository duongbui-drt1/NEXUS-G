#![forbid(unsafe_code)]

//! NGService — NEXUS GUARD 1.0 Windows Background Service.
//!
//! Runs under isolated Virtual Account (`NT SERVICE\NGService`) with least-privilege
//! SCM configuration, serving authenticated ECDH P-256 + AES-256-GCM Named Pipe IPC,
//! FileGuard, ProcessGuard, TamperGuard, and hash-chained Audit.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ng_core::auth::Argon2Config;
use ng_engine::engine::{EnginePaths, GuardEngine};
use ng_protocol::DEFAULT_PIPE_NAME;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone)]
struct ServiceConfig {
    console_mode: bool,
    self_check: bool,
    show_version: bool,
    pipe_name: String,
    data_dir: PathBuf,
    install_dir: PathBuf,
    fast_argon2: bool,
}

fn parse_args() -> ServiceConfig {
    let args: Vec<String> = std::env::args().collect();
    let defaults = EnginePaths::production_default();
    let mut cfg = ServiceConfig {
        console_mode: false,
        self_check: false,
        show_version: false,
        pipe_name: DEFAULT_PIPE_NAME.to_string(),
        data_dir: defaults.data_dir,
        install_dir: defaults.install_dir,
        fast_argon2: false,
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => cfg.show_version = true,
            "--self-check" => cfg.self_check = true,
            "--console" => cfg.console_mode = true,
            "--fast-argon2" => cfg.fast_argon2 = true,
            "--pipe-name" if i + 1 < args.len() => {
                cfg.pipe_name = args[i + 1].clone();
                i += 1;
            }
            "--data-dir" if i + 1 < args.len() => {
                cfg.data_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--install-dir" if i + 1 < args.len() => {
                cfg.install_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if cfg.install_dir == EnginePaths::production_default().install_dir
                && !cfg.install_dir.exists()
            {
                cfg.install_dir = parent.to_path_buf();
            }
        }
    }

    cfg
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(false)
        .init();

    let cfg = parse_args();
    if cfg.show_version {
        println!("NGService {}", ng_core::APP_VERSION);
        return;
    }

    if cfg.self_check {
        println!("OK {}", ng_core::APP_VERSION);
        return;
    }

    #[cfg(windows)]
    {
        if !cfg.console_mode {
            let cfg_clone = cfg.clone();
            match ng_win::win32::service::run_windows_service(move |stop_rx| {
                run_service_runtime(cfg_clone, Some(stop_rx));
            }) {
                Ok(()) => return,
                Err(err) => {
                    let log_dir = cfg.data_dir.join("logs");
                    let _ = std::fs::create_dir_all(&log_dir);
                    let _ = std::fs::write(
                        log_dir.join("startup-error.log"),
                        format!("SCM dispatcher failed: {err}\n"),
                    );
                    tracing::error!(error = %err, "SCM dispatcher failed; pass --console for interactive mode");
                    std::process::exit(1);
                }
            }
        }
    }

    run_service_runtime(cfg, None);
}

fn run_service_runtime(cfg: ServiceConfig, scm_stop_rx: Option<std::sync::mpsc::Receiver<()>>) {
    let platform = ng_win::default_platform();
    let argon2_cfg = if cfg.fast_argon2 {
        Argon2Config::fast_for_tests()
    } else {
        Argon2Config::default()
    };
    let paths = EnginePaths::from_data_dir(&cfg.data_dir, &cfg.install_dir);

    let engine = match GuardEngine::open(platform, paths, argon2_cfg) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            let log_dir = cfg.data_dir.join("logs");
            let _ = std::fs::create_dir_all(&log_dir);
            let _ = std::fs::write(
                log_dir.join("startup-error.log"),
                format!("Fatal error initializing GuardEngine: {err}\n"),
            );
            tracing::error!(error = %err, "Fatal error initializing GuardEngine");
            std::process::exit(2);
        }
    };

    tracing::info!(
        version = ng_core::APP_VERSION,
        pipe = %cfg.pipe_name,
        data_dir = %cfg.data_dir.display(),
        degraded = engine.store().is_degraded(),
        "NGService runtime started"
    );

    let stop = Arc::new(AtomicBool::new(false));

    // Start event-driven TamperGuard watchers + Named Pipe IPC server on Windows
    #[cfg(windows)]
    let _watchers = start_windows_subsystems(
        Arc::clone(&engine),
        cfg.pipe_name.clone(),
        Arc::clone(&stop),
    );

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(error = %err, "Failed creating Tokio runtime");
            std::process::exit(3);
        }
    };

    rt.block_on(async {
        let engine_bg = Arc::clone(&engine);
        let stop_bg = Arc::clone(&stop);

        // Low-overhead ProcessGuard + TamperGuard periodic scheduler (no frequent polling)
        let bg_handle = tokio::spawn(async move {
            let mut proc_tick = tokio::time::interval(Duration::from_secs(5));
            let mut integrity_tick = tokio::time::interval(Duration::from_secs(900));
            integrity_tick.tick().await;

            while !stop_bg.load(Ordering::Relaxed) {
                tokio::select! {
                    _ = proc_tick.tick() => {
                        let eng = Arc::clone(&engine_bg);
                        let _ = tokio::task::spawn_blocking(move || {
                            eng.poll_tracked_processes_once();
                        }).await;
                    }
                    _ = integrity_tick.tick() => {
                        let eng = Arc::clone(&engine_bg);
                        let _ = tokio::task::spawn_blocking(move || {
                            let sys_caller = ng_protocol::types::CallerIdentity {
                                sid: ng_win::SERVICE_VIRTUAL_ACCOUNT.to_string(),
                                pid: std::process::id(),
                                executable_path: std::env::current_exe().ok().map(|p| p.display().to_string()),
                                is_elevated: true,
                                is_windows_admin: true,
                            };
                            let _ = eng.run_integrity_check(&sys_caller);
                        }).await;
                    }
                }
            }
        });

        if let Some(rx) = scm_stop_rx {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = rx.recv();
            })
            .await;
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }

        tracing::info!("NGService graceful shutdown initiated");
        stop.store(true, Ordering::SeqCst);
        bg_handle.abort();
    });
}

#[cfg(windows)]
fn start_windows_subsystems(
    engine: Arc<GuardEngine>,
    pipe_name: String,
    stop: Arc<AtomicBool>,
) -> Vec<std::thread::JoinHandle<()>> {
    let mut handles = Vec::new();

    // 1. Event-driven TamperGuard watchers (ReadDirectoryChangesW + RegNotifyChangeKeyValue)
    let (tamper_tx, tamper_rx) = std::sync::mpsc::channel();
    if engine.paths().install_dir.exists() {
        handles.push(ng_win::win32::tamper::spawn_directory_watcher(
            engine.paths().install_dir.clone(),
            Arc::clone(&stop),
            tamper_tx.clone(),
        ));
    }
    handles.push(ng_win::win32::tamper::spawn_service_registry_watcher(
        Arc::clone(&stop),
        tamper_tx,
    ));

    let eng_tamper = Arc::clone(&engine);
    let stop_tamper = Arc::clone(&stop);
    handles.push(std::thread::spawn(move || {
        while !stop_tamper.load(Ordering::Relaxed) {
            match tamper_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(sig) => eng_tamper.handle_tamper_signal(&sig.source, &sig.target, &sig.detail),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }));

    // 2. Hardened Named Pipe IPC accept loop
    let eng_ipc = Arc::clone(&engine);
    let stop_ipc = Arc::clone(&stop);
    handles.push(std::thread::spawn(move || {
        let mut first = true;
        while !stop_ipc.load(Ordering::Relaxed) {
            let pipe =
                match ng_win::win32::pipe::NamedPipeInstance::create_server(&pipe_name, first) {
                    Ok(p) => {
                        first = false;
                        p
                    }
                    Err(err) => {
                        tracing::error!(error = %err, pipe = %pipe_name, "CreateNamedPipeW failed");
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                };

            if let Err(err) = pipe.accept() {
                tracing::warn!(error = %err, "ConnectNamedPipe failed");
                continue;
            }

            let eng_conn = Arc::clone(&eng_ipc);
            std::thread::spawn(move || {
                handle_pipe_client(&pipe, &eng_conn);
                pipe.disconnect();
            });
        }
    }));

    handles
}

#[cfg(windows)]
fn handle_pipe_client(pipe: &ng_win::win32::pipe::NamedPipeInstance, engine: &GuardEngine) {
    use ng_protocol::crypto::{accept_handshake, encode_frame, ClientHello, EncryptedEnvelope};
    use ng_protocol::types::IpcRequest;

    // 1. Read ClientHello frame first (required before ImpersonateNamedPipeClient)
    let Ok(hello_bytes) = read_pipe_frame(pipe) else {
        return;
    };
    let Ok(client_hello) = serde_json::from_slice::<ClientHello>(&hello_bytes) else {
        return;
    };

    // 2. Kernel-verified caller identity via ImpersonateNamedPipeClient + PID lookup
    let caller = match pipe.identify_caller() {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(error = %err, "Failed identifying Named Pipe client; closing connection");
            return;
        }
    };

    // 3. Complete ECDH P-256 + HKDF-SHA256 handshake
    let channel_id = uuid::Uuid::new_v4().to_string();
    let (server_hello, mut channel) =
        match accept_handshake(&client_hello, channel_id, engine.is_initialized()) {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "IPC cryptographic handshake rejected");
                return;
            }
        };

    let Ok(sh_bytes) = serde_json::to_vec(&server_hello) else {
        return;
    };
    let Ok(sh_frame) = encode_frame(&sh_bytes) else {
        return;
    };
    if pipe.write_all(&sh_frame).is_err() {
        return;
    }

    // 4. Encrypted AES-256-GCM request/response loop
    loop {
        let Ok(raw_frame) = read_pipe_frame(pipe) else {
            break;
        };
        let Ok(env) = serde_json::from_slice::<EncryptedEnvelope>(&raw_frame) else {
            break;
        };
        let Ok(req) = channel.open_json::<IpcRequest>(&env) else {
            tracing::warn!(sid = %caller.sid, pid = caller.pid, "AEAD decryption or sequence check failed");
            break;
        };

        let resp = engine.dispatch(&caller, req);
        let Ok(resp_env) = channel.seal_json(&resp) else {
            break;
        };
        let Ok(resp_bytes) = serde_json::to_vec(&resp_env) else {
            break;
        };
        let Ok(out_frame) = encode_frame(&resp_bytes) else {
            break;
        };
        if pipe.write_all(&out_frame).is_err() {
            break;
        }
    }
}

#[cfg(windows)]
fn read_pipe_frame(pipe: &ng_win::win32::pipe::NamedPipeInstance) -> Result<Vec<u8>, ()> {
    let mut header = [0u8; 4];
    pipe.read_exact(&mut header).map_err(|_| ())?;
    let len = ng_protocol::crypto::decode_frame_len(header).map_err(|_| ())?;
    let mut payload = vec![0u8; len];
    pipe.read_exact(&mut payload).map_err(|_| ())?;
    Ok(payload)
}
