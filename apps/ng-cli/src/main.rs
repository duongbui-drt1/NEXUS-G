#![forbid(unsafe_code)]

//! ngctl — NEXUS GUARD 1.0 Administrative, Diagnostics, Installer Helper & Recovery CLI.

use std::path::PathBuf;
use std::process::ExitCode;

use ng_core::auth::Argon2Config;
use ng_engine::engine::{EnginePaths, GuardEngine};
use ng_protocol::types::{
    IpcCommand, IpcRequest, IpcResponse, OperationScope, ProtectionMode, SecretString,
};
use ng_protocol::DEFAULT_PIPE_NAME;
use uuid::Uuid;
use zeroize::Zeroize;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if args[1] == "--version" {
        println!("ngctl {}", ng_core::APP_VERSION);
        return ExitCode::SUCCESS;
    }

    match run_command(&args[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("ERROR: {msg}");
            ExitCode::from(code)
        }
    }
}

fn print_usage() {
    println!("NEXUS GUARD CLI (ngctl v{})", ng_core::APP_VERSION);
    println!("Commands:");
    println!(
        "  compat                                  Check Windows OS/edition/NTFS compatibility"
    );
    println!("  status [--pipe-name <p>]                Query NGService status via encrypted IPC");
    println!("  init [--via-ipc] [--data-dir <d>]       Initialize admin credentials (env NG_ADMIN_PASSWORD)");
    println!("  auth-verify --scope <s> [--pipe-name]   Request operation-scoped token (env NG_ADMIN_PASSWORD / NG_RECOVERY_KEY)");
    println!("  file-preview --path <p> --mode <m>      Dry-run FileGuard policy preview via IPC");
    println!(
        "  file-apply --path <p> --mode <m>        Authenticate & apply FileGuard policy via IPC"
    );
    println!("  file-remove --policy-id <id>            Authenticate & remove FileGuard policy + restore ACL");
    println!(
        "  integrity-check [--pipe-name <p>]       Run TamperGuard integrity verification via IPC"
    );
    println!("  audit-verify [--data-dir <d>]           Verify SQLite audit hash-chain & HMACs");
    println!(
        "  service install --binary <exe>          Install & harden NGService Virtual Account"
    );
    println!(
        "  service harden                          Re-apply SCM DACL, SID isolation & recovery"
    );
    println!("  service uninstall-authorize             Dual-auth gate (Windows Admin + NEXUS GUARD auth)");
    println!(
        "  service uninstall                       Restore backed-up ACLs and uninstall NGService"
    );
    println!("  recovery --offline [--data-dir <d>]     Safe Mode offline ACL restoration from signed backups");
    println!("  sandbox-init [--sandbox-dir <d>]        Initialize untracked local sandbox DB (non-destructive)");
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn read_secret_from_env_or_flag(
    args: &[String],
    flag_name: &str,
    env_flag: &str,
    default_env: &str,
) -> Option<SecretString> {
    if let Some(val) = flag_value(args, flag_name) {
        if !val.is_empty() {
            return Some(SecretString::new(val));
        }
    }
    let env_key = flag_value(args, env_flag).unwrap_or(default_env);
    std::env::var(env_key)
        .ok()
        .filter(|v| !v.is_empty())
        .map(SecretString::new)
}

fn parse_mode(raw: &str) -> Result<ProtectionMode, (u8, String)> {
    ProtectionMode::parse(raw).ok_or_else(|| {
        (
            2,
            format!(
                "Invalid protection mode `{raw}`. Expected: protect_delete_rename | protect_modify | protect_acl | full_protection | block_execute"
            ),
        )
    })
}

fn parse_scope(raw: &str) -> Result<OperationScope, (u8, String)> {
    match raw {
        "file_protect_apply" => Ok(OperationScope::FileProtectApply),
        "file_protect_remove" => Ok(OperationScope::FileProtectRemove),
        "process_policy_write" => Ok(OperationScope::ProcessPolicyWrite),
        "change_password" => Ok(OperationScope::ChangePassword),
        "settings_write" => Ok(OperationScope::SettingsWrite),
        "recovery_execute" => Ok(OperationScope::RecoveryExecute),
        "uninstall_authorize" => Ok(OperationScope::UninstallAuthorize),
        other => Err((2, format!("Unknown OperationScope `{other}`"))),
    }
}

fn clean_cli_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip trailing `\.` or `/.` (used by MSI directory properties like `[NEXUSDATADIR].`
    // to prevent a trailing backslash from escaping the closing quote in argv parsing).
    let stripped = trimmed
        .strip_suffix(r"\.")
        .or_else(|| trimmed.strip_suffix("/."))
        .unwrap_or(trimmed);
    let cleaned = if stripped.len() > 3 {
        stripped.trim_end_matches(['\\', '/'])
    } else {
        stripped
    };
    if cleaned.is_empty() {
        None
    } else {
        Some(PathBuf::from(cleaned))
    }
}

fn log_installer_error(context: &str, message: &str) {
    let log_path = std::env::temp_dir().join("nexus-guard-installer.log");
    let line = format!(
        "[{}] {} failed: {}\n",
        chrono::Utc::now().to_rfc3339(),
        context,
        message
    );
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
}

fn resolve_paths(args: &[String]) -> EnginePaths {
    let defaults = EnginePaths::production_default();
    let data_dir = flag_value(args, "--data-dir")
        .and_then(clean_cli_path)
        .unwrap_or(defaults.data_dir);
    let install_dir = flag_value(args, "--install-dir")
        .and_then(clean_cli_path)
        .unwrap_or(defaults.install_dir);
    EnginePaths::from_data_dir(data_dir, install_dir)
}

fn run_command(args: &[String]) -> Result<(), (u8, String)> {
    let cmd = args[0].as_str();
    let rest = &args[1..];
    let pipe_name = flag_value(rest, "--pipe-name").unwrap_or(DEFAULT_PIPE_NAME);
    let expected_owner = flag_value(rest, "--expected-owner-sid");

    match cmd {
        "compat" => {
            let platform = ng_win::default_platform();
            let report = platform
                .get_system_compatibility()
                .map_err(|e| (1, e.to_string()))?;
            let json = serde_json::to_string_pretty(&report).map_err(|e| (1, e.to_string()))?;
            println!("{json}");
            if has_flag(rest, "--enforce") && !report.is_supported {
                let msg = format!(
                    "System failed NEXUS GUARD 1.0 compatibility gate (os={}, arch={}, build={})",
                    report.os_name, report.architecture, report.build_number
                );
                log_installer_error("compat --enforce", &msg);
                return Err((10, msg));
            }
            Ok(())
        }

        "status" => {
            let resp = ipc_call(
                pipe_name,
                expected_owner,
                IpcRequest {
                    request_id: Uuid::new_v4().to_string(),
                    auth_token: None,
                    command: IpcCommand::GetStatus,
                },
            )?;
            print_response(&resp)
        }

        "init" => {
            let password = read_secret_from_env_or_flag(
                rest,
                "--password",
                "--password-env",
                "NG_ADMIN_PASSWORD",
            )
            .ok_or_else(|| {
                (
                    2,
                    "Administrator password required via env `NG_ADMIN_PASSWORD` or `--password`"
                        .to_string(),
                )
            })?;

            if has_flag(rest, "--via-ipc") {
                let resp = ipc_call(
                    pipe_name,
                    expected_owner,
                    IpcRequest {
                        request_id: Uuid::new_v4().to_string(),
                        auth_token: None,
                        command: IpcCommand::InitializeAdmin { password },
                    },
                )?;
                return print_response(&resp);
            }

            let paths = resolve_paths(rest);
            let argon_cfg = if has_flag(rest, "--fast-argon2") {
                Argon2Config::fast_for_tests()
            } else {
                Argon2Config::default()
            };
            let engine = GuardEngine::open(ng_win::default_platform(), paths, argon_cfg)
                .map_err(|e| (1, e.to_string()))?;
            let (mut rk, ts) = engine
                .store()
                .initialize_admin(password.expose())
                .map_err(|e| (1, e.to_string()))?;
            let out = serde_json::json!({
                "initialized": true,
                "initialized_at_utc": ts.to_rfc3339(),
                "recovery_key": rk,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| (1, e.to_string()))?
            );
            rk.zeroize();
            Ok(())
        }

        "auth-verify" => {
            let scope_raw = flag_value(rest, "--scope")
                .ok_or_else(|| (2, "--scope is required".to_string()))?;
            let scope = parse_scope(scope_raw)?;
            let password = read_secret_from_env_or_flag(
                rest,
                "--password",
                "--password-env",
                "NG_ADMIN_PASSWORD",
            );
            let recovery_key = read_secret_from_env_or_flag(
                rest,
                "--recovery-key",
                "--recovery-key-env",
                "NG_RECOVERY_KEY",
            );
            let resp = ipc_call(
                pipe_name,
                expected_owner,
                IpcRequest {
                    request_id: Uuid::new_v4().to_string(),
                    auth_token: None,
                    command: IpcCommand::RequestGrant {
                        password,
                        recovery_key,
                        scope,
                    },
                },
            )?;
            print_response(&resp)
        }

        "file-preview" => {
            let path =
                flag_value(rest, "--path").ok_or_else(|| (2, "--path is required".to_string()))?;
            let mode = parse_mode(flag_value(rest, "--mode").unwrap_or("full_protection"))?;
            let resp = ipc_call(
                pipe_name,
                expected_owner,
                IpcRequest {
                    request_id: Uuid::new_v4().to_string(),
                    auth_token: None,
                    command: IpcCommand::PreviewFilePolicy {
                        path: path.to_string(),
                        mode,
                        recursive: has_flag(rest, "--recursive"),
                        protect_parent_delete_child: has_flag(rest, "--parent-delete-child"),
                    },
                },
            )?;
            print_response(&resp)
        }

        "file-apply" => {
            let path =
                flag_value(rest, "--path").ok_or_else(|| (2, "--path is required".to_string()))?;
            let mode = parse_mode(flag_value(rest, "--mode").unwrap_or("full_protection"))?;
            let password = read_secret_from_env_or_flag(
                rest,
                "--password",
                "--password-env",
                "NG_ADMIN_PASSWORD",
            );
            let recovery_key = read_secret_from_env_or_flag(
                rest,
                "--recovery-key",
                "--recovery-key-env",
                "NG_RECOVERY_KEY",
            );
            let resp = ipc_with_grant(
                pipe_name,
                expected_owner,
                password,
                recovery_key,
                OperationScope::FileProtectApply,
                IpcCommand::ApplyFilePolicy {
                    path: path.to_string(),
                    mode,
                    recursive: has_flag(rest, "--recursive"),
                    protect_parent_delete_child: has_flag(rest, "--parent-delete-child"),
                },
            )?;
            print_response(&resp)
        }

        "file-remove" => {
            let policy_id = flag_value(rest, "--policy-id")
                .ok_or_else(|| (2, "--policy-id is required".to_string()))?;
            let password = read_secret_from_env_or_flag(
                rest,
                "--password",
                "--password-env",
                "NG_ADMIN_PASSWORD",
            );
            let recovery_key = read_secret_from_env_or_flag(
                rest,
                "--recovery-key",
                "--recovery-key-env",
                "NG_RECOVERY_KEY",
            );
            let resp = ipc_with_grant(
                pipe_name,
                expected_owner,
                password,
                recovery_key,
                OperationScope::FileProtectRemove,
                IpcCommand::RemoveFilePolicy {
                    policy_id: policy_id.to_string(),
                    restore_original_acl: !has_flag(rest, "--no-restore"),
                },
            )?;
            print_response(&resp)
        }

        "integrity-check" => {
            let resp = ipc_call(
                pipe_name,
                expected_owner,
                IpcRequest {
                    request_id: Uuid::new_v4().to_string(),
                    auth_token: None,
                    command: IpcCommand::RunIntegrityCheck,
                },
            )?;
            print_response(&resp)
        }

        "audit-verify" => {
            if has_flag(rest, "--via-ipc") {
                let resp = ipc_call(
                    pipe_name,
                    expected_owner,
                    IpcRequest {
                        request_id: Uuid::new_v4().to_string(),
                        auth_token: None,
                        command: IpcCommand::VerifyAuditChain,
                    },
                )?;
                return print_response(&resp);
            }
            let paths = resolve_paths(rest);
            let engine =
                GuardEngine::open(ng_win::default_platform(), paths, Argon2Config::default())
                    .map_err(|e| (1, e.to_string()))?;
            let res = engine
                .store()
                .verify_audit_chain()
                .map_err(|e| (1, e.to_string()))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| (1, e.to_string()))?
            );
            if !res.valid {
                return Err((5, res.message));
            }
            Ok(())
        }

        "service" => {
            let sub = rest
                .first()
                .map(String::as_str)
                .ok_or_else(|| (2, "Missing service subcommand".to_string()))?;
            let sub_args = &rest[1..];
            match sub {
                "install" => {
                    let bin_raw = flag_value(sub_args, "--binary").ok_or_else(|| {
                        let msg = "--binary <path-to-NGService.exe> is required".to_string();
                        log_installer_error("service install", &msg);
                        (2, msg)
                    })?;
                    let bin = clean_cli_path(bin_raw).ok_or_else(|| {
                        let msg = format!("Invalid --binary path `{bin_raw}`");
                        log_installer_error("service install", &msg);
                        (2, msg)
                    })?;
                    let paths = resolve_paths(sub_args);
                    let platform = ng_win::default_platform();
                    // Install service first so SCM registers the NT SERVICE\NGService SID
                    platform.install_and_harden_service(&bin).map_err(|e| {
                        let msg = e.to_string();
                        log_installer_error("service install (SCM)", &msg);
                        (1, msg)
                    })?;
                    for dir in [
                        paths.data_dir.clone(),
                        paths.acl_backups_dir(),
                        paths.secrets_dir(),
                        paths.data_dir.join("logs"),
                    ] {
                        std::fs::create_dir_all(&dir).map_err(|e| {
                            let msg = format!("create_dir_all({}): {e}", dir.display());
                            log_installer_error("service install (dirs)", &msg);
                            (1, msg)
                        })?;
                    }
                    let _ = platform.lock_directory_for_service(&paths.data_dir);
                    let _ = platform.lock_directory_for_service(&paths.secrets_dir());
                    println!(
                        "{{\"installed\":true,\"service\":\"{}\",\"account\":\"{}\",\"data_dir\":\"{}\"}}",
                        ng_win::SERVICE_NAME,
                        ng_win::SERVICE_VIRTUAL_ACCOUNT,
                        paths.data_dir.display()
                    );
                    Ok(())
                }
                "harden" => {
                    ng_win::default_platform()
                        .harden_service_security()
                        .map_err(|e| (1, e.to_string()))?;
                    println!("{{\"hardened\":true}}");
                    Ok(())
                }
                "uninstall-authorize" => {
                    let p_name = flag_value(sub_args, "--pipe-name").unwrap_or(DEFAULT_PIPE_NAME);
                    let exp_own = flag_value(sub_args, "--expected-owner-sid");
                    let password = read_secret_from_env_or_flag(
                        sub_args,
                        "--password",
                        "--password-env",
                        "NG_ADMIN_PASSWORD",
                    );
                    let recovery_key = read_secret_from_env_or_flag(
                        sub_args,
                        "--recovery-key",
                        "--recovery-key-env",
                        "NG_RECOVERY_KEY",
                    );
                    if password.is_none() && recovery_key.is_none() {
                        return Err((
                            4,
                            "Uninstall blocked: NEXUS GUARD authorization requires NG_ADMIN_PASSWORD or NG_RECOVERY_KEY".to_string(),
                        ));
                    }
                    let resp = ipc_with_grant(
                        p_name,
                        exp_own,
                        password,
                        recovery_key,
                        OperationScope::UninstallAuthorize,
                        IpcCommand::AuthorizeUninstall,
                    )?;
                    print_response(&resp)
                }
                "uninstall" => {
                    // Enforce dual authorization whenever NEXUS GUARD admin credentials are initialized.
                    let p_name = flag_value(sub_args, "--pipe-name").unwrap_or(DEFAULT_PIPE_NAME);
                    let exp_own = flag_value(sub_args, "--expected-owner-sid");
                    let password = read_secret_from_env_or_flag(
                        sub_args,
                        "--password",
                        "--password-env",
                        "NG_ADMIN_PASSWORD",
                    );
                    let recovery_key = read_secret_from_env_or_flag(
                        sub_args,
                        "--recovery-key",
                        "--recovery-key-env",
                        "NG_RECOVERY_KEY",
                    );

                    let paths = resolve_paths(sub_args);
                    let platform = ng_win::default_platform();
                    let caller = platform
                        .current_caller_identity()
                        .map_err(|e| (1, e.to_string()))?;
                    if !caller.is_elevated || !caller.is_windows_admin {
                        let msg =
                            "Uninstall denied: elevated Windows Administrator privileges required."
                                .to_string();
                        log_installer_error("service uninstall", &msg);
                        return Err((4, msg));
                    }

                    // Determine whether NEXUS GUARD admin credentials have been configured.
                    // Fail-safe: if state.db exists but cannot be opened, treat as initialized and require credentials.
                    let is_initialized = if paths.db_path().exists() {
                        GuardEngine::open(platform.clone(), paths.clone(), Argon2Config::default())
                            .map(|e| e.is_initialized())
                            .unwrap_or(true)
                    } else {
                        false
                    };

                    if is_initialized {
                        if password.is_none() && recovery_key.is_none() {
                            let msg = "Uninstall denied: NEXUS GUARD administrator authorization is required."
                                .to_string();
                            log_installer_error("service uninstall", &msg);
                            return Err((4, msg));
                        }

                        // Try live IPC dual-auth first; if service is not running, verify directly against state.db
                        let ipc_ok = ipc_with_grant(
                            p_name,
                            exp_own,
                            password.clone(),
                            recovery_key.clone(),
                            OperationScope::UninstallAuthorize,
                            IpcCommand::AuthorizeUninstall,
                        )
                        .map(|r| r.ok)
                        .unwrap_or(false);

                        if !ipc_ok {
                            let engine = GuardEngine::open(
                                platform.clone(),
                                paths.clone(),
                                Argon2Config::default(),
                            )
                            .map_err(|e| (1, e.to_string()))?;
                            engine
                                .store()
                                .verify_admin_credentials(
                                    password.as_ref().map(|s| s.expose()),
                                    recovery_key.as_ref().map(|s| s.expose()),
                                    chrono::Utc::now(),
                                )
                                .map_err(|e| {
                                    let msg = format!("Uninstall authorization failed: {e}");
                                    log_installer_error("service uninstall", &msg);
                                    (4, msg)
                                })?;
                        }
                    }

                    // Restore backed-up ACLs cleanly before uninstalling service
                    if let Ok(engine) =
                        GuardEngine::open(platform.clone(), paths, Argon2Config::default())
                    {
                        let _ = engine.recover_all_from_backup_files(&caller.sid);
                    }
                    platform.uninstall_service().map_err(|e| {
                        let msg = e.to_string();
                        log_installer_error("service uninstall (SCM)", &msg);
                        (1, msg)
                    })?;
                    println!("{{\"uninstalled\":true}}");
                    Ok(())
                }
                other => Err((2, format!("Unknown service subcommand `{other}`"))),
            }
        }

        "recovery" => {
            if !has_flag(rest, "--offline") {
                return Err((
                    2,
                    "Pass `--offline` to execute Safe Mode / offline ACL recovery".to_string(),
                ));
            }
            let paths = resolve_paths(rest);
            let platform = ng_win::default_platform();
            let caller = platform
                .current_caller_identity()
                .map_err(|e| (1, e.to_string()))?;
            let engine = GuardEngine::open(platform, paths, Argon2Config::default())
                .map_err(|e| (1, e.to_string()))?;
            let (restored, errors) = engine
                .recover_all_from_backup_files(&caller.sid)
                .map_err(|e| (1, e.to_string()))?;
            let out = serde_json::json!({
                "offline_recovery": true,
                "restored_objects": restored,
                "errors": errors,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }

        "sandbox-init" => {
            // Maintains an untracked local sandbox SQLite DB (additive, never destructive)
            let sandbox_dir =
                PathBuf::from(flag_value(rest, "--sandbox-dir").unwrap_or(".local-sandbox"));
            let paths = EnginePaths::from_data_dir(&sandbox_dir, &sandbox_dir);
            let engine = GuardEngine::open(
                ng_win::default_platform(),
                paths.clone(),
                Argon2Config::fast_for_tests(),
            )
            .map_err(|e| (1, e.to_string()))?;
            let already_init = engine.is_initialized();
            if !already_init {
                let (_, _) = engine
                    .store()
                    .initialize_admin("SandboxAdmin!2026")
                    .map_err(|e| (1, e.to_string()))?;
            }
            println!(
                "{{\"sandbox_db\":\"{}\",\"preserved_existing\":{already_init}}}",
                paths.db_path().display()
            );
            Ok(())
        }

        other => Err((2, format!("Unknown command `{other}`. Run `ngctl --help`."))),
    }
}

fn print_response(resp: &IpcResponse) -> Result<(), (u8, String)> {
    let json = serde_json::to_string_pretty(resp).map_err(|e| (1, e.to_string()))?;
    println!("{json}");
    if resp.ok {
        Ok(())
    } else {
        let msg = resp
            .error
            .as_ref()
            .map(|e| format!("{:?}: {}", e.code, e.message))
            .unwrap_or_else(|| "IPC request failed".to_string());
        Err((3, msg))
    }
}

#[cfg(windows)]
fn ipc_call(
    pipe_name: &str,
    expected_owner_sid: Option<&str>,
    req: IpcRequest,
) -> Result<IpcResponse, (u8, String)> {
    use ng_protocol::crypto::{
        decode_frame_len, encode_frame, ClientHandshake, EncryptedEnvelope, ServerHello,
    };
    use ng_win::win32::pipe::NamedPipeInstance;

    let pipe = NamedPipeInstance::connect_client(pipe_name, expected_owner_sid).map_err(|e| {
        (
            6,
            format!("Unable to connect to NGService pipe `{pipe_name}`: {e}"),
        )
    })?;

    let hs = ClientHandshake::initiate().map_err(|e| (1, e.to_string()))?;
    let hello_bytes = serde_json::to_vec(&hs.hello).map_err(|e| (1, e.to_string()))?;
    let hello_frame = encode_frame(&hello_bytes).map_err(|e| (1, e.to_string()))?;
    pipe.write_all(&hello_frame)
        .map_err(|e| (6, e.to_string()))?;

    let mut hdr = [0u8; 4];
    pipe.read_exact(&mut hdr).map_err(|e| (6, e.to_string()))?;
    let sh_len = decode_frame_len(hdr).map_err(|e| (6, e.to_string()))?;
    let mut sh_buf = vec![0u8; sh_len];
    pipe.read_exact(&mut sh_buf)
        .map_err(|e| (6, e.to_string()))?;
    let server_hello: ServerHello =
        serde_json::from_slice(&sh_buf).map_err(|e| (6, e.to_string()))?;

    let mut ch = hs.complete(&server_hello).map_err(|e| (6, e.to_string()))?;

    let env = ch.seal_json(&req).map_err(|e| (1, e.to_string()))?;
    let env_bytes = serde_json::to_vec(&env).map_err(|e| (1, e.to_string()))?;
    let out_frame = encode_frame(&env_bytes).map_err(|e| (1, e.to_string()))?;
    pipe.write_all(&out_frame).map_err(|e| (6, e.to_string()))?;

    pipe.read_exact(&mut hdr).map_err(|e| (6, e.to_string()))?;
    let resp_len = decode_frame_len(hdr).map_err(|e| (6, e.to_string()))?;
    let mut resp_buf = vec![0u8; resp_len];
    pipe.read_exact(&mut resp_buf)
        .map_err(|e| (6, e.to_string()))?;
    let resp_env: EncryptedEnvelope =
        serde_json::from_slice(&resp_buf).map_err(|e| (6, e.to_string()))?;
    ch.open_json::<IpcResponse>(&resp_env)
        .map_err(|e| (6, e.to_string()))
}

#[cfg(windows)]
fn ipc_with_grant(
    pipe_name: &str,
    expected_owner_sid: Option<&str>,
    password: Option<SecretString>,
    recovery_key: Option<SecretString>,
    scope: OperationScope,
    command: IpcCommand,
) -> Result<IpcResponse, (u8, String)> {
    use ng_protocol::crypto::{
        decode_frame_len, encode_frame, ClientHandshake, EncryptedEnvelope, ServerHello,
    };
    use ng_win::win32::pipe::NamedPipeInstance;

    // Keep same connection/PID for grant + scoped command
    let pipe = NamedPipeInstance::connect_client(pipe_name, expected_owner_sid).map_err(|e| {
        (
            6,
            format!("Unable to connect to NGService pipe `{pipe_name}`: {e}"),
        )
    })?;

    let hs = ClientHandshake::initiate().map_err(|e| (1, e.to_string()))?;
    let hello_bytes = serde_json::to_vec(&hs.hello).map_err(|e| (1, e.to_string()))?;
    pipe.write_all(&encode_frame(&hello_bytes).map_err(|e| (1, e.to_string()))?)
        .map_err(|e| (6, e.to_string()))?;

    let mut hdr = [0u8; 4];
    pipe.read_exact(&mut hdr).map_err(|e| (6, e.to_string()))?;
    let mut sh_buf = vec![0u8; decode_frame_len(hdr).map_err(|e| (6, e.to_string()))?];
    pipe.read_exact(&mut sh_buf)
        .map_err(|e| (6, e.to_string()))?;
    let server_hello: ServerHello =
        serde_json::from_slice(&sh_buf).map_err(|e| (6, e.to_string()))?;
    let mut ch = hs.complete(&server_hello).map_err(|e| (6, e.to_string()))?;

    let send_recv = |ch: &mut ng_protocol::crypto::SecureChannel,
                     req: IpcRequest|
     -> Result<IpcResponse, (u8, String)> {
        let env = ch.seal_json(&req).map_err(|e| (1, e.to_string()))?;
        let raw = serde_json::to_vec(&env).map_err(|e| (1, e.to_string()))?;
        pipe.write_all(&encode_frame(&raw).map_err(|e| (1, e.to_string()))?)
            .map_err(|e| (6, e.to_string()))?;
        let mut h = [0u8; 4];
        pipe.read_exact(&mut h).map_err(|e| (6, e.to_string()))?;
        let mut b = vec![0u8; decode_frame_len(h).map_err(|e| (6, e.to_string()))?];
        pipe.read_exact(&mut b).map_err(|e| (6, e.to_string()))?;
        let re: EncryptedEnvelope = serde_json::from_slice(&b).map_err(|e| (6, e.to_string()))?;
        ch.open_json::<IpcResponse>(&re)
            .map_err(|e| (6, e.to_string()))
    };

    let grant_resp = send_recv(
        &mut ch,
        IpcRequest {
            request_id: Uuid::new_v4().to_string(),
            auth_token: None,
            command: IpcCommand::RequestGrant {
                password,
                recovery_key,
                scope,
            },
        },
    )?;

    let token = match grant_resp.data {
        Some(ng_protocol::types::IpcResponseData::AuthGrant(g)) => g.token,
        _ => return Ok(grant_resp),
    };

    send_recv(
        &mut ch,
        IpcRequest {
            request_id: Uuid::new_v4().to_string(),
            auth_token: Some(token),
            command,
        },
    )
}

#[cfg(not(windows))]
fn ipc_call(
    _pipe_name: &str,
    _expected_owner_sid: Option<&str>,
    _req: IpcRequest,
) -> Result<IpcResponse, (u8, String)> {
    Err((6, "Named Pipe IPC client requires Windows".to_string()))
}

#[cfg(not(windows))]
fn ipc_with_grant(
    _pipe_name: &str,
    _expected_owner_sid: Option<&str>,
    _password: Option<SecretString>,
    _recovery_key: Option<SecretString>,
    _scope: OperationScope,
    _command: IpcCommand,
) -> Result<IpcResponse, (u8, String)> {
    Err((6, "Named Pipe IPC client requires Windows".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_cli_path_handles_msi_trailing_dot_and_quotes() {
        assert_eq!(
            clean_cli_path(r"C:\ProgramData\NEXUS Guard\."),
            Some(PathBuf::from(r"C:\ProgramData\NEXUS Guard"))
        );
        assert_eq!(
            clean_cli_path("C:\\ProgramData\\NEXUS Guard\""),
            Some(PathBuf::from(r"C:\ProgramData\NEXUS Guard"))
        );
        assert_eq!(
            clean_cli_path(r"C:\ProgramData\NEXUS Guard\"),
            Some(PathBuf::from(r"C:\ProgramData\NEXUS Guard"))
        );
        assert_eq!(clean_cli_path("   "), None);
        assert_eq!(clean_cli_path("\"\""), None);
    }
}
