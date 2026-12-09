# NEXUS GUARD 1.0 — Recovery & Emergency Restoration Guide

NEXUS GUARD is designed so the legitimate owner of a Windows PC can **never** be permanently locked out of their own files or system.

---

## Scenario 1: Forgot Administrator Password (Have 256-bit Recovery Key)

1. Open **NGTray** -> **7. Authentication**.
2. Select scope `change_password`, leave the password box empty, enter your 256-bit **Recovery Key**, and click **Authorize Scope**.
3. Open **10. Recovery**, enter your Recovery Key + your new strong password, and click **Update Administrator Password**.
4. All previous sessions are invalidated automatically and the reset is recorded in the hash-chained audit log.

---

## Scenario 2: Restore Original Permissions for a Specific File or Folder

### Via NGTray
1. Authorize scope `recovery_execute` (or `file_protect_remove`) on **7. Authentication**.
2. On **10. Recovery** -> **Original NTFS ACL Backup Snapshots**, select the snapshot and click **Rollback Selected ACL Snapshot**.

### Via CLI (`ngctl`)
```powershell
$env:NG_ADMIN_PASSWORD = "<YourPassword>"
& "C:\Program Files\NEXUS GUARD\ngctl.exe" file-remove --policy-id <POLICY_UUID>
Remove-Item Env:NG_ADMIN_PASSWORD
```

---

## Scenario 3: Database Corruption (`Degraded / Fail-Safe Mode`)

If `C:\ProgramData\NEXUS Guard\state.db` is corrupted or tampered with:
- **Fail-Safe Guarantee:** `NGService` does **NOT** automatically drop active NTFS file protections. It enters `Degraded` mode, blocks mutating policy requests, and writes a `CRITICAL` event to `C:\ProgramData\NEXUS Guard\logs\audit.log`.
- **Inspect Integrity:**
  ```powershell
  & "C:\Program Files\NEXUS GUARD\ngctl.exe" status
  & "C:\Program Files\NEXUS GUARD\ngctl.exe" audit-verify
  ```
- **Recover Permissions Without SQLite:** Signed JSON SDDL backup snapshots reside independently in `C:\ProgramData\NEXUS Guard\acl-backups\*.json`. You can restore every protected object directly from those HMAC-verified backup files using Scenario 4 below.

---

## Scenario 4: Emergency Offline Recovery (Lost Both Password & Recovery Key / Safe Mode)

Because NEXUS GUARD never disables Windows Recovery tooling or hides persistence, the PC owner (Windows Administrator) can always regain full control:

1. Boot Windows into **Safe Mode** (or open an elevated Windows Administrator terminal).
2. Execute the offline emergency restoration command:
   ```powershell
   & "C:\Program Files\NEXUS GUARD\ngctl.exe" recovery --offline
   ```
3. `ngctl` verifies the HMAC signature of every snapshot in `C:\ProgramData\NEXUS Guard\acl-backups\`, restores each object's exact original NTFS DACL and protection flags in reverse chronological order, and writes a `CRITICAL` audit record to the rolling log file.
4. Inspect the JSON output (`restored_objects` and `errors`) to confirm 100% restoration.
5. After recovering your files, if you wish to reinitialize credentials cleanly, stop `NGService` as Administrator in Safe Mode, back up and archive `state.db`, restart `NGService`, and run **Admin Initialization** again.
