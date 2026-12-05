//! State checks for `doctor` that need no Charter: free disk for the state
//! directory, the ledger signing key and the audit sinks. None of them has a
//! repair: `fix` never touches keys, and the rest needs the user.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use runebox_auditsink::{ENV_FILE, ENV_OTLP_ENDPOINT, ENV_WEBHOOK_URL};
use runebox_controlplane::{LEDGER_FILE_NAME, ManagerConfig};
use runebox_ledger::{KEY_DIR_NAME, KEY_FILE_NAME};

use crate::common::go_io_error;
use crate::doctor::{Diagnosis, FAIL, OK, WARN, ids};

/// Below this much free space `state.disk` warns.
#[cfg_attr(not(unix), allow(dead_code))]
pub const MIN_FREE_BYTES: u64 = 1 << 30;

/// Adds `state.disk`, `keys.signing` and `audit.sink`, reading settings
/// through `lookup` (the process environment outside tests).
pub fn state_checks(d: &mut Diagnosis, state_dir: &Path, lookup: &dyn Fn(&str) -> Option<String>) {
    check_disk(d, state_dir);
    let cfg = ManagerConfig::from_lookup(lookup);
    check_signing_key(d, &cfg, state_dir);
    check_audit_sink(d, state_dir, lookup);
}

/// Free space on the state directory's file system, or on its nearest
/// existing parent before it is created.
#[cfg(unix)]
fn check_disk(d: &mut Diagnosis, dir: &Path) {
    if dir.as_os_str().is_empty() {
        // state.dir already fails.
        return;
    }
    let shown = dir.to_string_lossy();
    let existing = dir
        .ancestors()
        .find(|p| !p.as_os_str().is_empty() && p.exists())
        .unwrap_or(Path::new("."));
    match free_bytes(existing) {
        Ok(free) => disk_verdict(d, &shown, free, MIN_FREE_BYTES),
        Err(e) => d.push(
            ids::STATE_DISK,
            WARN,
            format!("free space of {}: {e}", existing.display()),
            vec![],
        ),
    }
}

#[cfg(not(unix))]
fn check_disk(_d: &mut Diagnosis, _dir: &Path) {}

#[cfg(unix)]
#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn free_bytes(path: &Path) -> nix::Result<u64> {
    let s = nix::sys::statvfs::statvfs(path)?;
    Ok(u64::from(s.blocks_available()).saturating_mul(s.fragment_size() as u64))
}

/// `state.disk` for `free` bytes against a `min` threshold.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn disk_verdict(d: &mut Diagnosis, shown: &str, free: u64, min: u64) {
    if free < min {
        d.push(
            ids::STATE_DISK,
            WARN,
            format!(
                "{shown} has {} free, under {}; the ledger and snapshots need room",
                human_bytes(free),
                human_bytes(min)
            ),
            vec![],
        );
    } else {
        d.push(
            ids::STATE_DISK,
            OK,
            format!("{shown}: at least {} free", human_bytes(min)),
            vec![],
        );
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn human_bytes(b: u64) -> String {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if b >= GIB && b.is_multiple_of(GIB) {
        format!("{} GiB", b / GIB)
    } else if b >= GIB {
        format!("{}.{} GiB", b / GIB, (b % GIB) * 10 / GIB)
    } else {
        format!("{} MiB", b / MIB)
    }
}

/// The ledger signing key the control plane would load: present, readable
/// and a valid ed25519 key that only its owner can read. Doctor never
/// creates or changes a key.
fn check_signing_key(d: &mut Diagnosis, cfg: &ManagerConfig, state_dir: &Path) {
    if !cfg.sign_ledger {
        d.push(
            ids::KEYS_SIGNING,
            WARN,
            "ledger signing is off (RUNEBOX_LEDGER_SIGN=off); records are chained but unsigned",
            vec![],
        );
        return;
    }
    if state_dir.as_os_str().is_empty() && cfg.ledger_key_dir.is_none() {
        // state.dir already fails.
        return;
    }
    let key_dir = cfg
        .ledger_key_dir
        .clone()
        .unwrap_or_else(|| state_dir.join(KEY_DIR_NAME));
    let mut path = key_dir.join(KEY_FILE_NAME);
    // The layout before key directories: the next start moves it.
    let legacy = state_dir.join(KEY_FILE_NAME);
    if !path.exists() && legacy.exists() {
        path = legacy;
    }
    let (status, message) = signing_key_status(&path);
    d.push(ids::KEYS_SIGNING, status, message, vec![]);
}

/// The status of the signing key at `path`.
pub fn signing_key_status(path: &Path) -> (&'static str, String) {
    let shown = path.to_string_lossy();
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (
                OK,
                format!("no signing key yet; {shown} is created on first run"),
            );
        }
        Err(e) => return (FAIL, go_io_error("open", &shown, &e)),
    };
    let key = <[u8; 64]>::try_from(raw.as_slice())
        .map_err(|_| format!("{shown} has the wrong size {} (want 64)", raw.len()))
        .and_then(|bytes| {
            SigningKey::from_keypair_bytes(&bytes)
                .map_err(|e| format!("{shown} is not a valid ed25519 key: {e}"))
        });
    let key = match key {
        Ok(key) => key,
        Err(e) => return (FAIL, e),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o7777;
            if mode & 0o077 != 0 {
                return (
                    WARN,
                    format!(
                        "{shown} is open to group or others (mode {mode:04o}); run `chmod 0400 {shown}`"
                    ),
                );
            }
        }
    }
    let id = runebox_policybundle::key_id(&key.verifying_key());
    (OK, format!("{shown} (key id {id})"))
}

/// The ledger and the `RUNEBOX_AUDIT_*` sinks: files must be appendable,
/// URLs well formed. Network sinks are not contacted.
fn check_audit_sink(d: &mut Diagnosis, state_dir: &Path, lookup: &dyn Fn(&str) -> Option<String>) {
    let get = |k: &str| lookup(k).map(|v| v.trim().to_owned()).unwrap_or_default();
    let mut sinks = Vec::new();
    if !state_dir.as_os_str().is_empty() {
        let ledger = state_dir.join(LEDGER_FILE_NAME);
        if ledger.exists() {
            if let Err(e) = appendable(&ledger) {
                d.push(ids::AUDIT_SINK, FAIL, e, vec![]);
                return;
            }
            sinks.push("the ledger".to_owned());
        }
    }
    let file = get(ENV_FILE);
    if !file.is_empty() {
        if let Err(e) = appendable(Path::new(&file)) {
            d.push(ids::AUDIT_SINK, FAIL, format!("{ENV_FILE}: {e}"), vec![]);
            return;
        }
        sinks.push(file);
    }
    let webhook = get(ENV_WEBHOOK_URL);
    if !webhook.is_empty() {
        match url::Url::parse(&webhook) {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
                sinks.push("the webhook".into());
            }
            _ => {
                d.push(
                    ids::AUDIT_SINK,
                    FAIL,
                    format!("{ENV_WEBHOOK_URL} must be an http(s) URL with a host"),
                    vec![],
                );
                return;
            }
        }
    }
    if !get(ENV_OTLP_ENDPOINT).is_empty() {
        sinks.push("the OTLP endpoint".into());
    }
    let message = if sinks.is_empty() {
        "no ledger yet and no RUNEBOX_AUDIT_* sink configured".to_owned()
    } else {
        format!("{} writable", sinks.join(", "))
    };
    d.push(ids::AUDIT_SINK, OK, message, vec![]);
}

/// Proves `path` can be appended to without writing to it: an existing file
/// opens for append, a missing one has a writable parent directory.
fn appendable(path: &Path) -> Result<(), String> {
    let shown = path.to_string_lossy();
    if path.exists() {
        return OpenOptions::new()
            .append(true)
            .open(path)
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "{shown} is not writable: {}",
                    go_io_error("open", &shown, &e)
                )
            });
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    tempfile::Builder::new()
        .prefix(".doctor-")
        .tempfile_in(&parent)
        .map(|_| ())
        .map_err(|e| {
            let dir = parent.to_string_lossy();
            format!(
                "{shown} cannot be created: {}",
                go_io_error("open", &dir, &e)
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(state: &Path, env: &[(&str, &str)]) -> Diagnosis {
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let lookup = move |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let mut d = Diagnosis::new();
        state_checks(&mut d, state, &lookup);
        d
    }

    #[test]
    fn fresh_state_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let d = run(&tmp.path().join("state"), &[]);
        assert_eq!(d.check(ids::KEYS_SIGNING).unwrap().status, OK, "{d:?}");
        assert_eq!(d.check(ids::AUDIT_SINK).unwrap().status, OK, "{d:?}");
        assert!(d.repairs.is_empty());
    }

    #[test]
    fn low_disk_warns() {
        let mut d = Diagnosis::new();
        disk_verdict(&mut d, "/s", 300 << 20, MIN_FREE_BYTES);
        let c = d.check(ids::STATE_DISK).unwrap();
        assert_eq!(c.status, WARN);
        assert!(
            c.message.contains("300 MiB free, under 1 GiB"),
            "{}",
            c.message
        );
        let mut d = Diagnosis::new();
        disk_verdict(&mut d, "/s", 5 << 30, MIN_FREE_BYTES);
        assert_eq!(d.check(ids::STATE_DISK).unwrap().status, OK);
        assert_eq!(human_bytes(3 << 29), "1.5 GiB");
    }

    #[test]
    fn signing_key_is_read_and_never_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let signer =
            runebox_ledger::Signer::load_or_create_apart(&state.join(KEY_DIR_NAME), &state)
                .unwrap();
        let key = state.join(KEY_DIR_NAME).join(KEY_FILE_NAME);
        let before = std::fs::read(&key).unwrap();
        let d = run(&state, &[]);
        let c = d.check(ids::KEYS_SIGNING).unwrap();
        assert_eq!(c.status, OK, "{}", c.message);
        assert!(c.message.contains(signer.key_id()), "{}", c.message);
        assert_eq!(std::fs::read(&key).unwrap(), before);

        let other = tmp.path().join("elsewhere");
        let d = run(
            &state,
            &[("RUNEBOX_LEDGER_KEY_DIR", other.to_str().unwrap())],
        );
        let c = d.check(ids::KEYS_SIGNING).unwrap();
        assert!(c.message.contains("no signing key yet"), "{}", c.message);
    }

    #[cfg(unix)]
    #[test]
    fn bad_or_open_signing_key_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let key = tmp.path().join(KEY_FILE_NAME);
        std::fs::write(&key, b"short").unwrap();
        assert_eq!(signing_key_status(&key).0, FAIL);

        let sk = SigningKey::from_bytes(&[7; 32]);
        std::fs::write(&key, sk.to_keypair_bytes()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (status, msg) = signing_key_status(&key);
        assert_eq!(status, WARN, "{msg}");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(signing_key_status(&key).0, OK);
    }

    #[test]
    fn signing_off_warns() {
        let tmp = tempfile::tempdir().unwrap();
        let d = run(tmp.path(), &[("RUNEBOX_LEDGER_SIGN", "off")]);
        assert_eq!(d.check(ids::KEYS_SIGNING).unwrap().status, WARN);
    }

    #[test]
    fn audit_sinks_are_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("audit.jsonl");
        let d = run(
            tmp.path(),
            &[
                (ENV_FILE, file.to_str().unwrap()),
                (ENV_WEBHOOK_URL, "https://siem.example/in"),
            ],
        );
        let c = d.check(ids::AUDIT_SINK).unwrap();
        assert_eq!(c.status, OK, "{}", c.message);
        assert!(!file.exists(), "doctor created the audit file");

        let d = run(
            tmp.path(),
            &[(ENV_FILE, tmp.path().join("no/such/dir/a").to_str().unwrap())],
        );
        assert_eq!(d.check(ids::AUDIT_SINK).unwrap().status, FAIL);

        let d = run(tmp.path(), &[(ENV_WEBHOOK_URL, "ftp://x")]);
        assert_eq!(d.check(ids::AUDIT_SINK).unwrap().status, FAIL);
    }
}
