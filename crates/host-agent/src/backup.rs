//! Native encrypted backup and restore compatible with `host-agent/backup.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use nix::unistd::{Gid, Uid, chown};
#[cfg(not(test))]
use nix::unistd::{Group, User};
use rusqlite::{Connection, OpenFlags, backup::Backup};
use tar::{Archive, Builder, EntryType, Header};

use crate::config::AgentConfig;

const MAX_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone)]
struct StagedFile {
    path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(parent: &Path) -> Result<Self, String> {
        fs::create_dir_all(parent).map_err(io_error("create backup directory"))?;
        for attempt in 0..20 {
            let path = parent.join(format!(".awg-backup-{}-{attempt}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => {
                    set_private_directory(&path)?;
                    return Ok(Self(path));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(format!("cannot create backup workspace: {error}")),
            }
        }
        Err("cannot allocate a unique backup workspace".to_owned())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn io_error(context: &'static str) -> impl FnOnce(std::io::Error) -> String {
    move |error| format!("{context}: {error}")
}

fn peer_directory_lock(config: &AgentConfig, exclusive: bool) -> Result<Option<File>, String> {
    if !config.peers_dir.exists() {
        return Ok(None);
    }
    if !config.peers_dir.is_dir() {
        return Err(format!(
            "peer path {} is not a directory",
            config.peers_dir.display()
        ));
    }
    let lock_path = config.peers_dir.join(".lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    options.mode(0o600);
    let lock = options
        .open(&lock_path)
        .map_err(io_error("open peer operation lock"))?;
    #[cfg(unix)]
    {
        let operation = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        if unsafe { libc::flock(lock.as_raw_fd(), operation) } != 0 {
            return Err(format!(
                "cannot lock peer directory {}: {}",
                config.peers_dir.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = exclusive;
    Ok(Some(lock))
}

/// Acquire the peer mutation lock without changing the peer directory.
/// The peers service creates `.lock` during installation; backup only opens
/// that existing regular file read-only and holds a shared flock while taking
/// the database and peer snapshots.
fn peer_snapshot_lock(config: &AgentConfig) -> Result<Option<File>, String> {
    if !config.peers_dir.exists() {
        return Ok(None);
    }
    if !config.peers_dir.is_dir() {
        return Err(format!(
            "peer path {} is not a directory",
            config.peers_dir.display()
        ));
    }
    let lock_path = config.peers_dir.join(".lock");
    let metadata =
        fs::symlink_metadata(&lock_path).map_err(io_error("stat existing peer operation lock"))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "peer operation lock is not a regular file: {}",
            lock_path.display()
        ));
    }
    let lock = OpenOptions::new()
        .read(true)
        .open(&lock_path)
        .map_err(io_error("open existing peer operation lock read-only"))?;
    #[cfg(unix)]
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH) } != 0 {
        return Err(format!(
            "cannot acquire shared peer snapshot lock {}: {}",
            lock_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(Some(lock))
}

fn validate_backup_key(config: &AgentConfig) -> Result<(), String> {
    let metadata =
        fs::symlink_metadata(&config.backup_key_file).map_err(io_error("stat encryption key"))?;
    if !metadata.file_type().is_file() || metadata.len() == 0 {
        return Err(format!(
            "encryption key {} must be a non-empty regular file",
            config.backup_key_file.display()
        ));
    }
    Ok(())
}

fn require_restore_units_stopped(config: &AgentConfig) -> Result<(), String> {
    let mut required = vec![
        "awg-panel.service".to_owned(),
        "awg-panel-agent.service".to_owned(),
        "awg-panel-peers.service".to_owned(),
        "awg-panel-backup.service".to_owned(),
        "awg-panel-backup.timer".to_owned(),
        format!("awg-quick@{}.service", config.interface),
        format!("{}.service", config.hysteria_service),
        format!("{}.service", config.mtproto_service),
    ];
    required.sort();
    for unit in required {
        let status = Command::new(&config.systemctl_bin)
            .args(["is-active", "--quiet", &unit])
            .status()
            .map_err(|error| format!("cannot check systemd unit {unit}: {error}"))?;
        match status.code() {
            Some(3) => {}
            Some(0) => return Err(format!("stop {unit} before restoring the backup")),
            code => {
                return Err(format!(
                    "cannot verify {unit} is stopped (systemctl exit code {code:?})"
                ));
            }
        }
    }
    let optional = "mtproxyl-zapret2.service";
    let status = Command::new(&config.systemctl_bin)
        .args(["is-active", "--quiet", optional])
        .status()
        .map_err(|error| format!("cannot check systemd unit {optional}: {error}"))?;
    match status.code() {
        Some(0) => return Err(format!("stop {optional} before restoring the backup")),
        Some(3 | 4) => {}
        code => {
            return Err(format!(
                "cannot verify {optional} is stopped (systemctl exit code {code:?})"
            ));
        }
    }
    Ok(())
}

fn rewrite_socket_group(path: &Path, socket_group: i64) -> Result<(), String> {
    let contents = fs::read_to_string(path).map_err(io_error("read restored agent config"))?;
    let mut found = false;
    let mut output = String::new();
    for line in contents.lines() {
        if line
            .split_once('=')
            .is_some_and(|(key, _)| key.trim() == "SOCKET_GROUP")
        {
            if found {
                continue;
            }
            output.push_str(&format!("SOCKET_GROUP={socket_group}\n"));
            found = true;
        } else {
            output.push_str(line);
            output.push('\n');
        }
    }
    if !found {
        output.push_str(&format!("SOCKET_GROUP={socket_group}\n"));
    }
    let temporary = path.with_file_name(format!(
        ".{}.socket-group-{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(&temporary)
            .map_err(io_error("create normalized agent config"))?;
        use std::io::Write;
        file.write_all(output.as_bytes())
            .map_err(io_error("write normalized agent config"))?;
        file.sync_all()
            .map_err(io_error("sync normalized agent config"))?;
        drop(file);
        set_private_file(&temporary)?;
        fs::rename(&temporary, path).map_err(io_error("replace normalized agent config"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn archive_timestamp(now: SystemTime) -> Result<(String, u32), String> {
    let duration = now
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before Unix epoch: {error}"))?;
    let seconds = duration.as_secs() as libc::time_t;
    let mut utc: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::gmtime_r(&seconds, &mut utc) }.is_null() {
        return Err("cannot convert backup timestamp to UTC".to_owned());
    }
    Ok((
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            utc.tm_year + 1900,
            utc.tm_mon + 1,
            utc.tm_mday,
            utc.tm_hour,
            utc.tm_min,
            utc.tm_sec
        ),
        duration.subsec_nanos(),
    ))
}

fn set_private_directory(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(io_error("protect backup workspace"))?;
    }
    Ok(())
}

fn run_openssl(
    config: &AgentConfig,
    decrypt: bool,
    input: &Path,
    output: &Path,
) -> Result<(), String> {
    validate_backup_key(config)?;
    let mut command = Command::new(&config.openssl_bin);
    command.args(["enc"]);
    if decrypt {
        command.arg("-d");
    }
    command.args(["-aes-256-cbc", "-pbkdf2", "-iter", "200000"]);
    command.args([
        "-in",
        input.to_str().ok_or("invalid input path")?,
        "-out",
        output.to_str().ok_or("invalid output path")?,
    ]);
    command
        .arg("-pass")
        .arg(format!("file:{}", config.backup_key_file.display()));
    let result = command
        .output()
        .map_err(|error| format!("cannot execute OpenSSL: {error}"))?;
    if !result.status.success() {
        let detail = String::from_utf8_lossy(&result.stderr).trim().to_owned();
        return Err(if detail.is_empty() {
            format!("OpenSSL exited with {}", result.status)
        } else {
            format!("OpenSSL failed: {detail}")
        });
    }
    Ok(())
}

fn snapshot_database(source: &Path, destination: &Path) -> Result<(), String> {
    if !source.is_file() {
        return Err(format!("database {} is missing", source.display()));
    }
    let source_metadata = fs::metadata(source).map_err(io_error("stat source database"))?;
    let origin = Connection::open_with_flags(
        source,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| format!("cannot open source database: {error}"))?;
    let mut target = Connection::open(destination)
        .map_err(|error| format!("cannot create database snapshot: {error}"))?;
    {
        let backup = Backup::new(&origin, &mut target)
            .map_err(|error| format!("cannot initialize SQLite backup: {error}"))?;
        backup
            .run_to_completion(128, Duration::from_millis(20), None)
            .map_err(|error| format!("SQLite online backup failed: {error}"))?;
    }
    let integrity: String = target
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("SQLite integrity_check failed: {error}"))?;
    if integrity != "ok" {
        return Err(format!("database failed integrity_check: {integrity}"));
    }
    target
        .close()
        .map_err(|(_, error)| format!("cannot close database snapshot: {error}"))?;
    #[cfg(unix)]
    apply_metadata(
        destination,
        0o600,
        source_metadata.uid(),
        source_metadata.gid(),
    )?;
    Ok(())
}

fn add_file(
    builder: &mut Builder<GzEncoder<File>>,
    source: &Path,
    name: &str,
) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source).map_err(io_error("stat backup source"))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "backup source is not a regular file: {}",
            source.display()
        ));
    }
    builder
        .append_path_with_name(source, name)
        .map_err(io_error("add file to backup archive"))
}

fn add_directory(builder: &mut Builder<GzEncoder<File>>, name: &str) -> Result<(), String> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o700);
    header.set_cksum();
    builder
        .append_data(&mut header, name, std::io::empty())
        .map_err(io_error("add archive directory"))
}

fn add_optional_file(
    builder: &mut Builder<GzEncoder<File>>,
    source: &Path,
    name: &str,
    count: &mut usize,
) -> Result<(), String> {
    if source.exists() {
        add_file(builder, source, name)?;
        *count += 1;
    }
    Ok(())
}

fn build_archive(config: &AgentConfig, root: &Path, output: &Path) -> Result<usize, String> {
    if config.interface.is_empty()
        || config.interface.len() > 15
        || !config
            .interface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err("INTERFACE must be a valid Linux interface name".to_owned());
    }
    let file = File::create(output).map_err(io_error("create unencrypted archive"))?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);
    let mut count = 0;
    add_file(&mut builder, &root.join("panel.sqlite3"), "panel.sqlite3")?;
    count += 1;
    if config.interface_config.exists() {
        let name = format!("{}.conf", config.interface);
        add_file(&mut builder, &config.interface_config, &name)?;
        count += 1;
    }
    if config.agent_config_file.exists() {
        add_file(&mut builder, &config.agent_config_file, "agent.conf")?;
        count += 1;
    }
    add_optional_file(&mut builder, &config.panel_env, "panel.env", &mut count)?;
    let hysteria_items = [
        (&config.hysteria_config, "hysteria/config.yaml"),
        (&config.hysteria_cert, "hysteria/tls.crt"),
        (&config.hysteria_key, "hysteria/tls.key"),
    ];
    if hysteria_items.iter().any(|(path, _)| path.is_file()) {
        add_directory(&mut builder, "hysteria/")?;
        for (source, name) in hysteria_items {
            add_optional_file(&mut builder, source, name, &mut count)?;
        }
    }
    if config.telemt_config.is_file() {
        add_directory(&mut builder, "telemt/")?;
        add_optional_file(
            &mut builder,
            &config.telemt_config,
            "telemt/telemt.toml",
            &mut count,
        )?;
    }
    if config.mtproxyl_config.is_file() {
        add_directory(&mut builder, "mtproxyl-zapret2/")?;
        add_optional_file(
            &mut builder,
            &config.mtproxyl_config,
            "mtproxyl-zapret2/mtproto.conf",
            &mut count,
        )?;
    }
    if config.mtproxyl_sysctl.is_file() {
        add_directory(&mut builder, "sysctl/")?;
        add_optional_file(
            &mut builder,
            &config.mtproxyl_sysctl,
            "sysctl/99-mtproxyl-zapret2.conf",
            &mut count,
        )?;
    }
    if config.peers_dir.is_dir() {
        let mut peers = fs::read_dir(&config.peers_dir)
            .map_err(io_error("read peer directory"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(io_error("read peer directory entry"))?;
        peers.sort_by_key(|entry| entry.file_name());
        add_directory(&mut builder, "panel-peers/")?;
        for entry in peers {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == ".lock" {
                continue;
            }
            if !(name.ends_with(".conf") || name.ends_with(".conf.disabled"))
                || name.contains('/')
                || name.contains('\\')
            {
                continue;
            }
            let path = entry.path();
            add_file(&mut builder, &path, &format!("panel-peers/{name}"))?;
            count += 1;
        }
    }
    builder
        .into_inner()
        .map_err(io_error("finish archive"))?
        .finish()
        .map_err(io_error("finish compressed archive"))?;
    Ok(count)
}

pub fn create(config: &AgentConfig) -> Result<serde_json::Value, String> {
    validate_backup_key(config)?;
    let scratch = Scratch::new(&config.backup_dir)?;
    let payload = scratch.0.join("payload");
    fs::create_dir(&payload).map_err(io_error("create backup payload"))?;
    let plain = scratch.0.join("snapshot.tar.gz");
    let entries = {
        let _peer_lock = peer_snapshot_lock(config)?;
        snapshot_database(&config.backup_source_db, &payload.join("panel.sqlite3"))?;
        build_archive(config, &payload, &plain)?
    };
    let (legacy_stamp, nanos) = archive_timestamp(SystemTime::now())?;
    let stamp = format!("{legacy_stamp}_{nanos:09}-{}", std::process::id());
    let destination = config
        .backup_dir
        .join(format!("awg-panel-{stamp}.tar.gz.enc"));
    let temporary = scratch.0.join("encrypted.part");
    let result = (|| {
        run_openssl(config, false, &plain, &temporary)?;
        set_private_file(&temporary)?;
        File::open(&temporary)
            .and_then(|file| file.sync_all())
            .map_err(io_error("sync encrypted backup"))?;
        let verified = scratch.0.join("verified.tar.gz");
        run_openssl(config, true, &temporary, &verified)?;
        let verified_entries = validate_archive(&verified, config)?;
        if verified_entries != entries {
            return Err("backup verification entry count mismatch".to_owned());
        }
        fs::rename(&temporary, &destination).map_err(io_error("publish encrypted backup"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        let _ = fs::remove_file(&destination);
    }
    result?;
    let mut archives = encrypted_archives(&config.backup_dir)?;
    archives.sort();
    let excess = archives
        .len()
        .saturating_sub(config.backup_retention as usize);
    for old in archives.iter().take(excess) {
        fs::remove_file(old).map_err(io_error("remove expired backup"))?;
    }
    let size = fs::metadata(&destination)
        .map_err(io_error("stat encrypted backup"))?
        .len();
    Ok(
        serde_json::json!({"archive":destination,"bytes":size,"entries":entries,"verified_entries":entries,"retained":archives.len().saturating_sub(excess)}),
    )
}

fn encrypted_archives(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    if !directory.exists() {
        return Ok(paths);
    }
    for entry in fs::read_dir(directory).map_err(io_error("list backup directory"))? {
        let entry = entry.map_err(io_error("read backup directory entry"))?;
        let metadata =
            fs::symlink_metadata(entry.path()).map_err(io_error("stat backup archive"))?;
        if metadata.file_type().is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with("awg-panel-")
            && entry.file_name().to_string_lossy().ends_with(".tar.gz.enc")
        {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn safe_relative(path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(format!("unsafe archive path: {}", path.display()));
    }
    Ok(path.to_path_buf())
}

fn validate_archive(path: &Path, config: &AgentConfig) -> Result<usize, String> {
    let file = File::open(path).map_err(io_error("open archive"))?;
    if file.metadata().map_err(io_error("stat archive"))?.len() > MAX_ARCHIVE_BYTES {
        return Err("archive exceeds size limit".to_owned());
    }
    let mut archive = Archive::new(GzDecoder::new(file));
    let mut seen = BTreeSet::new();
    let mut count = 0;
    let mut total_size = 0_u64;
    for item in archive
        .entries()
        .map_err(io_error("read archive entries"))?
    {
        let entry = item.map_err(io_error("read archive entry"))?;
        let path = safe_relative(&entry.path().map_err(io_error("read archive path"))?)?;
        let name = path.to_string_lossy().replace('\\', "/");
        if !seen.insert(name.clone()) {
            return Err(format!("duplicate archive path: {name}"));
        }
        if !entry.header().entry_type().is_file() && !entry.header().entry_type().is_dir() {
            return Err(format!("unsupported archive entry type: {name}"));
        }
        if entry.size() > MAX_ENTRY_BYTES {
            return Err(format!("archive entry exceeds size limit: {name}"));
        }
        total_size = total_size.saturating_add(entry.size());
        if total_size > MAX_ARCHIVE_BYTES {
            return Err("archive expanded size exceeds limit".to_owned());
        }
        let valid = name == "panel.sqlite3"
            || name == "agent.conf"
            || name == "panel.env"
            || name == format!("{}.conf", config.interface)
            || name == "panel-peers"
            || name == "panel-peers/"
            || name == "hysteria"
            || name == "hysteria/"
            || name == "hysteria/config.yaml"
            || name == "hysteria/tls.crt"
            || name == "hysteria/tls.key"
            || name == "telemt"
            || name == "telemt/"
            || name == "telemt/telemt.toml"
            || name == "mtproxyl-zapret2"
            || name == "mtproxyl-zapret2/"
            || name == "mtproxyl-zapret2/mtproto.conf"
            || name == "sysctl"
            || name == "sysctl/"
            || name == "sysctl/99-mtproxyl-zapret2.conf"
            || (name.starts_with("panel-peers/")
                && (name.ends_with(".conf") || name.ends_with(".conf.disabled"))
                && name[12..]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')));
        if !valid {
            return Err(format!("unexpected archive entry: {name}"));
        }
        if entry.header().entry_type().is_file() {
            count += 1;
        }
    }
    if !seen.contains("panel.sqlite3") {
        return Err("archive does not contain panel.sqlite3".to_owned());
    }
    Ok(count)
}

fn set_private_file(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(io_error("set file permissions"))?;
    }
    Ok(())
}

fn apply_metadata(path: &Path, mode: u32, uid: u32, gid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0 {
            chown(path, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|error| {
                format!("cannot restore owner/group for {}: {error}", path.display())
            })?;
        }
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777))
            .map_err(io_error("restore file permissions"))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode, uid, gid);
    Ok(())
}

fn owner_ids(account: &str) -> Result<(u32, u32), String> {
    #[cfg(test)]
    {
        let _ = account;
        Ok((unsafe { libc::geteuid() }, unsafe { libc::getegid() }))
    }
    #[cfg(not(test))]
    {
        let user = User::from_name(account)
            .map_err(|error| format!("cannot look up restore user {account}: {error}"))?
            .ok_or_else(|| format!("restore user {account} does not exist"))?;
        let group = Group::from_name(account)
            .map_err(|error| format!("cannot look up restore group {account}: {error}"))?
            .ok_or_else(|| format!("restore group {account} does not exist"))?;
        Ok((user.uid.as_raw(), group.gid.as_raw()))
    }
}

fn insert_target(
    targets: &mut BTreeMap<PathBuf, StagedFile>,
    target: PathBuf,
    mut staged: StagedFile,
    owner: &str,
) -> Result<(), String> {
    if targets.contains_key(&target) {
        return Err(format!("duplicate restore target: {}", target.display()));
    }
    (staged.uid, staged.gid) = owner_ids(owner)?;
    targets.insert(target, staged);
    Ok(())
}

fn restore_snapshot(target: &Path, snapshot: &StagedFile) -> Result<(), String> {
    let temporary = target.with_file_name(format!(
        ".{}.rollback-{}.tmp",
        target.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let result = (|| {
        let mut input = File::open(&snapshot.path).map_err(io_error("open rollback snapshot"))?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut output = options
            .open(&temporary)
            .map_err(io_error("create rollback temporary file"))?;
        std::io::copy(&mut input, &mut output).map_err(io_error("copy rollback snapshot"))?;
        output
            .sync_all()
            .map_err(io_error("sync rollback temporary file"))?;
        drop(output);
        apply_metadata(&temporary, snapshot.mode, snapshot.uid, snapshot.gid)?;
        fs::rename(&temporary, target).map_err(io_error("restore original file"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn ensure_safe_directory(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!(
                    "restore path contains a symlink or non-directory: {}",
                    current.display()
                ));
            }
        }
    }
    fs::create_dir_all(path).map_err(io_error("create restore directory"))
}

pub fn restore(config: &AgentConfig, archive_path: &Path) -> Result<serde_json::Value, String> {
    #[cfg(not(test))]
    if unsafe { libc::geteuid() } != 0 {
        return Err("restore must be run as root".to_owned());
    }
    require_restore_units_stopped(config)?;
    let _peer_lock = peer_directory_lock(config, true)?;
    let archive_metadata =
        fs::symlink_metadata(archive_path).map_err(io_error("stat restore archive"))?;
    if !archive_metadata.file_type().is_file() || archive_metadata.len() > MAX_ARCHIVE_BYTES {
        return Err("restore archive must be a regular file within the size limit".to_owned());
    }
    if config.interface.is_empty()
        || config.interface.len() > 15
        || !config
            .interface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err("INTERFACE must be a valid Linux interface name".to_owned());
    }
    let scratch = Scratch::new(&config.backup_dir)?;
    let plain = scratch.0.join("restore.tar.gz");
    run_openssl(config, true, archive_path, &plain)?;
    validate_archive(&plain, config)?;
    let extract = scratch.0.join("extract");
    fs::create_dir(&extract).map_err(io_error("create restore staging directory"))?;
    let file = File::open(&plain).map_err(io_error("open decrypted archive"))?;
    let mut archive = Archive::new(GzDecoder::new(file));
    let mut files = BTreeMap::<PathBuf, StagedFile>::new();
    let mut has_peer_snapshot = false;
    for item in archive
        .entries()
        .map_err(io_error("read archive entries"))?
    {
        let mut entry = item.map_err(io_error("read archive entry"))?;
        let relative = safe_relative(&entry.path().map_err(io_error("read archive path"))?)?;
        if entry.header().entry_type().is_dir() {
            if relative == Path::new("panel-peers") {
                has_peer_snapshot = true;
            }
            continue;
        }
        let mode = if relative == Path::new("telemt/telemt.toml") {
            0o640
        } else {
            0o600
        };
        let staged = extract.join(&relative);
        if let Some(parent) = staged.parent() {
            fs::create_dir_all(parent).map_err(io_error("create staged directory"))?;
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(io_error("create staged restore file"))?;
        std::io::copy(&mut entry, &mut output).map_err(io_error("extract archive file"))?;
        output
            .sync_all()
            .map_err(io_error("sync staged restore file"))?;
        set_private_file(&staged)?;
        files.insert(
            relative,
            StagedFile {
                path: staged,
                mode,
                uid: 0,
                gid: 0,
            },
        );
    }
    let database = extract.join("panel.sqlite3");
    let db = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("restored database is invalid: {error}"))?;
    let integrity: String = db
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("restored database integrity_check failed: {error}"))?;
    if integrity != "ok" {
        return Err(format!(
            "restored database failed integrity_check: {integrity}"
        ));
    }
    drop(db);

    let mut targets = BTreeMap::<PathBuf, StagedFile>::new();
    let database_file = files
        .remove(Path::new("panel.sqlite3"))
        .ok_or("archive database metadata is missing")?;
    insert_target(
        &mut targets,
        config.backup_source_db.clone(),
        StagedFile {
            mode: 0o600,
            ..database_file
        },
        "awg-panel",
    )?;
    if let Some(staged) = files.remove(Path::new("agent.conf")) {
        rewrite_socket_group(&staged.path, config.socket_group)?;
        insert_target(
            &mut targets,
            config.agent_config_file.clone(),
            staged,
            "root",
        )?;
    }
    if let Some(staged) = files.remove(Path::new("panel.env")) {
        insert_target(&mut targets, config.panel_env.clone(), staged, "root")?;
    }
    let interface_name = format!("{}.conf", config.interface);
    if let Some(staged) = files.remove(Path::new(&interface_name)) {
        insert_target(
            &mut targets,
            config.interface_config.clone(),
            staged,
            "root",
        )?;
    }
    for (member, target) in [
        ("hysteria/config.yaml", config.hysteria_config.clone()),
        ("hysteria/tls.crt", config.hysteria_cert.clone()),
        ("hysteria/tls.key", config.hysteria_key.clone()),
        ("telemt/telemt.toml", config.telemt_config.clone()),
        (
            "mtproxyl-zapret2/mtproto.conf",
            config.mtproxyl_config.clone(),
        ),
        (
            "sysctl/99-mtproxyl-zapret2.conf",
            config.mtproxyl_sysctl.clone(),
        ),
    ] {
        if let Some(staged) = files.remove(Path::new(member)) {
            let owner = if member == "telemt/telemt.toml" {
                "telemt"
            } else {
                "root"
            };
            insert_target(&mut targets, target, staged, owner)?;
        }
    }
    let mut peer_targets = BTreeMap::new();
    for (relative, staged) in files {
        if let Ok(name) = relative.strip_prefix("panel-peers") {
            if let Some(file_name) = name.file_name() {
                let target = config.peers_dir.join(file_name);
                let mut staged = staged;
                (staged.uid, staged.gid) = owner_ids("root")?;
                if peer_targets.insert(target.clone(), staged).is_some() {
                    return Err(format!("duplicate restore target: {}", target.display()));
                }
            }
        }
    }
    let mut all_targets = targets.clone();
    for (target, staged) in &peer_targets {
        if all_targets.insert(target.clone(), staged.clone()).is_some() {
            return Err(format!("duplicate restore target: {}", target.display()));
        }
    }
    for target in all_targets.keys() {
        if let Some(parent) = target.parent() {
            ensure_safe_directory(parent)?;
        }
        if let Ok(metadata) = fs::symlink_metadata(target) {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(format!(
                    "restore target is not a regular file: {}",
                    target.display()
                ));
            }
        }
    }
    let mut originals = BTreeMap::<PathBuf, Option<StagedFile>>::new();
    let mut peer_old = Vec::new();
    if has_peer_snapshot && config.peers_dir.is_dir() {
        for entry in
            fs::read_dir(&config.peers_dir).map_err(io_error("read existing peer directory"))?
        {
            let entry = entry.map_err(io_error("read existing peer entry"))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if (name.ends_with(".conf") || name.ends_with(".conf.disabled"))
                && entry
                    .file_type()
                    .map_err(io_error("stat peer entry"))?
                    .is_file()
            {
                peer_old.push(entry.path());
            }
        }
    }
    for target in all_targets.keys().chain(peer_old.iter()) {
        if originals.contains_key(target) {
            continue;
        }
        let snapshot = if target.exists() {
            let copy = scratch.0.join(format!("original-{}", originals.len()));
            fs::copy(target, &copy).map_err(io_error("snapshot existing restore target"))?;
            #[cfg(unix)]
            let metadata =
                fs::metadata(target).map_err(io_error("stat existing restore target"))?;
            #[cfg(unix)]
            let (mode, uid, gid) = (metadata.mode() & 0o777, metadata.uid(), metadata.gid());
            #[cfg(not(unix))]
            let (mode, uid, gid) = (0o600, 0, 0);
            Some(StagedFile {
                path: copy,
                mode,
                uid,
                gid,
            })
        } else {
            None
        };
        originals.insert(target.clone(), snapshot);
    }
    let mut changed = Vec::new();
    let commit: Result<(), String> = (|| {
        for (target, staged) in all_targets.iter() {
            let temporary = target.with_file_name(format!(
                ".{}.restore-{}-{}.tmp",
                target.file_name().unwrap_or_default().to_string_lossy(),
                std::process::id(),
                changed.len()
            ));
            let stage_result = (|| {
                let mut input =
                    File::open(&staged.path).map_err(io_error("open staged restore target"))?;
                let mut output = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temporary)
                    .map_err(io_error("create temporary restore target"))?;
                std::io::copy(&mut input, &mut output)
                    .map_err(io_error("copy staged restore target"))?;
                output
                    .sync_all()
                    .map_err(io_error("sync temporary restore target"))?;
                drop(output);
                apply_metadata(&temporary, staged.mode, staged.uid, staged.gid)
            })();
            if let Err(error) = stage_result {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
            if let Err(error) = fs::rename(&temporary, target) {
                let _ = fs::remove_file(&temporary);
                return Err(format!("cannot install restored file: {error}"));
            }
            changed.push(target.clone());
        }
        for old in peer_old {
            if !peer_targets.contains_key(&old) {
                fs::remove_file(&old).map_err(io_error("remove stale peer drop-in"))?;
                changed.push(old);
            }
        }
        Ok(())
    })();
    if let Err(error) = commit {
        let mut rollback_errors = Vec::new();
        for target in changed.iter().rev() {
            match originals.get(target).and_then(|value| value.as_ref()) {
                Some(snapshot) => {
                    if let Err(rollback_error) = restore_snapshot(target, snapshot) {
                        rollback_errors.push(format!("{}: {rollback_error}", target.display()));
                    }
                }
                None => {
                    if let Err(rollback_error) = fs::remove_file(target) {
                        if rollback_error.kind() != std::io::ErrorKind::NotFound {
                            rollback_errors.push(format!("{}: {rollback_error}", target.display()));
                        }
                    }
                }
            }
        }
        if rollback_errors.is_empty() {
            return Err(format!(
                "restore failed; original files were restored: {error}"
            ));
        }
        return Err(format!(
            "restore failed: {error}; rollback errors: {}",
            rollback_errors.join("; ")
        ));
    }
    Ok(
        serde_json::json!({"restored":true,"database":config.backup_source_db,"interface_config":config.interface_config,"peer_files":peer_targets.len()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    fn fixture() -> (AgentConfig, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "awg-backup-test-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let config = AgentConfig::from_values(BTreeMap::from([
            (
                "BACKUP_SOURCE_DB".into(),
                root.join("panel.sqlite3").display().to_string(),
            ),
            (
                "BACKUP_DIR".into(),
                root.join("backups").display().to_string(),
            ),
            (
                "BACKUP_KEY_FILE".into(),
                root.join("backup.key").display().to_string(),
            ),
            (
                "INTERFACE_CONFIG".into(),
                root.join("awg0.conf").display().to_string(),
            ),
            ("PEERS_DIR".into(), root.join("peers").display().to_string()),
            ("OPENSSL_BIN".into(), "/usr/bin/openssl".into()),
            (
                "PANEL_ENV".into(),
                root.join("panel.env").display().to_string(),
            ),
            (
                "HYSTERIA_CONFIG".into(),
                root.join("hysteria.yaml").display().to_string(),
            ),
            (
                "HYSTERIA_CERT".into(),
                root.join("tls.crt").display().to_string(),
            ),
            (
                "HYSTERIA_KEY".into(),
                root.join("tls.key").display().to_string(),
            ),
            (
                "TELEMT_CONFIG".into(),
                root.join("telemt.toml").display().to_string(),
            ),
            (
                "MTPROXYL_CONFIG".into(),
                root.join("mtproto.conf").display().to_string(),
            ),
            (
                "MTPROXYL_SYSCTL".into(),
                root.join("mtproto-sysctl.conf").display().to_string(),
            ),
        ]))
        .unwrap();
        let mut config = config;
        config.agent_config_file = root.join("agent.conf");
        let systemctl = root.join("systemctl");
        fs::write(&systemctl, "#!/bin/sh\nexit 3\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o755)).unwrap();
        }
        config.systemctl_bin = systemctl;
        (config, root)
    }

    #[test]
    fn backup_key_must_be_nonempty_regular_file() {
        let (config, root) = fixture();
        assert!(validate_backup_key(&config).is_err());
        fs::write(&config.backup_key_file, b"key\n").unwrap();
        assert!(validate_backup_key(&config).is_ok());
        fs::write(&config.backup_key_file, b"").unwrap();
        assert!(validate_backup_key(&config).is_err());
        fs::remove_file(&config.backup_key_file).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("missing-key"), &config.backup_key_file).unwrap();
        #[cfg(unix)]
        assert!(validate_backup_key(&config).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn shared_peer_snapshot_lock_never_creates_lock_file() {
        let (config, root) = fixture();
        fs::create_dir_all(&config.peers_dir).unwrap();
        let lock_path = config.peers_dir.join(".lock");
        assert!(peer_snapshot_lock(&config).is_err());
        assert!(!lock_path.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn backup_waits_for_exclusive_peer_mutation_lock_before_snapshot() {
        use std::sync::mpsc;
        use std::time::Duration;

        if !Path::new("/usr/bin/openssl").is_file() {
            return;
        }
        let (config, root) = fixture();
        fs::write(&config.backup_key_file, b"backup-test-key\n").unwrap();
        let db = Connection::open(&config.backup_source_db).unwrap();
        db.execute_batch(
            "CREATE TABLE lock_probe(value TEXT); INSERT INTO lock_probe VALUES ('snapshot');",
        )
        .unwrap();
        drop(db);
        fs::create_dir_all(&config.peers_dir).unwrap();
        let lock_path = config.peers_dir.join(".lock");
        fs::write(&lock_path, b"").unwrap();
        let exclusive = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_EX) },
            0
        );

        let (started_tx, started_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let worker_config = config.clone();
        let worker = std::thread::spawn(move || {
            let _ = started_tx.send(());
            let result = create(&worker_config);
            let _ = finished_tx.send(result);
        });
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("backup worker did not start");
        assert!(
            finished_rx
                .recv_timeout(Duration::from_millis(150))
                .is_err()
        );

        drop(exclusive);
        let result = finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("backup did not resume after exclusive peer lock was released")
            .unwrap();
        worker.join().unwrap();
        assert!(Path::new(result["archive"].as_str().unwrap()).is_file());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_unexpected_archive_members() {
        let (config, root) = fixture();
        let path = root.join("bad.tar.gz");
        let encoder = GzEncoder::new(File::create(&path).unwrap(), Compression::default());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o600);
        header.set_cksum();
        builder
            .append_data(&mut header, "unexpected", &b"x"[..])
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
        assert!(validate_archive(&path, &config).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_symlink_archive_members() {
        let (config, root) = fixture();
        let path = root.join("symlink.tar.gz");
        let encoder = GzEncoder::new(File::create(&path).unwrap(), Compression::default());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_cksum();
        builder
            .append_link(&mut header, "panel.sqlite3", "../../outside")
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
        assert!(validate_archive(&path, &config).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_absolute_and_parent_paths() {
        assert!(safe_relative(Path::new("../outside")).is_err());
        assert!(safe_relative(Path::new("/etc/passwd")).is_err());
        assert!(safe_relative(Path::new("panel.sqlite3")).is_ok());
    }

    #[test]
    fn archive_names_keep_legacy_utc_prefix() {
        assert_eq!(
            archive_timestamp(UNIX_EPOCH).unwrap(),
            ("19700101-000000".to_owned(), 0)
        );
    }

    #[test]
    fn rollback_restores_file_contents_and_mode() {
        let (_config, root) = fixture();
        let target = root.join("restore-target");
        let snapshot_path = root.join("original-copy");
        fs::write(&target, "original\n").unwrap();
        fs::copy(&target, &snapshot_path).unwrap();
        let metadata = fs::metadata(&target).unwrap();
        #[cfg(unix)]
        let (mode, uid, gid) = (metadata.mode() & 0o777, metadata.uid(), metadata.gid());
        #[cfg(not(unix))]
        let (mode, uid, gid) = (0o600, 0, 0);
        fs::write(&target, "changed\n").unwrap();
        restore_snapshot(
            &target,
            &StagedFile {
                path: snapshot_path,
                mode,
                uid,
                gid,
            },
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");
        #[cfg(unix)]
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, mode);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn restored_agent_config_uses_current_socket_group_and_deduplicates_key() {
        let (_config, root) = fixture();
        let path = root.join("agent.conf");
        fs::write(
            &path,
            "SOCKET_GROUP=10001\nMTPROTO_API_TOKEN=secret\nSOCKET_GROUP=10002\n",
        )
        .unwrap();
        rewrite_socket_group(&path, 23456).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert_eq!(contents.matches("SOCKET_GROUP=").count(), 1);
        assert!(contents.contains("SOCKET_GROUP=23456\n"));
        assert!(contents.contains("MTPROTO_API_TOKEN=secret\n"));
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_when_required_systemd_unit_is_active() {
        let (config, root) = fixture();
        fs::write(
            &config.systemctl_bin,
            "#!/bin/sh\n[ \"$3\" = awg-panel.service ] && exit 0\nexit 3\n",
        )
        .unwrap();
        assert!(
            require_restore_units_stopped(&config)
                .unwrap_err()
                .contains("stop awg-panel.service")
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn restore_allows_missing_optional_mtproxyl_unit() {
        let (config, root) = fixture();
        fs::write(
            &config.systemctl_bin,
            "#!/bin/sh\n[ \"$3\" = mtproxyl-zapret2.service ] && exit 4\nexit 3\n",
        )
        .unwrap();
        assert!(require_restore_units_stopped(&config).is_ok());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn restore_without_peer_snapshot_keeps_existing_peer_dropins() {
        if !Path::new("/usr/bin/openssl").is_file() {
            return;
        }
        let (config, root) = fixture();
        fs::write(&config.backup_key_file, "test-backup-password\n").unwrap();
        let db = Connection::open(&config.backup_source_db).unwrap();
        db.execute_batch("CREATE TABLE sample(value TEXT); INSERT INTO sample VALUES ('backup');")
            .unwrap();
        drop(db);
        let report = create(&config).unwrap();
        let archive = PathBuf::from(report["archive"].as_str().unwrap());
        fs::create_dir_all(&config.peers_dir).unwrap();
        fs::write(config.peers_dir.join("current.conf"), "current-peer\n").unwrap();
        restore(&config, &archive).unwrap();
        assert_eq!(
            fs::read_to_string(config.peers_dir.join("current.conf")).unwrap(),
            "current-peer\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn encrypted_backup_restores_database_interface_and_peer_dropins() {
        if !Path::new("/usr/bin/openssl").is_file() {
            return;
        }
        let (config, root) = fixture();
        fs::write(&config.backup_key_file, "test-backup-password\n").unwrap();
        fs::write(&config.interface_config, "interface-before\n").unwrap();
        for (path, content) in [
            (
                &config.agent_config_file,
                "agent-before\nSOCKET_GROUP=10001\n",
            ),
            (&config.panel_env, "SESSION_SECRET=before\n"),
            (&config.hysteria_config, "hysteria-before\n"),
            (&config.hysteria_cert, "certificate-before\n"),
            (&config.hysteria_key, "private-key-before\n"),
            (&config.telemt_config, "telemt-before\n"),
            (&config.mtproxyl_config, "mtproxy-before\n"),
            (&config.mtproxyl_sysctl, "sysctl-before\n"),
        ] {
            fs::write(path, content).unwrap();
        }
        fs::create_dir_all(&config.peers_dir).unwrap();
        fs::write(config.peers_dir.join("alice.conf"), "peer-before\n").unwrap();
        fs::write(
            config.peers_dir.join("bob.conf.disabled"),
            "disabled-peer-before\n",
        )
        .unwrap();
        fs::write(config.peers_dir.join(".lock"), "lock\n").unwrap();
        let db = Connection::open(&config.backup_source_db).unwrap();
        db.execute_batch("CREATE TABLE sample(value TEXT); INSERT INTO sample VALUES ('before');")
            .unwrap();
        drop(db);

        let report = create(&config).unwrap();
        let archive = PathBuf::from(report["archive"].as_str().unwrap());
        assert!(archive.is_file());
        assert_eq!(report["entries"], 12);
        fs::write(&config.interface_config, "interface-after\n").unwrap();
        for (path, content) in [
            (&config.agent_config_file, "agent-after\n"),
            (&config.panel_env, "SESSION_SECRET=after\n"),
            (&config.hysteria_config, "hysteria-after\n"),
            (&config.hysteria_cert, "certificate-after\n"),
            (&config.hysteria_key, "private-key-after\n"),
            (&config.telemt_config, "telemt-after\n"),
            (&config.mtproxyl_config, "mtproxy-after\n"),
            (&config.mtproxyl_sysctl, "sysctl-after\n"),
        ] {
            fs::write(path, content).unwrap();
        }
        fs::write(config.peers_dir.join("alice.conf"), "peer-after\n").unwrap();
        fs::write(
            config.peers_dir.join("bob.conf.disabled"),
            "disabled-peer-after\n",
        )
        .unwrap();
        fs::write(config.peers_dir.join("stale.conf"), "stale\n").unwrap();
        fs::write(
            config.peers_dir.join("stale.conf.disabled"),
            "stale-disabled\n",
        )
        .unwrap();
        let db = Connection::open(&config.backup_source_db).unwrap();
        db.execute("UPDATE sample SET value='after'", []).unwrap();
        drop(db);

        restore(&config, &archive).unwrap();
        assert_eq!(
            fs::read_to_string(&config.interface_config).unwrap(),
            "interface-before\n"
        );
        for (path, content) in [
            (
                &config.agent_config_file,
                "agent-before\nSOCKET_GROUP=10001\n",
            ),
            (&config.panel_env, "SESSION_SECRET=before\n"),
            (&config.hysteria_config, "hysteria-before\n"),
            (&config.hysteria_cert, "certificate-before\n"),
            (&config.hysteria_key, "private-key-before\n"),
            (&config.telemt_config, "telemt-before\n"),
            (&config.mtproxyl_config, "mtproxy-before\n"),
            (&config.mtproxyl_sysctl, "sysctl-before\n"),
        ] {
            assert_eq!(fs::read_to_string(path).unwrap(), content);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&config.backup_source_db)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&config.telemt_config)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o640
            );
            assert_eq!(
                fs::metadata(&config.panel_env)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::read_to_string(config.peers_dir.join("alice.conf")).unwrap(),
            "peer-before\n"
        );
        assert_eq!(
            fs::read_to_string(config.peers_dir.join("bob.conf.disabled")).unwrap(),
            "disabled-peer-before\n"
        );
        assert!(!config.peers_dir.join("stale.conf").exists());
        assert!(!config.peers_dir.join("stale.conf.disabled").exists());
        assert_eq!(
            fs::read_to_string(config.peers_dir.join(".lock")).unwrap(),
            "lock\n"
        );
        let db = Connection::open(&config.backup_source_db).unwrap();
        let value: String = db
            .query_row("SELECT value FROM sample", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "before");
        let _ = fs::remove_dir_all(root);
    }
}
