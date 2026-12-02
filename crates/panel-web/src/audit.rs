use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;

/// File audit sink compatible with the Python panel's single-line format.
/// Opening on each write also follows a rotated/replaced log file, matching
/// WatchedFileHandler's behavior without keeping a stale descriptor.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    path: Option<PathBuf>,
}

impl AuditLogger {
    pub fn new(path: impl Into<String>) -> Self {
        let path = path.into();
        Self {
            path: (!path.is_empty()).then(|| PathBuf::from(path)),
        }
    }

    pub fn setup(&self) -> io::Result<()> {
        if let Some(path) = &self.path
            && let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        Ok(())
    }

    pub fn record(&self, event: &str, ip: &str, fields: &[(&str, String)]) {
        let Some(path) = &self.path else {
            return;
        };
        let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) else {
            return;
        };
        let mut line = format!("{} {} ip={}", utc_timestamp(), clean(event), clean(ip));
        for (key, value) in fields {
            line.push(' ');
            line.push_str(&clean(key));
            line.push('=');
            let value: String = value.chars().take(40).collect();
            line.push_str(&clean(&value));
        }
        line.push('\n');
        let _ = file.write_all(line.as_bytes());
    }
}

fn clean(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '_'
            } else {
                character
            }
        })
        .collect()
}

fn utc_timestamp() -> String {
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    let mut broken_down = unsafe { std::mem::zeroed::<libc::tm>() };
    let result = unsafe { libc::gmtime_r(&now, &mut broken_down) };
    if result.is_null() {
        return "1970-01-01T00:00:00".to_owned();
    }
    let format = b"%Y-%m-%dT%H:%M:%S\0";
    let mut buffer = [0_i8; 32];
    let length = unsafe {
        libc::strftime(
            buffer.as_mut_ptr(),
            buffer.len(),
            format.as_ptr().cast(),
            &broken_down,
        )
    };
    if length == 0 {
        return "1970-01-01T00:00:00".to_owned();
    }
    let bytes = buffer[..length]
        .iter()
        .map(|byte| *byte as u8)
        .collect::<Vec<_>>();
    String::from_utf8(bytes).unwrap_or_else(|_| "1970-01-01T00:00:00".to_owned())
}

#[cfg(test)]
mod tests {
    use super::AuditLogger;

    #[test]
    fn writes_python_compatible_single_line_records_and_tracks_replaced_file() {
        let root = std::env::temp_dir().join(format!("panel-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("logs/panel.log");
        let logger = AuditLogger::new(path.display().to_string());
        logger.setup().unwrap();
        logger.record("LOGIN_OK", "127.0.0.1", &[("user", "operator".to_owned())]);
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(first.contains(" LOGIN_OK ip=127.0.0.1 user=operator\n"));

        std::fs::rename(&path, root.join("logs/panel.log.1")).unwrap();
        logger.record("FAILED_LOGIN", "127.0.0.2", &[]);
        let second = std::fs::read_to_string(&path).unwrap();
        assert!(second.contains(" FAILED_LOGIN ip=127.0.0.2\n"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn empty_path_disables_audit_without_io() {
        let logger = AuditLogger::new("");
        logger.setup().unwrap();
        logger.record("LOGIN_OK", "127.0.0.1", &[]);
    }
}
