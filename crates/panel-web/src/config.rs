use std::collections::BTreeMap;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("SESSION_SECRET must be at least 32 characters")]
    ShortSessionSecret,
    #[error("ADMIN_PASSWORD must be set on first startup")]
    MissingInitialPassword,
    #[error("{0} must be an integer")]
    InvalidInteger(&'static str),
    #[error("{0} must be between 1 and 60")]
    IntegerOutOfRange(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelConfig {
    pub database_path: PathBuf,
    pub session_secret: String,
    pub admin_login: String,
    pub admin_password: Option<String>,
    pub agent_socket: PathBuf,
    pub agent_timeout: u64,
    pub audit_log: String,
}

impl PanelConfig {
    pub fn load() -> Result<Self, ConfigError> {
        let keys = [
            "DATA_DIR",
            "SESSION_SECRET",
            "ADMIN_PASSWORD",
            "ADMIN_LOGIN",
            "AGENT_SOCKET",
            "AGENT_TIMEOUT",
            "AUDIT_LOG",
        ];
        let values = keys
            .into_iter()
            .filter_map(|key| std::env::var(key).ok().map(|value| (key.to_owned(), value)))
            .collect();
        Self::from_values(values)
    }

    pub fn from_values(values: BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let data_dir = PathBuf::from(value(&values, "DATA_DIR", "/var/lib/awg-panel"));
        let database_path = data_dir.join("panel.sqlite3");
        let session_secret = value(&values, "SESSION_SECRET", "").to_owned();
        if session_secret.chars().count() < 32 {
            return Err(ConfigError::ShortSessionSecret);
        }
        let admin_password = values
            .get("ADMIN_PASSWORD")
            .cloned()
            .filter(|v| !v.is_empty());
        if admin_password.is_none() && !database_path.exists() {
            return Err(ConfigError::MissingInitialPassword);
        }
        let agent_timeout = value(&values, "AGENT_TIMEOUT", "5")
            .trim()
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidInteger("AGENT_TIMEOUT"))?;
        if !(1..=60).contains(&agent_timeout) {
            return Err(ConfigError::IntegerOutOfRange("AGENT_TIMEOUT"));
        }
        Ok(Self {
            database_path,
            session_secret,
            admin_login: value(&values, "ADMIN_LOGIN", "admin").to_owned(),
            admin_password,
            agent_socket: PathBuf::from(value(
                &values,
                "AGENT_SOCKET",
                "/run/awg-panel/agent.sock",
            )),
            agent_timeout,
            audit_log: value(&values, "AUDIT_LOG", "").to_owned(),
        })
    }
}

fn value<'a>(values: &'a BTreeMap<String, String>, key: &str, default: &'a str) -> &'a str {
    values.get(key).map(String::as_str).unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::{ConfigError, PanelConfig};

    fn values() -> BTreeMap<String, String> {
        BTreeMap::from([("SESSION_SECRET".to_owned(), "s".repeat(32))])
    }

    #[test]
    fn defaults_match_python_panel_settings() {
        let mut values = values();
        values.insert("ADMIN_PASSWORD".to_owned(), "initial-password".to_owned());
        let config = PanelConfig::from_values(values).unwrap();
        assert_eq!(
            config.database_path,
            PathBuf::from("/var/lib/awg-panel/panel.sqlite3")
        );
        assert_eq!(config.admin_login, "admin");
        assert_eq!(
            config.agent_socket,
            PathBuf::from("/run/awg-panel/agent.sock")
        );
        assert_eq!(config.agent_timeout, 5);
        assert_eq!(config.audit_log, "");
    }

    #[test]
    fn rejects_short_session_secret_and_invalid_agent_timeout() {
        let mut short_secret = values();
        short_secret.insert("SESSION_SECRET".to_owned(), "short".to_owned());
        assert_eq!(
            PanelConfig::from_values(short_secret),
            Err(ConfigError::ShortSessionSecret)
        );

        let mut invalid_timeout = values();
        invalid_timeout.insert("AGENT_TIMEOUT".to_owned(), "61".to_owned());
        invalid_timeout.insert("ADMIN_PASSWORD".to_owned(), "initial-password".to_owned());
        assert_eq!(
            PanelConfig::from_values(invalid_timeout),
            Err(ConfigError::IntegerOutOfRange("AGENT_TIMEOUT"))
        );
    }

    #[test]
    fn session_secret_minimum_uses_unicode_character_count_like_python() {
        let mut values = values();
        values.insert("SESSION_SECRET".to_owned(), "я".repeat(32));
        values.insert("ADMIN_PASSWORD".to_owned(), "initial-password".to_owned());
        assert!(PanelConfig::from_values(values).is_ok());
    }

    #[test]
    fn existing_database_allows_password_to_be_absent() {
        let root = std::env::temp_dir().join(format!("panel-web-config-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("panel.sqlite3"), b"").unwrap();
        let mut values = values();
        values.insert("DATA_DIR".to_owned(), root.display().to_string());
        assert!(PanelConfig::from_values(values).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn first_startup_requires_an_admin_password() {
        let root = std::env::temp_dir().join(format!("panel-web-first-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut values = values();
        values.insert("DATA_DIR".to_owned(), root.display().to_string());
        assert_eq!(
            PanelConfig::from_values(values),
            Err(ConfigError::MissingInitialPassword)
        );
    }
}
