use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use thiserror::Error;

pub const CONFIG_PATH_DEFAULT: &str = "/etc/awg-panel/agent.conf";

const DEFAULTS: &[(&str, &str)] = &[
    ("AWG_BIN", "/usr/bin/awg"),
    ("IP_BIN", "/usr/sbin/ip"),
    ("FAIL2BAN_BIN", "/usr/bin/fail2ban-client"),
    ("INTERFACE", "awg0"),
    ("NETWORK", "10.66.0.0/24"),
    ("GATEWAY_ADDRESS", "10.66.0.1"),
    ("INTERFACE_CONFIG", "/etc/amnezia/amneziawg/awg0.conf"),
    ("PEERS_DIR", "/etc/amnezia/amneziawg/panel-peers"),
    ("SOCKET_PATH", "/run/awg-panel/agent.sock"),
    ("SOCKET_GROUP", "10001"),
    ("ENDPOINT_DEV", "ens3"),
    ("PUBLIC_ENDPOINT", ""),
    ("CLIENT_DNS", "1.1.1.1"),
    ("COMMAND_TIMEOUT", "5"),
    ("BACKUP_SOURCE_DB", "/var/lib/awg-panel/panel.sqlite3"),
    ("BACKUP_DIR", "/var/backups/awg-panel"),
    ("BACKUP_KEY_FILE", "/etc/awg-panel/backup.key"),
    ("BACKUP_RETENTION", "7"),
    ("PANEL_ENV", "/etc/awg-panel/panel.env"),
    ("HYSTERIA_CONFIG", "/etc/hysteria/config.yaml"),
    ("HYSTERIA_CERT", "/etc/hysteria/tls.crt"),
    ("HYSTERIA_KEY", "/etc/hysteria/tls.key"),
    ("TELEMT_CONFIG", "/etc/telemt/telemt.toml"),
    ("MTPROXYL_CONFIG", "/etc/mtproxyl-zapret2/mtproto.conf"),
    ("MTPROXYL_SYSCTL", "/etc/sysctl.d/99-mtproxyl-zapret2.conf"),
    ("HYSTERIA_SERVICE", "hysteria-server"),
    ("HYSTERIA_SNI", ""),
    ("HYSTERIA_STATS_URL", ""),
    ("HYSTERIA_STATS_SECRET", ""),
    ("HYSTERIA_BIN", "/usr/local/bin/hysteria"),
    ("MTPROTO_API_URL", ""),
    ("MTPROTO_API_TOKEN", ""),
    ("MTPROTO_SERVICE", "telemt"),
    ("OPENSSL_BIN", "/usr/bin/openssl"),
    ("SYSTEMCTL_BIN", "/usr/bin/systemctl"),
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{0}: {1}")]
    Io(String, #[source] std::io::Error),
    #[error("{0}: malformed line {1:?}")]
    MalformedLine(String, String),
    #[error("{0}: unknown key {1:?}")]
    UnknownKey(String, String),
    #[error("invalid agent configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    pub awg_bin: PathBuf,
    pub ip_bin: PathBuf,
    pub fail2ban_bin: PathBuf,
    pub interface: String,
    pub network: String,
    pub gateway: String,
    pub interface_config: PathBuf,
    pub peers_dir: PathBuf,
    pub socket_path: PathBuf,
    pub socket_group: i64,
    pub endpoint_dev: String,
    pub public_endpoint: String,
    pub client_dns: String,
    pub command_timeout: u64,
    pub backup_source_db: PathBuf,
    pub backup_dir: PathBuf,
    pub backup_key_file: PathBuf,
    pub backup_retention: u32,
    pub agent_config_file: PathBuf,
    pub panel_env: PathBuf,
    pub hysteria_config: PathBuf,
    pub hysteria_cert: PathBuf,
    pub hysteria_key: PathBuf,
    pub telemt_config: PathBuf,
    pub mtproxyl_config: PathBuf,
    pub mtproxyl_sysctl: PathBuf,
    pub hysteria_service: String,
    pub hysteria_sni: String,
    pub hysteria_stats_url: String,
    pub hysteria_stats_secret: String,
    pub hysteria_bin: PathBuf,
    pub mtproto_api_url: String,
    pub mtproto_api_token: String,
    pub mtproto_service: String,
    pub openssl_bin: PathBuf,
    pub systemctl_bin: PathBuf,
}

impl AgentConfig {
    pub fn load_default() -> Result<Self, ConfigError> {
        let path = std::env::var_os("AGENT_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(CONFIG_PATH_DEFAULT));
        Self::load(&path)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let mut overrides = BTreeMap::new();
        if path.is_file() {
            let contents = std::fs::read_to_string(path)
                .map_err(|error| ConfigError::Io(path.display().to_string(), error))?;
            for line in contents.lines() {
                let entry = line.trim();
                if entry.is_empty() || entry.starts_with('#') {
                    continue;
                }
                let Some((key, value)) = entry.split_once('=') else {
                    return Err(ConfigError::MalformedLine(
                        path.display().to_string(),
                        line.to_owned(),
                    ));
                };
                let key = key.trim();
                if !DEFAULTS.iter().any(|(known, _)| *known == key) {
                    return Err(ConfigError::UnknownKey(
                        path.display().to_string(),
                        key.to_owned(),
                    ));
                }
                overrides.insert(key.to_owned(), value.trim().to_owned());
            }
        }
        for (key, _) in DEFAULTS {
            if let Ok(value) = std::env::var(key) {
                overrides.insert((*key).to_owned(), value);
            }
        }
        let mut config = Self::from_values(overrides)?;
        config.agent_config_file = path.to_path_buf();
        Ok(config)
    }

    pub(crate) fn from_values(overrides: BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let mut values: BTreeMap<String, String> = DEFAULTS
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        values.extend(overrides);
        let get = |key: &str| {
            values
                .get(key)
                .expect("all known keys have defaults")
                .as_str()
        };

        let command_timeout = parse::<u64>(get("COMMAND_TIMEOUT"), "COMMAND_TIMEOUT")?;
        if !(1..=60).contains(&command_timeout) {
            return Err(ConfigError::Invalid(
                "COMMAND_TIMEOUT must be between 1 and 60 seconds".to_owned(),
            ));
        }
        let socket_group = parse::<i64>(get("SOCKET_GROUP"), "SOCKET_GROUP")?;
        let backup_retention = parse::<u32>(get("BACKUP_RETENTION"), "BACKUP_RETENTION")?;
        if backup_retention < 1 {
            return Err(ConfigError::Invalid(
                "BACKUP_RETENTION must be at least 1".to_owned(),
            ));
        }
        let (network, network_prefix, network_base) = parse_network(get("NETWORK"))?;
        let gateway: Ipv4Addr = get("GATEWAY_ADDRESS")
            .parse()
            .map_err(|error| ConfigError::Invalid(format!("{error}")))?;
        let mask = if network_prefix == 0 {
            0
        } else {
            u32::MAX << (32 - network_prefix)
        };
        if u32::from(gateway) & mask != network_base {
            return Err(ConfigError::Invalid(
                "GATEWAY_ADDRESS must belong to NETWORK".to_owned(),
            ));
        }
        let total = if network_prefix == 0 {
            u64::from(u32::MAX) + 1
        } else {
            1_u64 << (32 - network_prefix)
        };
        if total < 3 {
            return Err(ConfigError::Invalid(
                "NETWORK must leave at least one client address".to_owned(),
            ));
        }

        Ok(Self {
            awg_bin: get("AWG_BIN").into(),
            ip_bin: get("IP_BIN").into(),
            fail2ban_bin: get("FAIL2BAN_BIN").into(),
            interface: get("INTERFACE").to_owned(),
            network,
            gateway: gateway.to_string(),
            interface_config: get("INTERFACE_CONFIG").into(),
            peers_dir: get("PEERS_DIR").into(),
            socket_path: get("SOCKET_PATH").into(),
            socket_group,
            endpoint_dev: get("ENDPOINT_DEV").to_owned(),
            public_endpoint: get("PUBLIC_ENDPOINT").to_owned(),
            client_dns: get("CLIENT_DNS").to_owned(),
            command_timeout,
            backup_source_db: get("BACKUP_SOURCE_DB").into(),
            backup_dir: get("BACKUP_DIR").into(),
            backup_key_file: get("BACKUP_KEY_FILE").into(),
            backup_retention,
            agent_config_file: CONFIG_PATH_DEFAULT.into(),
            panel_env: get("PANEL_ENV").into(),
            hysteria_config: get("HYSTERIA_CONFIG").into(),
            hysteria_cert: get("HYSTERIA_CERT").into(),
            hysteria_key: get("HYSTERIA_KEY").into(),
            telemt_config: get("TELEMT_CONFIG").into(),
            mtproxyl_config: get("MTPROXYL_CONFIG").into(),
            mtproxyl_sysctl: get("MTPROXYL_SYSCTL").into(),
            hysteria_service: get("HYSTERIA_SERVICE").to_owned(),
            hysteria_sni: get("HYSTERIA_SNI").to_owned(),
            hysteria_stats_url: get("HYSTERIA_STATS_URL").trim().to_owned(),
            hysteria_stats_secret: get("HYSTERIA_STATS_SECRET").trim().to_owned(),
            hysteria_bin: get("HYSTERIA_BIN").into(),
            mtproto_api_url: get("MTPROTO_API_URL").trim().to_owned(),
            mtproto_api_token: get("MTPROTO_API_TOKEN").trim().to_owned(),
            mtproto_service: get("MTPROTO_SERVICE").trim().to_owned(),
            openssl_bin: get("OPENSSL_BIN").into(),
            systemctl_bin: get("SYSTEMCTL_BIN").into(),
        })
    }
}

fn parse<T: std::str::FromStr>(value: &str, key: &str) -> Result<T, ConfigError> {
    value
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("{key} must be a valid integer")))
}

fn parse_network(value: &str) -> Result<(String, u32, u32), ConfigError> {
    let (address, prefix) = value
        .split_once('/')
        .ok_or_else(|| ConfigError::Invalid("NETWORK must be an IPv4 CIDR network".to_owned()))?;
    let address: Ipv4Addr = address
        .parse()
        .map_err(|_| ConfigError::Invalid("NETWORK must be an IPv4 CIDR network".to_owned()))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|_| ConfigError::Invalid("NETWORK must be an IPv4 CIDR network".to_owned()))?;
    if prefix > 32 {
        return Err(ConfigError::Invalid(
            "NETWORK must be an IPv4 CIDR network".to_owned(),
        ));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let base = u32::from(address) & mask;
    Ok((format!("{}/{}", Ipv4Addr::from(base), prefix), prefix, base))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::{AgentConfig, ConfigError};

    #[test]
    fn defaults_match_the_python_agent() {
        let config = AgentConfig::from_values(BTreeMap::new()).unwrap();
        assert_eq!(config.awg_bin.to_string_lossy(), "/usr/bin/awg");
        assert_eq!(config.interface, "awg0");
        assert_eq!(config.network, "10.66.0.0/24");
        assert_eq!(config.gateway, "10.66.0.1");
        assert_eq!(config.command_timeout, 5);
        assert_eq!(config.socket_group, 10001);
        assert_eq!(
            config.backup_source_db,
            Path::new("/var/lib/awg-panel/panel.sqlite3")
        );
    }

    #[test]
    fn network_is_normalized_like_ipv4network_strict_false() {
        let values = BTreeMap::from([("NETWORK".to_owned(), "10.66.0.9/24".to_owned())]);
        let config = AgentConfig::from_values(values).unwrap();
        assert_eq!(config.network, "10.66.0.0/24");
    }

    #[test]
    fn gateway_outside_network_is_rejected() {
        let values = BTreeMap::from([("GATEWAY_ADDRESS".to_owned(), "10.67.0.1".to_owned())]);
        assert!(matches!(
            AgentConfig::from_values(values),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn timeout_and_retention_limits_match_python_agent() {
        for timeout in ["0", "61"] {
            let values = BTreeMap::from([("COMMAND_TIMEOUT".to_owned(), timeout.to_owned())]);
            assert!(AgentConfig::from_values(values).is_err());
        }
        let values = BTreeMap::from([("BACKUP_RETENTION".to_owned(), "0".to_owned())]);
        assert!(AgentConfig::from_values(values).is_err());
    }

    #[test]
    fn invalid_or_too_small_network_is_rejected() {
        for network in ["10.66.0.0", "10.66.0.0/33", "10.66.0.0/31"] {
            let values = BTreeMap::from([("NETWORK".to_owned(), network.to_owned())]);
            assert!(AgentConfig::from_values(values).is_err());
        }
    }

    #[test]
    fn config_file_rejects_unknown_keys_and_malformed_lines() {
        let path = std::env::temp_dir().join(format!(
            "awg-panel-agent-config-{}.conf",
            std::process::id()
        ));
        std::fs::write(&path, "UNKNOWN_SETTING=value\n").unwrap();
        assert!(matches!(
            AgentConfig::load(&path),
            Err(ConfigError::UnknownKey(_, _))
        ));
        std::fs::write(&path, "MALFORMED_LINE\n").unwrap();
        assert!(matches!(
            AgentConfig::load(&path),
            Err(ConfigError::MalformedLine(_, _))
        ));
        std::fs::remove_file(path).unwrap();
    }
}
