use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};

use crate::agent_client::AgentClient;

pub const POLL_SECONDS: u64 = 30;
pub const HANDSHAKE_TTL: u64 = 180;
pub const TRAFFIC_WINDOW: u64 = 90;
const STALE_AFTER: u64 = 20;

#[derive(Debug, Clone)]
struct AwgPeer {
    endpoint: Option<String>,
    handshake_at: u64,
    rx: u64,
    tx: u64,
    alive_at: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Hy2Client {
    connections: u64,
    tx: u64,
    rx: u64,
}

#[derive(Debug, Clone)]
struct MtClient {
    connections: u64,
    enabled: bool,
    unique_ips: u64,
    octets: u64,
    active_ips: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct Snapshot {
    awg_peers: HashMap<String, AwgPeer>,
    hy2_clients: HashMap<String, Hy2Client>,
    mt_clients: HashMap<String, MtClient>,
    errors: BTreeMap<String, String>,
    hy2_configured: bool,
    hy2_server_started_at: Option<String>,
    mt_configured: bool,
    taken_at: Option<SystemTime>,
    sampled_at: Option<Instant>,
}

pub struct Presence {
    agent: Arc<AgentClient>,
    database_path: PathBuf,
    snapshot: RwLock<Snapshot>,
    sample_lock: Mutex<()>,
}

impl Presence {
    pub fn new(agent: Arc<AgentClient>, database_path: PathBuf) -> Self {
        Self {
            agent,
            database_path,
            snapshot: RwLock::new(Snapshot::default()),
            sample_lock: Mutex::new(()),
        }
    }

    pub async fn sample(&self) {
        let _guard = self.sample_lock.lock().await;
        let previous = self.snapshot.read().await.clone();
        let (peers, stats, mt) = tokio::join!(
            self.agent.request("peers", json!({})),
            self.agent.request("hy2_stats", json!({})),
            self.agent.request("mt_stats", json!({})),
        );
        let moment = Instant::now();
        let mut current = previous.clone();
        current.taken_at = Some(SystemTime::now());
        current.sampled_at = Some(moment);

        if let Some(error) = agent_error(&peers) {
            current.errors.insert("awg".to_owned(), error);
        } else {
            current.errors.remove("awg");
            current.awg_peers.clear();
            for row in peers
                .get("peers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(key) = row
                    .get("public_key")
                    .and_then(Value::as_str)
                    .filter(|key| !key.is_empty())
                else {
                    continue;
                };
                let rx = number(row.get("rx"));
                let before = previous.awg_peers.get(key);
                let alive_at = if before.is_some_and(|peer| rx > peer.rx) {
                    Some(moment)
                } else {
                    before.and_then(|peer| peer.alive_at)
                };
                current.awg_peers.insert(
                    key.to_owned(),
                    AwgPeer {
                        endpoint: row
                            .get("endpoint")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        handshake_at: number(row.get("handshake_at")),
                        rx,
                        tx: number(row.get("tx")),
                        alive_at,
                    },
                );
            }
        }

        current.hy2_configured = stats
            .get("configured")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(error) = agent_error(&stats) {
            current.errors.insert("hy2".to_owned(), error);
        } else {
            current.errors.remove("hy2");
            current.hy2_clients.clear();
            current.hy2_server_started_at = stats
                .get("server_started_at")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            let online = stats.get("online").and_then(Value::as_object);
            let traffic = stats.get("traffic").and_then(Value::as_object);
            let mut names = HashSet::new();
            if let Some(online) = online {
                names.extend(online.keys().cloned());
            }
            if let Some(traffic) = traffic {
                names.extend(traffic.keys().cloned());
            }
            for name in names {
                let counters = traffic
                    .and_then(|traffic| traffic.get(&name))
                    .unwrap_or(&Value::Null);
                current.hy2_clients.insert(
                    name.clone(),
                    Hy2Client {
                        connections: online
                            .and_then(|online| online.get(&name))
                            .map(|value| number(Some(value)))
                            .unwrap_or(0),
                        tx: number(counters.get("tx")),
                        rx: number(counters.get("rx")),
                    },
                );
            }
            if current.hy2_configured {
                self.record_traffic(&current.hy2_clients, current.hy2_server_started_at.clone())
                    .await;
            }
        }

        current.mt_configured = mt
            .get("configured")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(error) = agent_error(&mt) {
            current.errors.insert("mtproto".to_owned(), error);
        } else {
            current.errors.remove("mtproto");
            current.mt_clients.clear();
            for row in mt
                .get("users")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(name) = row
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                else {
                    continue;
                };
                current.mt_clients.insert(
                    name.to_owned(),
                    MtClient {
                        connections: number(row.get("connections")),
                        enabled: row.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                        unique_ips: number(row.get("unique_ips")),
                        octets: number(row.get("octets")),
                        active_ips: row
                            .get("active_ips")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect(),
                    },
                );
            }
        }
        *self.snapshot.write().await = current;
    }

    async fn record_traffic(
        &self,
        clients: &HashMap<String, Hy2Client>,
        server_started_at: Option<String>,
    ) {
        let traffic = clients
            .iter()
            .map(|(name, client)| (name.clone(), (client.tx, client.rx)))
            .collect::<Vec<_>>();
        let path = self.database_path.clone();
        let _ = tokio::task::spawn_blocking(move || -> Result<(), rusqlite::Error> {
            let Ok(mut connection) = crate::db::connect(&path) else {
                return Ok(());
            };
            let transaction = connection.transaction()?;
            let now = unsafe { libc::time(std::ptr::null_mut()) };
            let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
            if unsafe { libc::gmtime_r(&now, &mut tm) }.is_null() {
                return Ok(());
            }
            let format = b"%Y-%m-%d\0";
            let mut date_buffer = [0_i8; 16];
            let date_len = unsafe {
                libc::strftime(date_buffer.as_mut_ptr(), date_buffer.len(), format.as_ptr().cast(), &tm)
            };
            if date_len == 0 {
                return Ok(());
            }
            let day = date_buffer[..date_len]
                .iter()
                .map(|byte| *byte as u8)
                .collect::<Vec<_>>();
            let Ok(day) = String::from_utf8(day) else { return Ok(()) };
            let format = b"%Y-%m-%dT%H:%M:%S+00:00\0";
            let mut stamp_buffer = [0_i8; 40];
            let stamp_len = unsafe {
                libc::strftime(stamp_buffer.as_mut_ptr(), stamp_buffer.len(), format.as_ptr().cast(), &tm)
            };
            if stamp_len == 0 {
                return Ok(());
            }
            let stamp = stamp_buffer[..stamp_len]
                .iter()
                .map(|byte| *byte as u8)
                .collect::<Vec<_>>();
            let Ok(stamp) = String::from_utf8(stamp) else { return Ok(()) };
            for (name, (tx, rx)) in traffic {
                let previous: Option<(i64, i64, Option<String>)> = transaction
                    .query_row(
                        "SELECT tx, rx, server_started_at FROM hy2_traffic_state WHERE name=?1",
                        [&name],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                let (delta_tx, delta_rx) = match previous {
                    None => (0, 0),
                    Some((_old_tx, _old_rx, old_started))
                        if server_started_at.is_some()
                            && old_started.is_some()
                            && server_started_at != old_started => (tx, rx),
                    Some((old_tx, old_rx, _)) => {
                        let old_tx = u64::try_from(old_tx).unwrap_or(0);
                        let old_rx = u64::try_from(old_rx).unwrap_or(0);
                        (
                            if tx >= old_tx { tx - old_tx } else { tx },
                            if rx >= old_rx { rx - old_rx } else { rx },
                        )
                    }
                };
                let tx_sql = i64::try_from(tx).unwrap_or(i64::MAX);
                let rx_sql = i64::try_from(rx).unwrap_or(i64::MAX);
                transaction.execute(
                    "INSERT INTO hy2_traffic_state(name,tx,rx,sampled_at,server_started_at) VALUES (?1,?2,?3,?4,?5) ON CONFLICT(name) DO UPDATE SET tx=excluded.tx,rx=excluded.rx,sampled_at=excluded.sampled_at,server_started_at=excluded.server_started_at",
                    rusqlite::params![name, tx_sql, rx_sql, stamp, server_started_at],
                )?;
                if delta_tx > 0 || delta_rx > 0 {
                    let delta_tx = i64::try_from(delta_tx).unwrap_or(i64::MAX);
                    let delta_rx = i64::try_from(delta_rx).unwrap_or(i64::MAX);
                    transaction.execute(
                        "INSERT INTO hy2_traffic_daily(day,name,tx,rx) VALUES (?1,?2,?3,?4) ON CONFLICT(day,name) DO UPDATE SET tx=tx+excluded.tx,rx=rx+excluded.rx",
                        rusqlite::params![day, name, delta_tx, delta_rx],
                    )?;
                }
            }
            transaction.commit()?;
            Ok(())
        })
        .await;
    }

    pub async fn refresh_if_stale(&self) {
        let stale = self
            .snapshot
            .read()
            .await
            .sampled_at
            .is_none_or(|sampled| sampled.elapsed() >= Duration::from_secs(STALE_AFTER));
        if stale {
            self.sample().await;
        }
    }

    pub async fn awg_state(&self, public_key: &str) -> Value {
        let snapshot = self.snapshot.read().await;
        if let Some(error) = snapshot.errors.get("awg") {
            return state("unknown", "УЗЕЛ НЕ ОТВЕТИЛ", error.clone());
        }
        let Some(peer) = snapshot.awg_peers.get(public_key) else {
            return state("absent", "НЕ В РАНТАЙМЕ", "peer не в ядре узла".to_owned());
        };
        let fresh_traffic = peer
            .alive_at
            .is_some_and(|alive| alive.elapsed() <= Duration::from_secs(TRAFFIC_WINDOW));
        if peer.handshake_at == 0 && !fresh_traffic {
            return state("never", "НЕ БЫЛО РУКОПОЖАТИЯ", awg_detail(peer, None));
        }
        let age = if peer.handshake_at > 0 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            Some(now.saturating_sub(peer.handshake_at))
        } else {
            None
        };
        if age.is_some_and(|age| age <= HANDSHAKE_TTL) || fresh_traffic {
            state("online", "В СЕТИ", awg_detail(peer, age))
        } else {
            state("offline", "НЕТ В СЕТИ", awg_detail(peer, age))
        }
    }

    pub async fn hy2_state(&self, name: &str) -> Value {
        let snapshot = self.snapshot.read().await;
        if !snapshot.hy2_configured {
            return state(
                "unknown",
                "УЗЕЛ НЕ ОТВЕТИЛ",
                snapshot
                    .errors
                    .get("hy2")
                    .cloned()
                    .unwrap_or_else(|| "нет Traffic Stats API".to_owned()),
            );
        }
        if let Some(error) = snapshot.errors.get("hy2") {
            return state("unknown", "УЗЕЛ НЕ ОТВЕТИЛ", error.clone());
        }
        let client = snapshot.hy2_clients.get(name);
        let connections = client.map(|client| client.connections).unwrap_or(0);
        let traffic = client
            .filter(|client| client.tx > 0 || client.rx > 0)
            .map(|client| {
                format!(
                    " · ↓ {} · ↑ {}",
                    human_bytes(client.tx),
                    human_bytes(client.rx)
                )
            })
            .unwrap_or_default();
        if connections > 0 {
            let plural = if connections == 1 {
                "устройство"
            } else if connections < 5 {
                "устройства"
            } else {
                "устройств"
            };
            state(
                "online",
                "В СЕТИ",
                format!("{connections} {plural}{traffic}"),
            )
        } else {
            state(
                "offline",
                "НЕТ В СЕТИ",
                format!("нет активных устройств{traffic}"),
            )
        }
    }

    pub async fn mt_state(&self, name: &str) -> Value {
        let snapshot = self.snapshot.read().await;
        if !snapshot.mt_configured {
            return state(
                "unknown",
                "УЗЕЛ НЕ ОТВЕТИЛ",
                snapshot
                    .errors
                    .get("mtproto")
                    .cloned()
                    .unwrap_or_else(|| "Control API движка не настроен".to_owned()),
            );
        }
        if let Some(error) = snapshot.errors.get("mtproto") {
            return state("unknown", "УЗЕЛ НЕ ОТВЕТИЛ", error.clone());
        }
        let Some(client) = snapshot.mt_clients.get(name) else {
            return state(
                "absent",
                "НЕ В РАНТАЙМЕ",
                "клиента нет в конфиге движка".to_owned(),
            );
        };
        let plural = if client.connections == 1 {
            "соединение"
        } else if client.connections < 5 {
            "соединения"
        } else {
            "соединений"
        };
        let origin = client
            .active_ips
            .first()
            .map(|ip| format!(" · клиент {ip}"))
            .unwrap_or_default();
        let unique_ips = if client.unique_ips > 0 {
            format!(" · IP {}", client.unique_ips)
        } else {
            String::new()
        };
        let traffic = if client.octets > 0 {
            format!(" · трафик {}", human_bytes(client.octets))
        } else {
            String::new()
        };
        if client.connections > 0 {
            state(
                "online",
                "В СЕТИ",
                format!(
                    "{} {plural}{origin}{unique_ips}{traffic}",
                    client.connections
                ),
            )
        } else if !client.enabled {
            state("offline", "НЕТ В СЕТИ", format!("клиент выключен{traffic}"))
        } else {
            state("offline", "НЕТ В СЕТИ", format!("нет соединений{traffic}"))
        }
    }

    pub async fn live_context(
        &self,
        awg_keys: &[String],
        hy2_names: &[String],
        mt_names: &[String],
    ) -> Value {
        let (awg, hy2, mt) = tokio::join!(
            futures_states(self, awg_keys, 0),
            futures_states(self, hy2_names, 1),
            futures_states(self, mt_names, 2),
        );
        let snapshot = self.snapshot.read().await;
        let taken_at = snapshot
            .taken_at
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| local_clock(duration.as_secs()))
            .unwrap_or_else(|| "—".to_owned());
        json!({
            "awg_online": awg,
            "awg_total": awg_keys.len(),
            "hy2_online": hy2,
            "hy2_total": hy2_names.len(),
            "mt_online": mt,
            "mt_total": mt_names.len(),
            "taken_at": taken_at,
            "handshake_ttl": HANDSHAKE_TTL,
            "traffic_window": TRAFFIC_WINDOW,
            "poll_seconds": POLL_SECONDS,
            "errors": snapshot.errors,
            "hy2_configured": snapshot.hy2_configured,
            "mt_configured": snapshot.mt_configured
        })
    }

    pub async fn mt_names(&self) -> Vec<String> {
        self.snapshot
            .read()
            .await
            .mt_clients
            .keys()
            .cloned()
            .collect()
    }

    pub async fn mt_enabled_names(&self) -> Vec<String> {
        self.snapshot
            .read()
            .await
            .mt_clients
            .iter()
            .filter(|(_, client)| client.enabled)
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub async fn mt_client_count(&self) -> usize {
        self.snapshot.read().await.mt_clients.len()
    }

    pub async fn mt_status(&self) -> (bool, Option<String>) {
        let snapshot = self.snapshot.read().await;
        (
            snapshot.mt_configured,
            snapshot.errors.get("mtproto").cloned(),
        )
    }
}

async fn futures_states(presence: &Presence, names: &[String], kind: u8) -> usize {
    let mut online = 0;
    for name in names {
        let value = match kind {
            0 => presence.awg_state(name).await,
            1 => presence.hy2_state(name).await,
            _ => presence.mt_state(name).await,
        };
        if value.get("state").and_then(Value::as_str) == Some("online") {
            online += 1;
        }
    }
    online
}

fn number(value: Option<&Value>) -> u64 {
    value
        .and_then(Value::as_u64)
        .or_else(|| {
            value
                .and_then(Value::as_i64)
                .and_then(|number| u64::try_from(number).ok())
        })
        .unwrap_or(0)
}

fn agent_error(reply: &Value) -> Option<String> {
    let error = reply.get("error")?;
    let failed = match error {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    };
    failed.then(|| match error {
        Value::String(message) => message.clone(),
        other => other.to_string(),
    })
}

fn state(kind: &str, badge: &str, detail: String) -> Value {
    json!({"state": kind, "badge": badge, "detail": detail})
}

fn awg_detail(peer: &AwgPeer, age: Option<u64>) -> String {
    let handshake = age
        .map(human_age)
        .unwrap_or_else(|| "рукопожатия не было".to_owned());
    let endpoint = peer
        .endpoint
        .as_deref()
        .map(|endpoint| format!("клиент {endpoint}"))
        .unwrap_or_else(|| "адрес клиента не известен".to_owned());
    format!(
        "рукопожатие {handshake} · {endpoint} · ↓ {} · ↑ {}",
        human_bytes(peer.tx),
        human_bytes(peer.rx)
    )
}

pub fn human_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut size = value as f64;
    for (index, unit) in UNITS.iter().enumerate() {
        if size < 1024.0 || index == UNITS.len() - 1 {
            if index == 0 {
                return format!("{} Б", value);
            }
            let text = format!("{size:.1}");
            let text = if text.ends_with(".0") {
                text[..text.len() - 2].to_owned()
            } else {
                text.replace('.', ",")
            };
            return format!("{text} {unit}");
        }
        size /= 1024.0;
    }
    "—".to_owned()
}

fn human_age(seconds: u64) -> String {
    if seconds < 5 {
        "только что".to_owned()
    } else if seconds < 45 {
        format!("{seconds} с назад")
    } else if seconds < 5_400 {
        format!("{} мин назад", (seconds as f64 / 60.0).round() as u64)
    } else if seconds < 172_800 {
        format!("{} ч назад", (seconds as f64 / 3600.0).round() as u64)
    } else {
        format!("{} сут назад", (seconds as f64 / 86_400.0).round() as u64)
    }
}

fn local_clock(timestamp: u64) -> String {
    let time = timestamp as libc::time_t;
    let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
        return "—".to_owned();
    }
    let format = b"%H:%M:%S\0";
    let mut buffer = [0_i8; 16];
    let length = unsafe {
        libc::strftime(
            buffer.as_mut_ptr(),
            buffer.len(),
            format.as_ptr().cast(),
            &tm,
        )
    };
    String::from_utf8(buffer[..length].iter().map(|byte| *byte as u8).collect())
        .unwrap_or_else(|_| "—".to_owned())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::{Value, json};

    use super::{HANDSHAKE_TTL, Presence, agent_error, human_age, human_bytes};
    use crate::agent_client::AgentClient;

    #[test]
    fn human_formatters_match_python_boundaries() {
        assert_eq!(human_bytes(1024), "1 КБ");
        assert_eq!(human_bytes(1536), "1,5 КБ");
        assert_eq!(human_age(4), "только что");
        assert_eq!(human_age(45), "1 мин назад");
        assert_eq!(HANDSHAKE_TTL, 180);
    }

    #[test]
    fn agent_errors_use_python_truthiness() {
        assert_eq!(agent_error(&json!({})), None);
        assert_eq!(agent_error(&json!({"error": null})), None);
        assert_eq!(agent_error(&json!({"error": false})), None);
        assert_eq!(agent_error(&json!({"error": 0})), None);
        assert_eq!(agent_error(&json!({"error": ""})), None);
        assert_eq!(agent_error(&json!({"error": []})), None);
        assert_eq!(agent_error(&json!({"error": {}})), None);
        assert_eq!(
            agent_error(&json!({"error": true})).as_deref(),
            Some("true")
        );
        assert_eq!(agent_error(&json!({"error": 1})).as_deref(), Some("1"));
        assert_eq!(
            agent_error(&json!({"error": ["failed"]})).as_deref(),
            Some("[\"failed\"]")
        );
        assert_eq!(
            agent_error(&json!({"error": {"code": "failed"}})).as_deref(),
            Some("{\"code\":\"failed\"}")
        );
    }

    #[tokio::test]
    async fn initial_agent_errors_are_reported_as_unknown_not_offline() {
        let agent = Arc::new(AgentClient::new("/tmp/panel-presence-no-socket", 1));
        let presence = Presence::new(agent, std::env::temp_dir().join("presence-unused.sqlite3"));
        presence.sample().await;
        let state = presence.awg_state("missing-key").await;
        assert_eq!(state["state"], "unknown");
        let live = presence.live_context(&[], &[], &[]).await;
        assert!(
            live["errors"]["awg"]
                .as_str()
                .unwrap()
                .contains("unavailable")
        );
        assert_eq!(json!(live["poll_seconds"]), json!(30));
    }

    #[tokio::test]
    async fn failed_samples_preserve_last_good_client_maps() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        const PYTHON_HASH: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";
        let root =
            std::env::temp_dir().join(format!("panel-presence-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let database_path = root.join("panel.sqlite3");
        crate::db::initialize(&database_path, "operator", Some(PYTHON_HASH)).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let server = tokio::spawn(async move {
            for index in 0..6 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = if index >= 3 {
                    json!({"error":"agent offline"})
                } else {
                    match request["operation"].as_str().unwrap() {
                        "peers" => {
                            json!({"peers":[{"public_key":"awg-key","endpoint":"203.0.113.5:50000","handshake_at":now,"rx":100,"tx":200}]})
                        }
                        "hy2_stats" => {
                            json!({"configured":true,"server_started_at":"start-1","online":{"hy2-user":1},"traffic":{"hy2-user":{"tx":1000,"rx":2000}}})
                        }
                        "mt_stats" => {
                            json!({"configured":true,"users":[{"name":"mt-user","connections":2,"enabled":true,"unique_ips":1,"octets":4096,"active_ips":["203.0.113.6"]}]})
                        }
                        operation => panic!("unexpected presence operation: {operation}"),
                    }
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });
        let agent = Arc::new(AgentClient::new(socket_path, 3));
        let presence = Presence::new(agent, database_path);
        presence.sample().await;
        assert_eq!(presence.awg_state("awg-key").await["state"], "online");
        assert_eq!(presence.hy2_state("hy2-user").await["state"], "online");
        assert_eq!(presence.mt_state("mt-user").await["state"], "online");
        presence.sample().await;
        assert_eq!(presence.awg_state("awg-key").await["state"], "unknown");
        assert_eq!(presence.hy2_state("hy2-user").await["state"], "unknown");
        assert_eq!(presence.mt_state("mt-user").await["state"], "unknown");
        let snapshot = presence.snapshot.read().await;
        assert!(snapshot.awg_peers.contains_key("awg-key"));
        assert!(snapshot.hy2_clients.contains_key("hy2-user"));
        assert!(snapshot.mt_clients.contains_key("mt-user"));
        drop(snapshot);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn successful_empty_hysteria_sample_replaces_old_client_map() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let root =
            std::env::temp_dir().join(format!("panel-presence-empty-hy2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = tokio::spawn(async move {
            for index in 0..6 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = match request["operation"].as_str().unwrap() {
                    "peers" => json!({"peers": []}),
                    "hy2_stats" if index < 3 => json!({
                        "configured":true,
                        "online":{"hy2-user":1},
                        "traffic":{"hy2-user":{"tx":100,"rx":200}}
                    }),
                    "hy2_stats" => json!({"configured":true,"online":{},"traffic":{}}),
                    "mt_stats" => json!({"configured":false,"users":[]}),
                    operation => panic!("unexpected presence operation: {operation}"),
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });
        let presence = Presence::new(
            Arc::new(AgentClient::new(socket_path, 3)),
            root.join("panel.sqlite3"),
        );
        presence.sample().await;
        assert_eq!(presence.hy2_state("hy2-user").await["state"], "online");
        presence.sample().await;
        assert_eq!(presence.hy2_state("hy2-user").await["state"], "offline");
        assert!(presence.snapshot.read().await.hy2_clients.is_empty());
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }
}
