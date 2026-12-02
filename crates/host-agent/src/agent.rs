use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, FileTimes, OpenOptions};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_protocol::{AgentRequest, AgentResponse, error_response};
use serde_json::{Value, json};

use crate::config::AgentConfig;
use crate::runner::{CommandRunner, RunnerError};

const PUBLIC_KEY_LEN: usize = 44;

pub struct Agent<R> {
    pub config: AgentConfig,
    runner: R,
}

impl<R: CommandRunner> Agent<R> {
    pub fn new(config: AgentConfig, runner: R) -> Self {
        Self { config, runner }
    }

    pub fn handle(&self, request: AgentRequest) -> AgentResponse {
        match request.operation_name() {
            Some("status") => self.status(),
            Some("settings") => self.settings(),
            Some("peers") => self.peers(),
            Some("create") => self.create(request.arguments.get("name")),
            Some("enable") => self.peer_action("enable", request.arguments.get("public_key")),
            Some("disable") => self.peer_action("disable", request.arguments.get("public_key")),
            Some("delete") => self.peer_action("delete", request.arguments.get("public_key")),
            Some("fail2ban") => self.fail2ban(),
            Some("f2b") => self.f2b(
                request.arguments.get("action"),
                request.arguments.get("jail"),
                request.arguments.get("ip"),
            ),
            Some("hy2_stats") => self.hy2_stats(),
            Some("hy2_streams") => self.hy2_streams(),
            Some("hy2_kick") => self.hy2_kick(request.arguments.get("names")),
            Some("hy2_config") => self.hy2_config(),
            Some("hy2_apply_config") => self.hy2_apply_config(request.arguments.get("config")),
            Some("hysteria") => self.hysteria(),
            Some("mtproto") => self.mtproto(),
            Some("mt_stats") => self.mt_stats(),
            Some("mtproto_create") => self.mtproto_create(request.arguments.get("name")),
            Some("mtproto_action") => self.mtproto_action(
                request.arguments.get("name"),
                request.arguments.get("action"),
            ),
            Some("mtproto_domain") => self.mtproto_domain(
                request.arguments.get("domain"),
                request.arguments.get("keep_previous"),
            ),
            Some("mtproto_pool") => self.mtproto_pool(request.arguments.get("domains")),
            Some("backups") => self.backups(),
            operation => error_response(format!(
                "unsupported operation {}",
                python_repr(operation, &request.operation)
            )),
        }
    }

    fn run(&self, argv: &[String]) -> Result<String, RunnerError> {
        self.runner.run(argv, None)
    }

    fn run_input(&self, argv: &[String], input: &str) -> Result<String, RunnerError> {
        self.runner.run(argv, Some(input))
    }

    fn mt_api(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        query: &str,
        if_match: Option<&str>,
    ) -> Result<Value, String> {
        if self.config.mtproto_api_url.is_empty() {
            return Err("MTPROTO_API_URL пуст: Control API движка не настроен".to_owned());
        }
        let allowed = matches!(
            (method, path),
            ("GET", "/v1/users")
                | ("GET", "/v1/config")
                | ("GET", "/v1/system/info")
                | ("POST", "/v1/users")
                | ("PATCH", "/v1/config")
        ) || (method == "POST"
            && (path.strip_prefix("/v1/users/").is_some_and(|tail| {
                let parts = tail.split('/').collect::<Vec<_>>();
                parts.len() == 2
                    && !parts[0].is_empty()
                    && matches!(parts[1], "enable" | "disable" | "rotate-secret")
            })))
            || (method == "GET"
                && path.strip_prefix("/v1/system/reload/").is_some_and(|id| {
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                }))
            || (method == "DELETE"
                && path.strip_prefix("/v1/users/").is_some_and(|name| {
                    !name.is_empty()
                        && !name.contains('/')
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                }));
        if !allowed || path.contains(['?', '#']) || path.contains("..") {
            return Err("unsupported telemt Control API endpoint".to_owned());
        }
        let mut url = format!(
            "{}{}",
            self.config.mtproto_api_url.trim_end_matches('/'),
            path
        );
        if !query.is_empty() {
            url.push('?');
            url.push_str(query);
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(self.config.command_timeout))
            .redirects(0)
            .build();
        let mut request = agent
            .request(method, &url)
            .set("Accept", "application/json");
        if !self.config.mtproto_api_token.is_empty() {
            request = request.set("Authorization", &self.config.mtproto_api_token);
        }
        if let Some(revision) = if_match {
            request = request.set("If-Match", revision);
        }
        let response = if let Some(payload) = body {
            request
                .set("Content-Type", "application/json; charset=utf-8")
                .send_json(payload)
        } else {
            request.call()
        };
        let response = match response {
            Ok(response) => response,
            Err(ureq::Error::Status(code, response)) => {
                let reason = response.status_text().to_owned();
                let detail = read_limited(response.into_reader(), 65_536)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .and_then(|v| {
                        let error = v.get("error")?.as_object()?;
                        let code_value = error.get("code");
                        let code = if json_truthy(code_value) {
                            json_python_string(code_value.unwrap())
                        } else {
                            "error".to_owned()
                        };
                        let message_value = error.get("message");
                        let message = if json_truthy(message_value) {
                            json_python_string(message_value.unwrap())
                        } else {
                            String::new()
                        };
                        Some(if message.is_empty() {
                            code
                        } else {
                            format!("{code}: {message}")
                        })
                    })
                    .unwrap_or_else(|| format!("http {code} {reason}"));
                return Err(format!("telemt отверг запрос: {}", truncate(&detail, 240)));
            }
            Err(error) => {
                return Err(format!(
                    "Control API telemt не ответил: {}",
                    truncate(&error.to_string(), 200)
                ));
            }
        };
        let raw = read_limited(response.into_reader(), 1_048_576)
            .map_err(|error| format!("telemt response read failed: {error}"))?;
        let envelope: Value = serde_json::from_slice(&raw)
            .map_err(|_| "Control API telemt ответил не JSON".to_owned())?;
        let Some(object) = envelope.as_object() else {
            return Err("Control API telemt ответил не объектом JSON".to_owned());
        };
        if object.get("ok").and_then(Value::as_bool) != Some(true) {
            if let Some(error) = object.get("error").and_then(Value::as_object) {
                let code = error.get("code").and_then(Value::as_str).unwrap_or("error");
                let message = error.get("message").and_then(Value::as_str).unwrap_or("");
                return Err(truncate(
                    &if message.is_empty() {
                        code.to_owned()
                    } else {
                        format!("{code}: {message}")
                    },
                    240,
                ));
            }
            return Err("Control API telemt вернул ok=false без описания".to_owned());
        }
        Ok(envelope)
    }

    fn mt_users(&self) -> Result<Vec<Value>, String> {
        let rows = self.mt_api("GET", "/v1/users", None, "", None)?;
        let Some(rows) = rows.get("data").and_then(Value::as_array) else {
            return Err("/v1/users вернул не список клиентов".to_owned());
        };
        Ok(rows
            .iter()
            .filter(|row| {
                row.is_object()
                    && row
                        .get("username")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
            })
            .cloned()
            .collect())
    }

    fn mt_user_row(row: &Value, with_links: bool) -> Value {
        let username = row.get("username").and_then(Value::as_str).unwrap_or("");
        let active_ips = row
            .get("active_unique_ips_list")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut result = json!({
            "name": username,
            "enabled": row.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            "in_runtime": row.get("in_runtime").and_then(Value::as_bool).unwrap_or(false),
            "connections": row.get("current_connections").and_then(Value::as_i64).unwrap_or(0),
            "unique_ips": row.get("active_unique_ips").and_then(Value::as_i64).unwrap_or(active_ips.len() as i64),
            "active_ips": active_ips.iter().filter(|v| !v.as_str().unwrap_or("").is_empty()).cloned().collect::<Vec<_>>(),
            "octets": row.get("total_octets").and_then(Value::as_i64).unwrap_or(0),
            "max_tcp_conns": row.get("max_tcp_conns").cloned().unwrap_or(Value::Null),
            "max_unique_ips": row.get("max_unique_ips").cloned().unwrap_or(Value::Null),
            "data_quota_bytes": row.get("data_quota_bytes").cloned().unwrap_or(Value::Null),
            "quota_period": row.get("quota_period").cloned().unwrap_or(Value::Null),
            "expires_at": row.get("expiration_rfc3339").cloned().unwrap_or(Value::Null)
        });
        if with_links {
            let links = row.get("links").and_then(Value::as_object);
            let strings = |key: &str| {
                links
                    .and_then(|v| v.get(key))
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter(|v| !v.as_str().unwrap_or("").is_empty())
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            let tls_domains = links.and_then(|v| v.get("tls_domains")).and_then(Value::as_array)
                .map(|items| items.iter().filter(|v| v.get("link").and_then(Value::as_str).is_some_and(|s| !s.is_empty()))
                    .map(|v| json!({"domain":v.get("domain").and_then(Value::as_str).unwrap_or(""),"link":v.get("link").and_then(Value::as_str).unwrap_or("")})).collect::<Vec<_>>()).unwrap_or_default();
            result["links"] = json!({"tls":strings("tls"),"secure":strings("secure"),"classic":strings("classic"),"tls_domains":tls_domains});
        }
        result
    }

    fn mt_censorship(&self) -> Result<(Value, Option<String>), String> {
        let envelope = self.mt_api("GET", "/v1/config", None, "", None)?;
        let censorship = envelope
            .pointer("/data/censorship")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let domains = censorship
            .get("tls_domains")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok((
            json!({
                "tls_domain":censorship.get("tls_domain").and_then(Value::as_str).unwrap_or(""),
                "tls_domains":domains.iter().filter(|v| !v.as_str().unwrap_or("").is_empty()).cloned().collect::<Vec<_>>(),
                "unknown_sni_action":censorship.get("unknown_sni_action").and_then(Value::as_str).unwrap_or(""),
                "mask":censorship.get("mask").and_then(Value::as_bool).unwrap_or(false)
            }),
            envelope
                .get("revision")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ))
    }

    fn mtproto(&self) -> AgentResponse {
        let mut result = json!({"configured":!self.config.mtproto_api_url.is_empty(),"reachable":false,"service":self.config.mtproto_service,"state":null,"users":[],"censorship":{},"version":null,"uptime_seconds":null,"error":null});
        if self.config.mtproto_api_url.is_empty() {
            result["error"] =
                json!("MTPROTO_API_URL пуст: раздел не обращается к движку telemt на узле");
            return result.as_object().unwrap().clone();
        }
        result["state"] = self
            .service_state(&self.config.mtproto_service)
            .map_or(Value::Null, |v| json!(v));
        let outcome = (|| -> Result<(Vec<Value>, Value, Value), String> {
            let users = self.mt_users()?;
            let (censorship, _) = self.mt_censorship()?;
            let info = self
                .mt_api("GET", "/v1/system/info", None, "", None)?
                .get("data")
                .cloned()
                .unwrap_or(json!({}));
            Ok((users, censorship, info))
        })();
        match outcome {
            Ok((users, censorship, info)) => {
                result["reachable"] = json!(true);
                result["users"] = json!(
                    users
                        .iter()
                        .map(|row| Self::mt_user_row(row, true))
                        .collect::<Vec<_>>()
                );
                result["censorship"] = censorship;
                result["version"] = info.get("version").cloned().unwrap_or(Value::Null);
                result["uptime_seconds"] =
                    info.get("uptime_seconds").cloned().unwrap_or(Value::Null);
                if let Some(path) = info.get("config_path") {
                    result["config_path"] = path.clone();
                }
            }
            Err(error) => result["error"] = json!(error),
        }
        result.as_object().unwrap().clone()
    }

    fn mt_stats(&self) -> AgentResponse {
        let mut result =
            json!({"configured":!self.config.mtproto_api_url.is_empty(),"users":[],"error":null});
        if self.config.mtproto_api_url.is_empty() {
            result["error"] = json!("MTPROTO_API_URL пуст");
        } else {
            match self.mt_users() {
                Ok(users) => {
                    result["users"] = json!(
                        users
                            .iter()
                            .map(|row| Self::mt_user_row(row, false))
                            .collect::<Vec<_>>()
                    )
                }
                Err(error) => result["error"] = json!(error),
            }
        }
        result.as_object().unwrap().clone()
    }

    fn mtproto_create(&self, raw_name: Option<&Value>) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let name = require_name(raw_name)?;
            let envelope = self.mt_api(
                "POST",
                "/v1/users",
                Some(&json!({"username":name})),
                "",
                None,
            )?;
            let data = envelope.get("data").and_then(Value::as_object);
            let row = data
                .and_then(|v| v.get("user"))
                .filter(|v| v.is_object())
                .cloned()
                .unwrap_or_else(|| json!({"username":name}));
            Ok(
                json!({"user":Self::mt_user_row(&row,true),"secret":data.and_then(|v| v.get("secret")).and_then(Value::as_str).unwrap_or(""),"revision":envelope.get("revision").cloned().unwrap_or(Value::Null)}),
            )
        })();
        result
            .map(|value| value.as_object().cloned().unwrap_or_default())
            .unwrap_or_else(error_response)
    }

    fn mtproto_action(
        &self,
        raw_name: Option<&Value>,
        raw_action: Option<&Value>,
    ) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let action_value = raw_action.and_then(Value::as_str);
            if !matches!(
                action_value,
                Some("enable" | "disable" | "rotate" | "delete")
            ) {
                return Err(format!(
                    "unknown mtproto action {}",
                    python_repr(action_value, raw_action.unwrap_or(&Value::Null))
                ));
            }
            let action = action_value.unwrap();
            let name = require_name(raw_name)?;
            let (method, suffix) = match action {
                "enable" => ("POST", "enable"),
                "disable" => ("POST", "disable"),
                "rotate" => ("POST", "rotate-secret"),
                "delete" => ("DELETE", ""),
                _ => return Err(format!("unknown mtproto action {action:?}")),
            };
            let path = if suffix.is_empty() {
                format!("/v1/users/{name}")
            } else {
                format!("/v1/users/{name}/{suffix}")
            };
            let envelope = self.mt_api(method, &path, None, "", None)?;
            let data = envelope.get("data").and_then(Value::as_object);
            let row = data
                .and_then(|v| v.get("user"))
                .filter(|v| v.is_object())
                .or_else(|| data.map(|_| &envelope["data"]))
                .cloned()
                .unwrap_or_else(|| json!({"username":name}));
            Ok(
                json!({"action":action,"name":name,"user":Self::mt_user_row(&row,action=="rotate"),"revision":envelope.get("revision").cloned().unwrap_or(Value::Null)}),
            )
        })();
        result
            .map(|value| value.as_object().cloned().unwrap_or_default())
            .unwrap_or_else(error_response)
    }

    fn mt_reload_status(&self, reload_id: &Value) -> Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let id = reload_id
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| reload_id.to_string());
            match self.mt_api("GET", &format!("/v1/system/reload/{id}"), None, "", None) {
                Ok(envelope) => {
                    let mut status = envelope
                        .get("data")
                        .filter(|v| v.is_object())
                        .cloned()
                        .unwrap_or_else(|| json!({"state":"unknown"}));
                    status["reload_id"] = reload_id.clone();
                    let state = status.get("state").and_then(Value::as_str).unwrap_or("");
                    if matches!(state, "succeeded" | "rolled_back" | "failed")
                        || std::time::Instant::now() >= deadline
                    {
                        return status;
                    }
                }
                Err(error) => return json!({"state":"unknown","reload_id":reload_id,"error":error}),
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }

    fn mt_reload(&self, patch: Value, revision: Option<&str>) -> Result<Value, String> {
        let envelope = self.mt_api(
            "PATCH",
            "/v1/config",
            Some(&patch),
            "reload=drain&timeout_secs=30",
            revision,
        )?;
        let data = envelope.get("data").and_then(Value::as_object);
        let accepted = data
            .and_then(|v| v.get("reload"))
            .and_then(Value::as_object);
        let reload_id = accepted
            .and_then(|v| v.get("reload_id").or_else(|| v.get("id")))
            .cloned();
        let mut status = reload_id
            .as_ref()
            .map(|id| self.mt_reload_status(id))
            .unwrap_or_else(|| json!({"state":"unchanged","reload_id":null}));
        status["runtime_reload_required"] = json!(
            data.and_then(|v| v.get("runtime_reload_required"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        );
        status["process_restart_required"] = json!(
            data.and_then(|v| v.get("process_restart_required"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        );
        status["deferred_process_fields"] = data
            .and_then(|v| v.get("deferred_process_fields"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into();
        status["revision"] = data
            .and_then(|v| v.get("revision"))
            .or_else(|| envelope.get("revision"))
            .cloned()
            .unwrap_or(Value::Null);
        Ok(status)
    }

    fn mtproto_domain(
        &self,
        raw_domain: Option<&Value>,
        raw_keep: Option<&Value>,
    ) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let host = require_domain(raw_domain)?;
            let keep = json_truthy(raw_keep);
            let (censorship, revision) = self.mt_censorship()?;
            let current = censorship
                .get("tls_domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut pool = Vec::<String>::new();
            if keep {
                let extras = censorship
                    .get("tls_domains")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for candidate in std::iter::once(Value::String(current.clone())).chain(extras) {
                    if let Some(candidate) =
                        candidate.as_str().filter(|s| !s.is_empty() && *s != host)
                    {
                        if !pool.iter().any(|v| v == candidate) {
                            pool.push(candidate.to_owned());
                        }
                    }
                }
            }
            let reload = self.mt_reload(
                json!({"censorship":{"tls_domain":host,"tls_domains":pool}}),
                revision.as_deref(),
            )?;
            Ok(
                json!({"domain":host,"previous":current,"pool":pool,"keep_previous":keep,"reload":reload}),
            )
        })();
        result
            .map(|value| value.as_object().cloned().unwrap_or_default())
            .unwrap_or_else(error_response)
    }

    fn mtproto_pool(&self, raw_domains: Option<&Value>) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let Some(domains) = raw_domains.and_then(Value::as_array) else {
                return Err("domains must be a list".to_owned());
            };
            let mut pool = Vec::<String>::new();
            for domain in domains {
                let host = require_domain(Some(domain))?;
                if !pool.contains(&host) {
                    pool.push(host);
                }
            }
            let (censorship, revision) = self.mt_censorship()?;
            let current = censorship
                .get("tls_domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            pool.retain(|host| host != &current || current.is_empty());
            let reload = self.mt_reload(
                json!({"censorship":{"tls_domains":pool}}),
                revision.as_deref(),
            )?;
            Ok(json!({"domain":current,"pool":pool,"reload":reload}))
        })();
        result
            .map(|value| value.as_object().cloned().unwrap_or_default())
            .unwrap_or_else(error_response)
    }

    fn backups(&self) -> AgentResponse {
        let directory = &self.config.backup_dir;
        let exists = directory.is_dir();
        let mut archives = Vec::<(i64, i64, PathBuf, u64)>::new();
        if exists {
            let entries = match std::fs::read_dir(directory) {
                Ok(entries) => entries,
                Err(error) => {
                    return error_response(format!("cannot list backup directory: {error}"));
                }
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        return error_response(format!(
                            "cannot read backup directory entry: {error}"
                        ));
                    }
                };
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".tar.gz.enc"))
                    && path.is_file()
                {
                    match entry.metadata() {
                        Ok(metadata) => archives.push((
                            metadata.mtime(),
                            metadata.mtime_nsec(),
                            path,
                            metadata.len(),
                        )),
                        Err(error) => {
                            return error_response(format!("cannot stat backup archive: {error}"));
                        }
                    }
                }
            }
        }
        archives.sort_by_key(|archive| std::cmp::Reverse((archive.0, archive.1)));
        let count = archives.len();
        let listed = archives
            .iter()
            .take(20)
            .map(|(seconds, _, path, size)| {
                json!({
                    "name":path.file_name().unwrap_or_default().to_string_lossy(),
                    "size":size,
                    "created":utc_timestamp(*seconds)
                })
            })
            .collect::<Vec<_>>();
        json!({
            "directory":directory.display().to_string(),
            "exists":exists,
            "retention":self.config.backup_retention,
            "count":count,
            "archives":listed,
            "source_db":self.config.backup_source_db.display().to_string(),
            "source_present":self.config.backup_source_db.is_file(),
            "key_present":self.config.backup_key_file.is_file()
        })
        .as_object()
        .cloned()
        .unwrap_or_default()
    }

    fn stats_request(
        &self,
        path: &str,
        method: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        if !matches!(path, "/online" | "/traffic" | "/dump/streams" | "/kick") {
            return Err("unsupported Hysteria2 stats endpoint".to_owned());
        }
        if (path == "/kick" && method != "POST") || (path != "/kick" && method != "GET") {
            return Err("unsupported Hysteria2 stats method".to_owned());
        }
        if self.config.hysteria_stats_url.is_empty() {
            return Err(
                "HYSTERIA_STATS_URL is empty: Traffic Stats API is not configured".to_owned(),
            );
        }
        let url = format!(
            "{}{}",
            self.config.hysteria_stats_url.trim_end_matches('/'),
            path
        );
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(self.config.command_timeout))
            .build();
        let mut request = agent.request(method, &url);
        if !self.config.hysteria_stats_secret.is_empty() {
            request = request.set("Authorization", &self.config.hysteria_stats_secret);
        }
        let response = if let Some(body) = body {
            request
                .set("Content-Type", "application/json")
                .send_json(body)
        } else {
            request.call()
        }
        .map_err(|error| error.to_string())?;
        let limit = if path == "/dump/streams" {
            8 * 1024 * 1024
        } else {
            262_144
        };
        let mut raw = Vec::new();
        response
            .into_reader()
            .take((limit + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|error| error.to_string())?;
        if raw.len() > limit {
            return Err(format!("{path} response exceeds {limit} bytes"));
        }
        if raw.iter().all(u8::is_ascii_whitespace) && method == "POST" {
            return Ok(json!({}));
        }
        let payload: Value = serde_json::from_slice(&raw)
            .map_err(|error| format!("{path} returned invalid JSON: {error}"))?;
        if !payload.is_object() {
            return Err(format!("{path} response is not a JSON object"));
        }
        Ok(payload)
    }

    fn hy2_stats(&self) -> AgentResponse {
        let mut result = json!({"configured":false,"online":{},"traffic":{},"error":null});
        if self.config.hysteria_stats_url.is_empty() {
            result["error"] = json!(
                "HYSTERIA_STATS_URL is empty: trafficStats is not enabled in Hysteria2 config"
            );
            return result.as_object().cloned().unwrap_or_default();
        }
        result["configured"] = json!(true);
        let online = match self.stats_request("/online", "GET", None) {
            Ok(value) => value,
            Err(error) => {
                result["error"] = json!(format!(
                    "Traffic Stats API unavailable: {}",
                    truncate(&error, 200)
                ));
                return result.as_object().cloned().unwrap_or_default();
            }
        };
        let traffic = match self.stats_request("/traffic", "GET", None) {
            Ok(value) => value,
            Err(error) => {
                result["error"] = json!(format!(
                    "Traffic Stats API unavailable: {}",
                    truncate(&error, 200)
                ));
                return result.as_object().cloned().unwrap_or_default();
            }
        };
        let online_map = online
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, count)| !name.is_empty() && is_json_integer(count))
            .map(|(name, count)| (name.clone(), count.clone()))
            .collect::<serde_json::Map<_, _>>();
        let traffic_map = traffic
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, entry)| {
                let tx = entry.get("tx")?;
                let rx = entry.get("rx")?;
                (is_json_integer(tx) && is_json_integer(rx))
                    .then(|| (name.clone(), json!({"tx":tx,"rx":rx})))
            })
            .collect::<serde_json::Map<_, _>>();
        result["online"] = Value::Object(online_map);
        result["traffic"] = Value::Object(traffic_map);
        result["server_started_at"] = self
            .run(&[
                self.config.systemctl_bin.display().to_string(),
                "show".into(),
                "-p".into(),
                "ActiveEnterTimestamp".into(),
                "--value".into(),
                self.config.hysteria_service.clone(),
            ])
            .ok()
            .filter(|value| !value.is_empty())
            .map(Value::String)
            .unwrap_or(Value::Null);
        result.as_object().cloned().unwrap_or_default()
    }

    fn hy2_streams(&self) -> AgentResponse {
        let mut result = json!({"configured":!self.config.hysteria_stats_url.is_empty(),"streams":[],"total_streams":0,"error":null});
        if self.config.hysteria_stats_url.is_empty() {
            result["error"] =
                json!("HYSTERIA_STATS_URL is empty: Traffic Stats API is not configured");
            return result.as_object().cloned().unwrap_or_default();
        }
        let payload = match self.stats_request("/dump/streams", "GET", None) {
            Ok(value) => value,
            Err(error) => {
                result["error"] = json!(format!(
                    "Traffic Stats API unavailable: {}",
                    truncate(&error, 200)
                ));
                return result.as_object().cloned().unwrap_or_default();
            }
        };
        let streams: &[Value] = match payload.get("streams") {
            None => &[],
            Some(Value::Array(streams)) => streams,
            Some(_) => {
                result["error"] = json!("/dump/streams: streams field is not an array");
                return result.as_object().cloned().unwrap_or_default();
            }
        };
        result["total_streams"] = json!(streams.len());
        const FIELDS: &[&str] = &[
            "state",
            "auth",
            "connection",
            "stream",
            "req_addr",
            "hooked_req_addr",
            "tx",
            "rx",
            "initial_at",
            "last_active_at",
        ];
        result["streams"] = json!(
            streams
                .iter()
                .filter_map(Value::as_object)
                .take(5000)
                .map(|row| {
                    let mut safe = serde_json::Map::new();
                    for field in FIELDS {
                        safe.insert(
                            (*field).to_owned(),
                            row.get(*field).cloned().unwrap_or(Value::Null),
                        );
                    }
                    Value::Object(safe)
                })
                .collect::<Vec<_>>()
        );
        result.as_object().cloned().unwrap_or_default()
    }

    fn hy2_kick(&self, raw_names: Option<&Value>) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            if self.config.hysteria_stats_url.is_empty() {
                return Err(
                    "HYSTERIA_STATS_URL is empty: Traffic Stats API is not configured".to_owned(),
                );
            }
            let names = raw_names
                .and_then(Value::as_array)
                .ok_or_else(|| "Hysteria2 kick expects 1-100 client names".to_owned())?;
            if names.is_empty() || names.len() > 100 {
                return Err("Hysteria2 kick expects 1-100 client names".to_owned());
            }
            let clients = names
                .iter()
                .map(|name| require_name(Some(name)))
                .collect::<Result<Vec<_>, _>>()?;
            let body = json!(clients);
            self.stats_request("/kick", "POST", Some(&body))
                .map_err(|error| format!("Hysteria2 kick failed: {}", truncate(&error, 200)))?;
            Ok(json!({"kicked":clients}))
        })();
        match result {
            Ok(value) => value.as_object().cloned().unwrap_or_default(),
            Err(error) => error_response(error),
        }
    }

    fn hy2_config(&self) -> AgentResponse {
        let path = &self.config.hysteria_config;
        if !path.is_file() {
            return json!({"configured":false,"error":"Hysteria2 config not found"})
                .as_object()
                .cloned()
                .unwrap_or_default();
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                return json!({"configured":true,"error":format!("cannot read YAML: {error}")})
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
            }
        };
        let data: serde_yaml::Value = match serde_yaml::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                return json!({"configured":true,"error":format!("YAML parse error: {error}")})
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
            }
        };
        let Some(root) = data.as_mapping() else {
            return json!({"configured":true,"error":"config.yaml root must be a mapping"})
                .as_object()
                .cloned()
                .unwrap_or_default();
        };
        let obfs = yaml_mapping(yaml_get(Some(root), "obfs"));
        let congestion = yaml_mapping(yaml_get(Some(root), "congestion"));
        let bandwidth = yaml_mapping(yaml_get(Some(root), "bandwidth"));
        let sniff = yaml_mapping(yaml_get(Some(root), "sniff"));
        let quic = yaml_mapping(yaml_get(Some(root), "quic"));
        let resolver = yaml_mapping(yaml_get(Some(root), "resolver"));
        let masquerade = yaml_mapping(yaml_get(Some(root), "masquerade"));
        let masquerade_proxy = yaml_mapping(yaml_get(masquerade, "proxy"));
        let resolver_type = yaml_string(yaml_get(resolver, "type")).unwrap_or("system");
        let resolver_options = if resolver_type == "system" {
            None
        } else {
            yaml_mapping(yaml_get(resolver, resolver_type))
        };
        json!({
            "configured":true,"error":null,
            "listen":yaml_json(yaml_get(Some(root),"listen")),
            "obfs_type":yaml_json(yaml_get(obfs,"type")),
            "congestion":yaml_string(yaml_get(congestion,"type")).unwrap_or("bbr"),
            "bbr_profile":yaml_string(yaml_get(congestion,"bbrProfile")).unwrap_or("standard"),
            "bandwidth_up":yaml_json_or(yaml_get(bandwidth,"up"),json!("")),
            "bandwidth_down":yaml_json_or(yaml_get(bandwidth,"down"),json!("")),
            "disable_udp":yaml_bool(yaml_get(Some(root),"disableUDP"),false),
            "udp_idle_timeout":yaml_json_or(yaml_get(Some(root),"udpIdleTimeout"),json!("60s")),
            "speed_test":yaml_bool(yaml_get(Some(root),"speedTest"),false),
            "sniff_enabled":yaml_bool(yaml_get(sniff,"enable"),false),
            "sniff_timeout":yaml_json_or(yaml_get(sniff,"timeout"),json!("2s")),
            "quic_max_idle_timeout":yaml_json_or(yaml_get(quic,"maxIdleTimeout"),json!("30s")),
            "quic_max_incoming_streams":yaml_json_or(yaml_get(quic,"maxIncomingStreams"),json!(1024)),
            "quic_disable_path_mtu_discovery":yaml_bool(yaml_get(quic,"disablePathMTUDiscovery"),false),
            "resolver_type":resolver_type,
            "resolver_addr":yaml_json_or(yaml_get(resolver_options,"addr"),json!("")),
            "resolver_timeout":yaml_json_or(yaml_get(resolver_options,"timeout"),json!("4s")),
            "resolver_sni":yaml_json_or(yaml_get(resolver_options,"sni"),json!("")),
            "resolver_insecure":yaml_bool(yaml_get(resolver_options,"insecure"),false),
            "masquerade_type":yaml_json(yaml_get(masquerade,"type")),
            "masquerade_proxy_url":yaml_json_or(yaml_get(masquerade_proxy,"url"),json!("")),
            "masquerade_rewrite_host":yaml_bool(yaml_get(masquerade_proxy,"rewriteHost"),false)
        }).as_object().cloned().unwrap_or_default()
    }

    fn service_state(&self, service: &str) -> Option<String> {
        self.run(&[
            self.config.systemctl_bin.display().to_string(),
            "is-active".into(),
            service.to_owned(),
        ])
        .ok()
        .filter(|state| !state.is_empty())
    }

    fn hysteria(&self) -> AgentResponse {
        let path = &self.config.hysteria_config;
        let mut result = json!({
            "installed":path.is_file(),"config":path.display().to_string(),"port":null,
            "obfs":null,"pin_sha256":null,"sni":if self.config.hysteria_sni.is_empty(){Value::Null}else{json!(self.config.hysteria_sni)},
            "auth_type":null,"service":self.config.hysteria_service,"state":null,"error":null,"version":null
        });
        if !path.is_file() {
            result["error"] = json!("Hysteria2 config not found");
            return result.as_object().cloned().unwrap_or_default();
        }
        let version = self
            .run(&[
                self.config.hysteria_bin.display().to_string(),
                "version".into(),
            ])
            .unwrap_or_default();
        result["version"] = version
            .lines()
            .find_map(|line| line.strip_prefix("Version:").map(str::trim))
            .map(|version| json!(version.split_whitespace().next().unwrap_or(version)))
            .or_else(|| version.lines().next().map(|line| json!(truncate(line, 80))))
            .unwrap_or(Value::Null);
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                result["error"] = json!(error.to_string());
                return result.as_object().cloned().unwrap_or_default();
            }
        };
        if let Some(value) = text
            .lines()
            .find_map(|line| line.strip_prefix("listen:").map(str::trim))
        {
            let listen = value.trim_matches(['"', '\'']);
            result["port"] = json!(listen.rsplit(':').next().unwrap_or(listen));
        }
        let parsed: serde_yaml::Value = match serde_yaml::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                result["error"] = json!(format!("YAML parse error: {error}"));
                return result.as_object().cloned().unwrap_or_default();
            }
        };
        let root = parsed.as_mapping();
        let obfs = root.and_then(|map| yaml_mapping(yaml_get(Some(map), "obfs")));
        let salamander = yaml_mapping(yaml_get(obfs, "salamander"));
        result["obfs"] = json!({"type":yaml_json(yaml_get(obfs,"type")),"password":yaml_json(yaml_get(salamander,"password"))});
        result["auth_type"] = yaml_json(
            root.and_then(|map| yaml_get(Some(map), "auth"))
                .and_then(serde_yaml::Value::as_mapping)
                .and_then(|map| yaml_get(Some(map), "type")),
        );
        result["state"] = self
            .service_state(&self.config.hysteria_service)
            .map(Value::String)
            .unwrap_or(Value::Null);
        if self.config.hysteria_cert.is_file() {
            match self.run(&[
                self.config.openssl_bin.display().to_string(),
                "x509".into(),
                "-noout".into(),
                "-fingerprint".into(),
                "-sha256".into(),
                "-in".into(),
                self.config.hysteria_cert.display().to_string(),
            ]) {
                Ok(printed) => {
                    result["pin_sha256"] = json!(
                        printed
                            .split_once('=')
                            .map(|(_, fingerprint)| fingerprint.replace(':', "").trim().to_owned())
                            .unwrap_or_default()
                    )
                }
                Err(error) => result["error"] = json!(error.to_string()),
            }
        } else {
            result["error"] = json!("Hysteria2 certificate not found");
        }
        result.as_object().cloned().unwrap_or_default()
    }

    fn hy2_apply_config(&self, raw_payload: Option<&Value>) -> AgentResponse {
        let result = self.hy2_apply_config_inner(raw_payload);
        match result {
            Ok(value) => value.as_object().cloned().unwrap_or_default(),
            Err(error) => error_response(error),
        }
    }

    fn hy2_apply_config_inner(&self, raw_payload: Option<&Value>) -> Result<Value, String> {
        let payload = raw_payload
            .and_then(Value::as_object)
            .ok_or_else(|| "Hysteria2 config payload must be an object".to_owned())?;
        const ALLOWED: &[&str] = &[
            "congestion",
            "bbr_profile",
            "bandwidth_up",
            "bandwidth_down",
            "disable_udp",
            "udp_idle_timeout",
            "speed_test",
            "sniff_enabled",
            "sniff_timeout",
            "obfs_password",
            "quic_max_idle_timeout",
            "quic_max_incoming_streams",
            "quic_disable_path_mtu_discovery",
            "resolver_type",
            "resolver_addr",
            "resolver_timeout",
            "resolver_sni",
            "resolver_insecure",
            "masquerade_proxy_url",
            "masquerade_rewrite_host",
        ];
        if payload.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
            return Err("Hysteria2 config contains unsupported fields".to_owned());
        }
        let path = &self.config.hysteria_config;
        if !path.is_file() {
            return Err("Hysteria2 config not found".to_owned());
        }
        let previous = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read current Hysteria2 config: {error}"))?;
        let mut data: serde_yaml::Value = serde_yaml::from_str(&previous)
            .map_err(|error| format!("cannot parse current Hysteria2 config: {error}"))?;
        let root = data
            .as_mapping_mut()
            .ok_or_else(|| "refusing to modify config: expected YAML mapping".to_owned())?;
        let auth = yaml_mapping(root.get(yaml_key("auth")));
        if yaml_string(yaml_get(auth, "type")) != Some("http") {
            return Err("refusing to modify config: expected existing auth.type=http".to_owned());
        }

        let congestion = payload
            .get("congestion")
            .map(json_python_string)
            .unwrap_or_else(|| "bbr".to_owned());
        let profile = payload
            .get("bbr_profile")
            .map(json_python_string)
            .unwrap_or_else(|| "standard".to_owned());
        if !["bbr", "reno"].contains(&congestion.as_str())
            || !["standard", "conservative", "aggressive"].contains(&profile.as_str())
        {
            return Err("unsupported congestion controller or BBR profile".to_owned());
        }
        let mut bandwidth = serde_yaml::Mapping::new();
        for (field, key) in [("bandwidth_up", "up"), ("bandwidth_down", "down")] {
            let value = payload
                .get(field)
                .map(json_python_string)
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if !value.is_empty() {
                if !valid_bandwidth(&value) {
                    return Err(format!(
                        "{field}: use e.g. 20mbps or 20 mbps; empty or 0 means no limit"
                    ));
                }
                bandwidth.insert(yaml_key(key), serde_yaml::Value::String(value));
            }
        }
        let udp_timeout = strict_string(payload, "udp_idle_timeout", "60s")?;
        let udp_seconds = parse_duration_seconds(udp_timeout, "udp_idle_timeout")?;
        if !(2.0..=600.0).contains(&udp_seconds) {
            return Err("udp_idle_timeout must be between 2s and 600s".to_owned());
        }
        let sniff_timeout = strict_string(payload, "sniff_timeout", "2s")?;
        validate_duration(sniff_timeout, "sniff_timeout")?;
        let quic_timeout = strict_string(payload, "quic_max_idle_timeout", "30s")?;
        let quic_seconds = parse_duration_seconds(quic_timeout, "quic_max_idle_timeout")?;
        if !(4.0..=120.0).contains(&quic_seconds) {
            return Err("quic_max_idle_timeout must be between 4s and 120s".to_owned());
        }
        let max_streams = match payload.get("quic_max_incoming_streams") {
            None => 1024,
            Some(Value::Number(number)) => number.as_u64().ok_or_else(|| {
                "quic_max_incoming_streams must be an integer from 8 to 65535".to_owned()
            })?,
            Some(_) => {
                return Err(
                    "quic_max_incoming_streams must be an integer from 8 to 65535".to_owned(),
                );
            }
        };
        if !(8..=65535).contains(&max_streams) {
            return Err("quic_max_incoming_streams must be an integer from 8 to 65535".to_owned());
        }
        let resolver_type = payload
            .get("resolver_type")
            .map(json_python_string)
            .unwrap_or_else(|| "system".to_owned());
        if !["system", "udp", "tcp", "tls", "https"].contains(&resolver_type.as_str()) {
            return Err("unsupported resolver type".to_owned());
        }
        let resolver_addr = payload
            .get("resolver_addr")
            .map(json_python_string)
            .unwrap_or_default();
        let resolver_addr = resolver_addr.trim();
        let resolver_timeout = strict_string(payload, "resolver_timeout", "4s")?;
        validate_duration(resolver_timeout, "resolver_timeout")?;
        let resolver_sni = payload
            .get("resolver_sni")
            .map(json_python_string)
            .unwrap_or_default();
        let resolver_sni = resolver_sni.trim();
        if resolver_type != "system" {
            if !valid_resolver_address(resolver_addr) {
                return Err("resolver_addr must be host:port or [IPv6]:port".to_owned());
            }
            if ["tls", "https"].contains(&resolver_type.as_str()) && !valid_hostname(resolver_sni) {
                return Err("TLS/HTTPS resolver requires a valid SNI hostname".to_owned());
            }
        }
        for key in [
            "disable_udp",
            "speed_test",
            "sniff_enabled",
            "quic_disable_path_mtu_discovery",
            "resolver_insecure",
            "masquerade_rewrite_host",
        ] {
            if payload.get(key).is_some_and(|value| !value.is_boolean()) {
                return Err(format!("{key} must be boolean"));
            }
        }
        let masquerade_url = payload
            .get("masquerade_proxy_url")
            .map(json_python_string)
            .unwrap_or_default();
        let masquerade_url = masquerade_url.trim();
        if !masquerade_url.is_empty() && !valid_masquerade_url(masquerade_url) {
            return Err(
                "masquerade_proxy_url must be an HTTP(S) URL without credentials or fragment"
                    .to_owned(),
            );
        }

        let root = data.as_mapping_mut().expect("root mapping validated");
        let congestion_value = if congestion == "bbr" {
            yaml_mapping_value([
                ("type", yaml_string_value("bbr")),
                ("bbrProfile", yaml_string_value(&profile)),
            ])
        } else {
            yaml_mapping_value([("type", yaml_string_value("reno"))])
        };
        root.insert(yaml_key("congestion"), congestion_value);
        let existing = yaml_mapping(yaml_get(Some(root), "bandwidth"));
        if yaml_get(Some(root), "bandwidth").is_some() && existing.is_none() {
            return Err("existing bandwidth section must be a mapping".to_owned());
        }
        let mut merged = existing.cloned().unwrap_or_default();
        for key in ["up", "down"] {
            merged.remove(yaml_key(key));
        }
        for (key, value) in bandwidth {
            if value.as_str() != Some("0") {
                merged.insert(key, value);
            }
        }
        if merged.is_empty() {
            root.remove(yaml_key("bandwidth"));
        } else {
            root.insert(yaml_key("bandwidth"), serde_yaml::Value::Mapping(merged));
        }
        root.insert(
            yaml_key("disableUDP"),
            serde_yaml::Value::Bool(
                payload
                    .get("disable_udp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        );
        root.insert(yaml_key("udpIdleTimeout"), yaml_string_value(udp_timeout));
        root.insert(
            yaml_key("speedTest"),
            serde_yaml::Value::Bool(
                payload
                    .get("speed_test")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        );
        let mut sniff =
            existing_mapping(root, "sniff", "existing sniff section must be a mapping")?;
        sniff.insert(
            yaml_key("enable"),
            serde_yaml::Value::Bool(
                payload
                    .get("sniff_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        );
        sniff.insert(yaml_key("timeout"), yaml_string_value(sniff_timeout));
        root.insert(yaml_key("sniff"), serde_yaml::Value::Mapping(sniff));
        let mut quic = existing_mapping(root, "quic", "existing quic section must be a mapping")?;
        quic.insert(yaml_key("maxIdleTimeout"), yaml_string_value(quic_timeout));
        quic.insert(
            yaml_key("maxIncomingStreams"),
            serde_yaml::Value::Number(max_streams.into()),
        );
        quic.insert(
            yaml_key("disablePathMTUDiscovery"),
            serde_yaml::Value::Bool(
                payload
                    .get("quic_disable_path_mtu_discovery")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        );
        root.insert(yaml_key("quic"), serde_yaml::Value::Mapping(quic));

        if !masquerade_url.is_empty() {
            let mut masquerade = existing_mapping(
                root,
                "masquerade",
                "existing masquerade section must be a mapping",
            )?;
            let mut proxy = match masquerade.get(yaml_key("proxy")) {
                None | Some(serde_yaml::Value::Null) => serde_yaml::Mapping::new(),
                Some(serde_yaml::Value::Mapping(mapping)) => mapping.clone(),
                _ => return Err("existing masquerade.proxy section must be a mapping".to_owned()),
            };
            proxy.insert(yaml_key("url"), yaml_string_value(masquerade_url));
            let rewrite = payload
                .get("masquerade_rewrite_host")
                .and_then(Value::as_bool)
                .or_else(|| {
                    proxy
                        .get(yaml_key("rewriteHost"))
                        .and_then(serde_yaml::Value::as_bool)
                })
                .unwrap_or(false);
            proxy.insert(yaml_key("rewriteHost"), serde_yaml::Value::Bool(rewrite));
            masquerade.insert(yaml_key("type"), yaml_string_value("proxy"));
            masquerade.insert(yaml_key("proxy"), serde_yaml::Value::Mapping(proxy));
            root.insert(
                yaml_key("masquerade"),
                serde_yaml::Value::Mapping(masquerade),
            );
        }
        if resolver_type == "system" {
            root.remove(yaml_key("resolver"));
        } else {
            let mut resolver = existing_mapping(
                root,
                "resolver",
                "existing resolver section must be a mapping",
            )?;
            let mut options = yaml_mapping(resolver.get(yaml_key(&resolver_type)))
                .cloned()
                .unwrap_or_default();
            options.insert(yaml_key("addr"), yaml_string_value(resolver_addr));
            options.insert(yaml_key("timeout"), yaml_string_value(resolver_timeout));
            if ["tls", "https"].contains(&resolver_type.as_str()) {
                options.insert(yaml_key("sni"), yaml_string_value(resolver_sni));
                options.insert(
                    yaml_key("insecure"),
                    serde_yaml::Value::Bool(
                        payload
                            .get("resolver_insecure")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    ),
                );
            }
            resolver.insert(yaml_key("type"), yaml_string_value(&resolver_type));
            resolver.insert(
                yaml_key(&resolver_type),
                serde_yaml::Value::Mapping(options),
            );
            root.insert(yaml_key("resolver"), serde_yaml::Value::Mapping(resolver));
        }
        let obfs_password = payload
            .get("obfs_password")
            .map(json_python_string)
            .unwrap_or_default();
        let obfs_password = obfs_password.as_str();
        if !obfs_password.is_empty() {
            let length = obfs_password.chars().count();
            if !(8..=256).contains(&length) || obfs_password.contains(['\n', '\r']) {
                return Err(
                    "obfs_password must contain 8-256 characters without line breaks".to_owned(),
                );
            }
            let mut obfs =
                existing_mapping(root, "obfs", "existing obfs section must be a mapping")?;
            if yaml_string(obfs.get(yaml_key("type"))) != Some("salamander") {
                return Err("obfs password rotation currently supports salamander only".to_owned());
            }
            let mut salamander = match obfs.get(yaml_key("salamander")) {
                None | Some(serde_yaml::Value::Null) => serde_yaml::Mapping::new(),
                Some(serde_yaml::Value::Mapping(mapping)) => mapping.clone(),
                _ => return Err("existing obfs.salamander section must be a mapping".to_owned()),
            };
            salamander.insert(yaml_key("password"), yaml_string_value(obfs_password));
            obfs.insert(
                yaml_key("salamander"),
                serde_yaml::Value::Mapping(salamander),
            );
            root.insert(yaml_key("obfs"), serde_yaml::Value::Mapping(obfs));
        }

        let serialized = serde_yaml::to_string(&data).map_err(|error| error.to_string())?;
        let now = std::time::SystemTime::now();
        let nanos = now
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos();
        let backup = path.with_file_name(format!(
            "{}.{}-{nanos:09}.bak",
            path.file_name().unwrap_or_default().to_string_lossy(),
            backup_timestamp(now)
        ));
        let mut backup_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&backup)
            .map_err(|error| format!("cannot create Hysteria2 backup: {error}"))?;
        use std::io::Write;
        if let Err(error) = backup_file
            .write_all(previous.as_bytes())
            .and_then(|_| backup_file.sync_all())
        {
            let _ = std::fs::remove_file(&backup);
            return Err(format!("cannot write Hysteria2 backup: {error}"));
        }
        drop(backup_file);
        if let Err(error) = write_atomic(path, &serialized) {
            return Err(format!("cannot write Hysteria2 config: {error}"));
        }
        let restart = self
            .run(&[
                self.config.systemctl_bin.display().to_string(),
                "restart".into(),
                self.config.hysteria_service.clone(),
            ])
            .map_err(|error| error.to_string())
            .and_then(|_| {
                if self.service_state(&self.config.hysteria_service).as_deref() != Some("active") {
                    return Err("Hysteria2 service is not active after restart".to_owned());
                }
                Ok(())
            })
            .and_then(|_| {
                if self.config.hysteria_stats_url.is_empty() {
                    return Ok(());
                }
                let mut last = String::new();
                for attempt in 0..10 {
                    match self.stats_request("/online", "GET", None) {
                        Ok(_) => return Ok(()),
                        Err(error) => {
                            last = error;
                            if attempt < 9 {
                                std::thread::sleep(Duration::from_millis(500));
                            }
                        }
                    }
                }
                Err(format!(
                    "Traffic Stats API did not become ready after restart: {last}"
                ))
            });
        if let Err(failure) = restart {
            let rollback = path.with_file_name(format!(
                ".{}.rollback",
                path.file_name().unwrap_or_default().to_string_lossy()
            ));
            let rollback_result = write_atomic(&rollback, &previous)
                .and_then(|_| std::fs::rename(&rollback, path).map_err(|error| error.to_string()));
            if let Err(error) = rollback_result {
                return Err(format!(
                    "Hysteria2 restart failed; previous config restore failed: {error}; original failure: {failure}"
                ));
            }
            let rollback_error = {
                match self.run(&[
                    self.config.systemctl_bin.display().to_string(),
                    "restart".into(),
                    self.config.hysteria_service.clone(),
                ]) {
                    Err(error) => Some(error.to_string()),
                    Ok(_)
                        if self.service_state(&self.config.hysteria_service).as_deref()
                            != Some("active") =>
                    {
                        Some("previous config restored but service is not active".to_owned())
                    }
                    Ok(_) => None,
                }
            };
            let mut detail =
                format!("Hysteria2 restart failed; previous config restored: {failure}");
            if let Some(error) = rollback_error {
                detail.push_str(&format!("; rollback restart also failed: {error}"));
            }
            return Err(detail);
        }
        Ok(
            json!({"applied":true,"backup":backup.display().to_string(),"service":self.config.hysteria_service}),
        )
    }

    fn fail2ban(&self) -> AgentResponse {
        let binary = &self.config.fail2ban_bin;
        if !binary.exists() && !binary_available_on_path(binary) {
            return json!({"installed":false,"running":false,"jails":[]})
                .as_object()
                .cloned()
                .unwrap_or_default();
        }

        let ping = self.run(&[binary.display().to_string(), "ping".into()]);
        let Ok(ping) = ping else {
            return json!({"installed":true,"running":false,"jails":[]})
                .as_object()
                .cloned()
                .unwrap_or_default();
        };

        let names = self
            .run(&[binary.display().to_string(), "status".into()])
            .ok()
            .map(|output| parse_jail_list(&output))
            .unwrap_or_default();
        let mut jails = Vec::with_capacity(names.len());
        for name in names {
            let mut jail = json!({
                "name": name.clone(),
                "failed": null,
                "banned": null,
                "total": null,
                "banned_ips": []
            });
            if let Ok(report) = self.run(&[binary.display().to_string(), "status".into(), name]) {
                parse_jail_report(&report, &mut jail);
            }
            jails.push(jail);
        }
        json!({"installed":true,"running":ping.contains("pong"),"jails":jails})
            .as_object()
            .cloned()
            .unwrap_or_default()
    }

    fn f2b(
        &self,
        raw_action: Option<&Value>,
        raw_jail: Option<&Value>,
        raw_address: Option<&Value>,
    ) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let action = raw_action
                .and_then(Value::as_str)
                .ok_or_else(|| format!("unknown ban action {}", value_repr(raw_action)))?;
            let command = match action {
                "ban" => "banip",
                "unban" => "unbanip",
                _ => return Err(format!("unknown ban action {}", value_repr(raw_action))),
            };
            let jail = require_jail(raw_jail)?;
            let address = require_ip_address(raw_address)?;
            let report = self.fail2ban();
            if report.get("installed").and_then(Value::as_bool) != Some(true) {
                return Err("fail2ban is not installed on this host".to_owned());
            }
            if report.get("running").and_then(Value::as_bool) != Some(true) {
                return Err("fail2ban is not running".to_owned());
            }
            let known: Vec<String> = report
                .get("jails")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|entry| entry.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .collect();
            if !known.iter().any(|name| name == &jail) {
                return Err(format!(
                    "unknown jail {jail:?}; known: {}",
                    if known.is_empty() {
                        "none".to_owned()
                    } else {
                        known.join(", ")
                    }
                ));
            }
            self.run(&[
                self.config.fail2ban_bin.display().to_string(),
                "set".into(),
                jail.clone(),
                command.into(),
                address.clone(),
            ])
            .map_err(|error| error.to_string())?;
            let after = self.fail2ban();
            let after_jail = after
                .get("jails")
                .and_then(Value::as_array)
                .and_then(|jails| jails.iter().find(|entry| entry["name"] == jail));
            Ok(json!({
                "action": action,
                "jail": jail,
                "ip": address,
                "banned": after_jail.and_then(|entry| entry.get("banned")).cloned().unwrap_or(Value::Null),
                "banned_ips": after_jail.and_then(|entry| entry.get("banned_ips")).cloned().unwrap_or_else(|| json!([]))
            }))
        })();
        match result {
            Ok(value) => value.as_object().cloned().unwrap_or_default(),
            Err(error) => error_response(error),
        }
    }

    fn mutate_lock(&self) -> Result<nix::fcntl::Flock<File>, String> {
        std::fs::create_dir_all(&self.config.peers_dir).map_err(|error| error.to_string())?;
        let lock_path = self.config.peers_dir.join(".lock");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o666)
            .open(&lock_path)
            .map_err(|error| error.to_string())?;
        nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_, error)| error.to_string())
    }

    fn create(&self, raw_name: Option<&Value>) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let name = require_name(raw_name)?;
            let _lock = self.mutate_lock()?;
            let active = self.config.peers_dir.join(format!("{name}.conf"));
            let disabled = self.config.peers_dir.join(format!("{name}.conf.disabled"));
            if active.exists() || disabled.exists() {
                return Err(format!("peer {name} already exists"));
            }
            let private_key = self
                .run(&[self.config.awg_bin.display().to_string(), "genkey".into()])
                .map_err(|e| e.to_string())?;
            let public_key = self
                .run_input(
                    &[self.config.awg_bin.display().to_string(), "pubkey".into()],
                    &private_key,
                )
                .map_err(|e| e.to_string())?;
            if !valid_key(&public_key) {
                return Err("amneziawg-tools returned an unusable public key".to_owned());
            }
            let address = self.next_address().map_err(|e| e.to_string())?;
            let server_key = self
                .run(&[
                    self.config.awg_bin.display().to_string(),
                    "show".into(),
                    self.config.interface.clone(),
                    "public-key".into(),
                ])
                .map_err(|e| e.to_string())?;
            let port = self
                .run(&[
                    self.config.awg_bin.display().to_string(),
                    "show".into(),
                    self.config.interface.clone(),
                    "listen-port".into(),
                ])
                .map_err(|e| e.to_string())?;
            let endpoint = self.endpoint().map_err(|e| e.to_string())?;
            let document = peer_document(&name, &public_key, &address);
            write_atomic(&active, &document)?;
            if let Err(error) = self.run(&[
                self.config.awg_bin.display().to_string(),
                "addconf".into(),
                self.config.interface.clone(),
                active.display().to_string(),
            ]) {
                let _ = std::fs::remove_file(&active);
                return Err(error.to_string());
            }
            let client =
                self.client_config(&private_key, &server_key, &address, &endpoint, &port)?;
            Ok(json!({"name":name,"address":address,"public_key":public_key,"config":client}))
        })();
        match result {
            Ok(value) => value.as_object().cloned().unwrap_or_default(),
            Err(error) => error_response(error),
        }
    }

    fn peer_action(&self, action: &str, raw_key: Option<&Value>) -> AgentResponse {
        let result = (|| -> Result<Value, String> {
            let key = require_key(raw_key)?;
            let _lock = self.mutate_lock()?;
            let peer = self
                .managed_peers()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|peer| peer.public_key == key)
                .ok_or_else(|| "no peer managed by this panel has that key".to_owned())?;
            let source = PathBuf::from(&peer.path);
            let active = self.config.peers_dir.join(format!("{}.conf", peer.name));
            let disabled = self
                .config
                .peers_dir
                .join(format!("{}.conf.disabled", peer.name));
            match action {
                "enable" if peer.status == "active" => {}
                "enable" => {
                    std::fs::rename(&source, &active).map_err(|e| e.to_string())?;
                    if let Err(error) = self.run(&[
                        self.config.awg_bin.display().to_string(),
                        "addconf".into(),
                        self.config.interface.clone(),
                        active.display().to_string(),
                    ]) {
                        let rollback = std::fs::rename(&active, &source);
                        return Err(match rollback {
                            Ok(()) => error.to_string(),
                            Err(e) => format!("{}; rollback failed: {e}", error),
                        });
                    }
                }
                "disable" if peer.status == "disabled" => {}
                "disable" => {
                    self.remove_runtime(&key)?;
                    std::fs::rename(&source, &disabled).map_err(|e| e.to_string())?;
                }
                "delete" => {
                    self.remove_runtime(&key)?;
                    std::fs::remove_file(&source).map_err(|e| e.to_string())?;
                }
                _ => return Err(format!("unsupported peer action {action}")),
            }
            let status = match action {
                "enable" => "active",
                "disable" => "disabled",
                _ => "deleted",
            };
            Ok(json!({"name":peer.name,"address":peer.address,"status":status}))
        })();
        match result {
            Ok(value) => value.as_object().cloned().unwrap_or_default(),
            Err(error) => error_response(error),
        }
    }

    fn remove_runtime(&self, key: &str) -> Result<(), String> {
        match self.run(&[
            self.config.awg_bin.display().to_string(),
            "set".into(),
            self.config.interface.clone(),
            "peer".into(),
            key.to_owned(),
            "remove".into(),
        ]) {
            Ok(_) => Ok(()),
            Err(error) if error.to_string().contains("No such peer") => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Move legacy panel-peer blocks from the interface config into managed drop-ins.
    /// This is a CLI-only maintenance operation, matching the Python agent's --migrate.
    pub fn migrate(&self) -> Result<Value, String> {
        if !self.config.interface_config.is_file() {
            return Err(format!(
                "{} is missing",
                self.config.interface_config.display()
            ));
        }
        let _lock = self.mutate_lock()?;
        let original = std::fs::read_to_string(&self.config.interface_config)
            .map_err(|error| error.to_string())?;
        let blocks = parse_legacy_blocks(&original)?;
        if blocks.is_empty() {
            return Ok(json!({"migrated": [], "backup": null}));
        }

        let mut created = Vec::new();
        let migration = (|| -> Result<Value, String> {
            let mut names = Vec::new();
            for block in &blocks {
                let name = require_name(Some(&Value::String(block.name.clone())))?;
                let active = self.config.peers_dir.join(format!("{name}.conf"));
                let disabled = self.config.peers_dir.join(format!("{name}.conf.disabled"));
                if active.exists() || disabled.exists() {
                    return Err(format!(
                        "drop-in for {name} already exists; refusing to migrate"
                    ));
                }
                let target = self.config.peers_dir.join(format!("{name}.conf"));
                created.push(target.clone());
                write_atomic(&target, &peer_document(&name, &block.key, &block.address))?;
                names.push(name);
            }

            let stamp = backup_timestamp(std::time::SystemTime::now());
            let backup = self.config.interface_config.with_file_name(format!(
                "{}.bak.{stamp}",
                self.config
                    .interface_config
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
            ));
            copy_with_metadata(&self.config.interface_config, &backup)?;

            let mut rewritten = String::with_capacity(original.len());
            let mut cursor = 0;
            for block in &blocks {
                rewritten.push_str(&original[cursor..block.start]);
                cursor = block.end;
            }
            rewritten.push_str(&original[cursor..]);
            write_atomic(&self.config.interface_config, &rewritten)?;
            Ok(json!({"migrated": names, "backup": backup.display().to_string()}))
        })();

        if let Err(error) = &migration {
            let mut rollback_errors = Vec::new();
            for path in created.iter().rev() {
                if let Err(error) = std::fs::remove_file(path) {
                    if error.kind() != std::io::ErrorKind::NotFound {
                        rollback_errors.push(format!("{}: {error}", path.display()));
                    }
                }
            }
            if !rollback_errors.is_empty() {
                return Err(format!(
                    "{error}; rollback failed: {}",
                    rollback_errors.join("; ")
                ));
            }
        }
        migration
    }

    /// Re-apply active managed peers. If a later addconf fails, undo earlier adds.
    /// This is used by the boot unit and by the explicit --apply maintenance command.
    pub fn apply_all(&self) -> Result<Value, String> {
        let peers = self.managed_peers().map_err(|error| error.to_string())?;
        let active = peers
            .iter()
            .filter(|peer| peer.status == "active")
            .collect::<Vec<_>>();
        let skipped = peers
            .iter()
            .filter(|peer| peer.status == "disabled")
            .map(|peer| peer.name.clone())
            .collect::<Vec<_>>();
        let _lock = self.mutate_lock()?;
        // Snapshot existing runtime keys so rollback never removes a peer that
        // was already present before this apply attempt.
        let preexisting = self
            .peer_runtime()
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter_map(|peer| {
                peer.get("public_key")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect::<BTreeSet<_>>();
        let mut applied: Vec<String> = Vec::new();
        for peer in &active {
            let path = PathBuf::from(&peer.path);
            if let Err(error) = self.run(&[
                self.config.awg_bin.display().to_string(),
                "addconf".to_owned(),
                self.config.interface.clone(),
                path.display().to_string(),
            ]) {
                let mut rollback_errors = Vec::new();
                for previous in applied.iter().rev() {
                    if preexisting.contains(previous) {
                        continue;
                    }
                    if let Err(rollback) = self.remove_runtime(previous) {
                        rollback_errors.push(format!("{previous}: {rollback}"));
                    }
                }
                return Err(if rollback_errors.is_empty() {
                    error.to_string()
                } else {
                    format!("{error}; rollback failed: {}", rollback_errors.join("; "))
                });
            }
            applied.push(peer.public_key.clone());
        }
        Ok(
            json!({"applied": active.iter().map(|peer| peer.name.as_str()).collect::<Vec<_>>(), "skipped_disabled": skipped}),
        )
    }

    fn next_address(&self) -> Result<String, RunnerError> {
        let mut reserved = self
            .managed_peers()
            .map_err(|e| RunnerError::Failed {
                command: "peer directory".into(),
                detail: e.to_string(),
            })?
            .into_iter()
            .map(|peer| peer.address)
            .collect::<BTreeSet<_>>();
        reserved.extend(self.runtime_addresses()?);
        match std::fs::read_to_string(&self.config.interface_config) {
            Ok(text) => {
                for line in text.lines() {
                    if let Some(value) = line.strip_prefix("AllowedIPs = ") {
                        for item in value.split(',') {
                            if let Some(address) = item.trim().strip_suffix("/32") {
                                if address.parse::<std::net::Ipv4Addr>().is_ok() {
                                    reserved.insert(address.to_owned());
                                }
                            }
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(RunnerError::Failed {
                    command: self.config.interface_config.display().to_string(),
                    detail: error.to_string(),
                });
            }
        }
        reserved.insert(self.config.gateway.clone());
        let (network, prefix) =
            self.config
                .network
                .split_once('/')
                .ok_or_else(|| RunnerError::Failed {
                    command: "NETWORK".into(),
                    detail: "invalid IPv4 CIDR".into(),
                })?;
        let base =
            u32::from(
                network
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|e| RunnerError::Failed {
                        command: "NETWORK".into(),
                        detail: e.to_string(),
                    })?,
            );
        let prefix = prefix.parse::<u32>().map_err(|e| RunnerError::Failed {
            command: "NETWORK".into(),
            detail: e.to_string(),
        })?;
        let count = 1_u64 << (32 - prefix);
        for offset in 1..count.saturating_sub(1) {
            let address = std::net::Ipv4Addr::from(base.wrapping_add(offset as u32)).to_string();
            if !reserved.contains(&address) {
                return Ok(address);
            }
        }
        Err(RunnerError::Failed {
            command: "address allocation".into(),
            detail: format!("no free client address in {}", self.config.network),
        })
    }

    fn client_config(
        &self,
        private_key: &str,
        server_key: &str,
        address: &str,
        endpoint: &str,
        port: &str,
    ) -> Result<String, String> {
        let text =
            std::fs::read_to_string(&self.config.interface_config).map_err(|e| e.to_string())?;
        let section = text.split("[Peer]").next().unwrap_or("");
        let mut lines = Vec::new();
        for line in section.lines().filter(|line| {
            let line = line.trim_start();
            line.contains('=')
                && !["Address", "ListenPort", "PrivateKey", "Post"]
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
        }) {
            let key = line.split_once('=').map(|(k, _)| k.trim()).unwrap_or("");
            let value = match key {
                "Jc" => Some(random_range(4, 10)?.to_string()),
                "Jmin" => Some(random_range(32, 96)?.to_string()),
                "Jmax" => Some(random_range(700, 1100)?.to_string()),
                "ContentPaddingAddition" => Some(format!(
                    "{}-{}",
                    random_range(8, 16)?,
                    random_range(32, 64)?
                )),
                _ => None,
            };
            lines.push(match value {
                Some(value) => format!("{key} = {value}"),
                None => line.to_owned(),
            });
        }
        let mut output = vec![
            "[Interface]".to_owned(),
            format!("PrivateKey = {private_key}"),
            format!("Address = {address}/32"),
            format!("DNS = {}", self.config.client_dns),
        ];
        output.extend(lines);
        output.extend([
            String::new(),
            "[Peer]".into(),
            format!("PublicKey = {server_key}"),
            "AllowedIPs = 0.0.0.0/0, ::/0".into(),
            format!("Endpoint = {endpoint}:{port}"),
            "PersistentKeepalive = 25".into(),
            String::new(),
        ]);
        Ok(output.join("\n"))
    }

    fn managed_peers(&self) -> Result<Vec<ManagedPeer>, std::io::Error> {
        let directory = &self.config.peers_dir;
        if !directory.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries = std::fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        let mut peers = Vec::new();
        for entry in entries {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(filename) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if filename.starts_with('.') {
                continue;
            }
            let disabled = filename.ends_with(".disabled");
            if !filename.ends_with(".conf") && !disabled {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            let key = find_assignment(&text, "PublicKey = ");
            let address = find_assignment(&text, "AllowedIPs = ")
                .and_then(|value| value.strip_suffix("/32"))
                .filter(|value| value.parse::<std::net::Ipv4Addr>().is_ok());
            let (Some(public_key), Some(address)) = (key, address) else {
                continue;
            };
            if !valid_key(public_key) || address.is_empty() {
                continue;
            }
            let stem = if disabled {
                filename.strip_suffix(".disabled").unwrap_or(filename)
            } else {
                filename
            };
            let name = stem.strip_suffix(".conf").unwrap_or(stem);
            peers.push(ManagedPeer {
                name: name.to_owned(),
                public_key: public_key.to_owned(),
                address: address.to_owned(),
                status: if disabled { "disabled" } else { "active" }.to_owned(),
                path: path.display().to_string(),
            });
        }
        Ok(peers)
    }

    fn runtime_addresses(&self) -> Result<BTreeSet<String>, RunnerError> {
        let output = self.run(&[
            self.config.awg_bin.display().to_string(),
            "show".to_owned(),
            self.config.interface.clone(),
            "allowed-ips".to_owned(),
        ])?;
        Ok(output
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .map(|address| address.split('/').next().unwrap_or(address).to_owned())
            .collect())
    }

    fn endpoint(&self) -> Result<String, RunnerError> {
        if !self.config.public_endpoint.is_empty() {
            return Ok(self.config.public_endpoint.clone());
        }
        let output = self.run(&[
            self.config.ip_bin.display().to_string(),
            "-4".to_owned(),
            "-o".to_owned(),
            "addr".to_owned(),
            "show".to_owned(),
            "dev".to_owned(),
            self.config.endpoint_dev.clone(),
            "scope".to_owned(),
            "global".to_owned(),
        ])?;
        for line in output.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() >= 4 && fields[2] == "inet" {
                return Ok(fields[3].split('/').next().unwrap_or(fields[3]).to_owned());
            }
        }
        Err(RunnerError::Failed {
            command: "ip -4 -o addr".to_owned(),
            detail: format!("no global IPv4 address on {}", self.config.endpoint_dev),
        })
    }

    fn status(&self) -> AgentResponse {
        let managed = match self.managed_peers() {
            Ok(peers) => peers,
            Err(error) => return error_response(format!("adapter failure: {error}")),
        };
        let active = managed
            .iter()
            .filter(|peer| peer.status == "active")
            .count();
        let disabled = managed.len() - active;
        let mut result = MapBuilder::new();
        result.insert("available", json!(false));
        result.insert("interface", json!(self.config.interface));
        result.insert("managed", json!(active));
        result.insert("disabled", json!(disabled));
        let version = match self.run(&[
            self.config.awg_bin.display().to_string(),
            "--version".to_owned(),
        ]) {
            Ok(value) => value,
            Err(_) => {
                result.insert("detail", json!("AmneziaWG interface is unavailable"));
                return result.finish();
            }
        };
        let port = match self.run(&[
            self.config.awg_bin.display().to_string(),
            "show".to_owned(),
            self.config.interface.clone(),
            "listen-port".to_owned(),
        ]) {
            Ok(value) => value,
            Err(_) => {
                result.insert("detail", json!("AmneziaWG interface is unavailable"));
                return result.finish();
            }
        };
        let port = match port.parse::<i64>() {
            Ok(value) => value,
            Err(_) => {
                result.insert("detail", json!("AmneziaWG interface is unavailable"));
                return result.finish();
            }
        };
        let peers = match self.runtime_addresses() {
            Ok(value) => value,
            Err(_) => {
                result.insert("detail", json!("AmneziaWG interface is unavailable"));
                return result.finish();
            }
        };
        result.insert("version", json!(version));
        result.insert("port", json!(port));
        result.insert("peers", json!(peers.len()));
        result.insert("available", json!(true));
        result.finish()
    }

    fn peers(&self) -> AgentResponse {
        let mut result = MapBuilder::new();
        result.insert("interface", json!(self.config.interface));
        match self.peer_runtime() {
            Ok(peers) => {
                result.insert("peers", Value::Array(peers));
                result.insert("error", Value::Null);
            }
            Err(error) => {
                result.insert("peers", json!([]));
                result.insert("error", json!(error.to_string()));
            }
        }
        result.finish()
    }

    fn peer_runtime(&self) -> Result<Vec<Value>, RunnerError> {
        let output = self.run(&[
            self.config.awg_bin.display().to_string(),
            "show".to_owned(),
            self.config.interface.clone(),
            "dump".to_owned(),
        ])?;
        let mut peers = Vec::new();
        for line in output.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 8 || !valid_key(fields[0]) {
                continue;
            }
            let endpoint = fields[2];
            let allowed_ips = fields[3];
            let (Ok(handshake_at), Ok(rx), Ok(tx)) = (
                fields[4].parse::<u64>(),
                fields[5].parse::<u64>(),
                fields[6].parse::<u64>(),
            ) else {
                continue;
            };
            if endpoint != "(none)" && !valid_peer_endpoint(endpoint) {
                continue;
            }
            if !allowed_ips.contains('/') {
                continue;
            }
            peers.push(json!({
                "public_key": fields[0],
                "endpoint": if endpoint == "(none)" { Value::Null } else { json!(endpoint) },
                "handshake_at": handshake_at,
                "rx": rx,
                "tx": tx,
            }));
        }
        Ok(peers)
    }

    fn settings(&self) -> AgentResponse {
        let (endpoint, endpoint_error) = match self.endpoint() {
            Ok(value) => (Some(value), Value::Null),
            Err(error) => (None, json!(error.to_string())),
        };
        json!({
            "interface": self.config.interface,
            "network": self.config.network,
            "gateway": self.config.gateway,
            "awg_bin": self.config.awg_bin.display().to_string(),
            "interface_config": self.config.interface_config.display().to_string(),
            "interface_config_present": self.config.interface_config.is_file(),
            "peers_dir": self.config.peers_dir.display().to_string(),
            "socket_path": self.config.socket_path.display().to_string(),
            "socket_group": self.config.socket_group,
            "endpoint_dev": self.config.endpoint_dev,
            "public_endpoint": self.config.public_endpoint,
            "endpoint": endpoint,
            "endpoint_error": endpoint_error,
            "client_dns": self.config.client_dns,
            "hysteria_stats_url": self.config.hysteria_stats_url,
            "hysteria_stats_secret_present": !self.config.hysteria_stats_secret.is_empty(),
            "mtproto_api_url": self.config.mtproto_api_url,
            "mtproto_api_token_present": !self.config.mtproto_api_token.is_empty(),
            "mtproto_service": self.config.mtproto_service,
            "command_timeout": self.config.command_timeout,
            "backup_dir": self.config.backup_dir.display().to_string(),
            "backup_key_file": self.config.backup_key_file.display().to_string(),
            "backup_retention": self.config.backup_retention,
        })
        .as_object()
        .expect("settings response is a JSON object")
        .clone()
    }
}

#[derive(Debug)]
struct ManagedPeer {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    public_key: String,
    #[allow(dead_code)]
    address: String,
    status: String,
    #[allow(dead_code)]
    path: String,
}

struct LegacyBlock {
    start: usize,
    end: usize,
    name: String,
    key: String,
    address: String,
}

fn peer_document(name: &str, public_key: &str, address: &str) -> String {
    format!(
        "# awg-panel peer={name}\n[Peer]\nPublicKey = {public_key}\nAllowedIPs = {address}/32\n"
    )
}

fn parse_legacy_blocks(text: &str) -> Result<Vec<LegacyBlock>, String> {
    let mut blocks = Vec::new();
    let mut cursor = 0;
    while let Some(relative) = text[cursor..].find("# panel-peer:") {
        let marker = cursor + relative;
        if marker > 0 && text.as_bytes()[marker - 1] != b'\n' {
            cursor = marker + "# panel-peer:".len();
            continue;
        }
        let Some(marker_newline) = text[marker..].find('\n') else {
            break;
        };
        let marker_end = marker + marker_newline;
        let marker_line = &text[marker..marker_end];
        let Some((key, name)) = marker_line
            .strip_prefix("# panel-peer:")
            .and_then(|value| value.split_once(':'))
        else {
            cursor = marker_end + 1;
            continue;
        };
        if !valid_key(key) {
            cursor = marker_end + 1;
            continue;
        }
        let mut line_start = marker_end + 1;
        let Some((peer_header, next)) = take_line(text, line_start) else {
            break;
        };
        if peer_header != "[Peer]" {
            cursor = marker_end + 1;
            continue;
        }
        line_start = next;
        let Some((public_line, next)) = take_line(text, line_start) else {
            break;
        };
        if public_line != format!("PublicKey = {key}") {
            cursor = marker_end + 1;
            continue;
        }
        line_start = next;
        let Some((allowed_line, end)) = take_line(text, line_start) else {
            break;
        };
        let Some(address) = allowed_line
            .strip_prefix("AllowedIPs = ")
            .and_then(|value| value.strip_suffix("/32"))
        else {
            cursor = marker_end + 1;
            continue;
        };
        if address.is_empty()
            || !address
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
        {
            cursor = marker_end + 1;
            continue;
        }
        let start = if marker > cursor && text.as_bytes()[marker - 1] == b'\n' {
            marker - 1
        } else {
            marker
        };
        blocks.push(LegacyBlock {
            start,
            end,
            name: name.to_owned(),
            key: key.to_owned(),
            address: address.to_owned(),
        });
        cursor = end;
    }
    Ok(blocks)
}

fn take_line(text: &str, start: usize) -> Option<(&str, usize)> {
    let relative = text[start..].find('\n')?;
    let end = start + relative;
    Some((&text[start..end], end + 1))
}

fn copy_with_metadata(source: &Path, destination: &Path) -> Result<(), String> {
    let metadata = source.metadata().map_err(|error| error.to_string())?;
    if let Err(error) = std::fs::copy(source, destination) {
        let _ = std::fs::remove_file(destination);
        return Err(error.to_string());
    }
    let times = FileTimes::new()
        .set_accessed(metadata.accessed().map_err(|error| error.to_string())?)
        .set_modified(metadata.modified().map_err(|error| error.to_string())?);
    if let Err(error) = File::open(destination).and_then(|file| file.set_times(times)) {
        let _ = std::fs::remove_file(destination);
        return Err(error.to_string());
    }
    Ok(())
}

fn backup_timestamp(now: std::time::SystemTime) -> String {
    let seconds = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

fn utc_timestamp(seconds: i64) -> String {
    let timestamp = seconds as libc::time_t;
    let mut broken_down = std::mem::MaybeUninit::<libc::tm>::uninit();
    // gmtime_r writes the complete tm structure when it succeeds.
    let result = unsafe { libc::gmtime_r(&timestamp, broken_down.as_mut_ptr()) };
    if result.is_null() {
        return "1970-01-01 00:00 UTC".to_owned();
    }
    let tm = unsafe { broken_down.assume_init() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

fn truncate(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn read_limited(reader: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "response exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn json_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Array(value)) => !value.is_empty(),
        Some(Value::Object(value)) => !value.is_empty(),
    }
}

fn require_domain(value: Option<&Value>) -> Result<String, String> {
    let Some(value) = value.and_then(Value::as_str) else {
        return Err(
            "domain must be a lowercase or uppercase ASCII hostname with a dot, 1-253 characters"
                .to_owned(),
        );
    };
    let host = value.trim();
    if host.is_empty() || host.len() > 253 || !host.is_ascii() || !host.contains('.') {
        return Err(
            "domain must be a lowercase or uppercase ASCII hostname with a dot, 1-253 characters"
                .to_owned(),
        );
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    if !valid {
        return Err(
            "domain must be a lowercase or uppercase ASCII hostname with a dot, 1-253 characters"
                .to_owned(),
        );
    }
    Ok(host.to_ascii_lowercase())
}

fn json_python_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => "None".to_owned(),
        Value::Bool(value) => if *value { "True" } else { "False" }.to_owned(),
        Value::Number(value) => value.to_string(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn strict_string<'a>(
    payload: &'a serde_json::Map<String, Value>,
    field: &str,
    default: &'a str,
) -> Result<&'a str, String> {
    match payload.get(field) {
        None => Ok(default),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(format!("{field}: duration must look like 2s, 500ms or 1m")),
    }
}

fn is_json_integer(value: &Value) -> bool {
    value.as_i64().is_some() || value.as_u64().is_some()
}

fn yaml_get<'a>(
    mapping: Option<&'a serde_yaml::Mapping>,
    key: &str,
) -> Option<&'a serde_yaml::Value> {
    mapping?.get(serde_yaml::Value::String(key.to_owned()))
}

fn yaml_mapping(value: Option<&serde_yaml::Value>) -> Option<&serde_yaml::Mapping> {
    value.and_then(serde_yaml::Value::as_mapping)
}

fn yaml_string(value: Option<&serde_yaml::Value>) -> Option<&str> {
    value.and_then(serde_yaml::Value::as_str)
}

fn yaml_bool(value: Option<&serde_yaml::Value>, default: bool) -> bool {
    match value {
        None => default,
        Some(serde_yaml::Value::Null) => false,
        Some(serde_yaml::Value::Bool(value)) => *value,
        Some(serde_yaml::Value::Number(value)) => {
            value.as_f64().is_some_and(|number| number != 0.0)
        }
        Some(serde_yaml::Value::String(value)) => !value.is_empty(),
        Some(serde_yaml::Value::Sequence(value)) => !value.is_empty(),
        Some(serde_yaml::Value::Mapping(value)) => !value.is_empty(),
        Some(serde_yaml::Value::Tagged(_)) => true,
    }
}

fn yaml_json(value: Option<&serde_yaml::Value>) -> Value {
    value
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or(Value::Null)
}

fn yaml_json_or(value: Option<&serde_yaml::Value>, default: Value) -> Value {
    value.map(|value| yaml_json(Some(value))).unwrap_or(default)
}

fn yaml_key(key: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(key.to_owned())
}

fn yaml_string_value(value: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(value.to_owned())
}

fn yaml_mapping_value<const N: usize>(pairs: [(&str, serde_yaml::Value); N]) -> serde_yaml::Value {
    let mut mapping = serde_yaml::Mapping::new();
    for (key, value) in pairs {
        mapping.insert(yaml_key(key), value);
    }
    serde_yaml::Value::Mapping(mapping)
}

fn existing_mapping(
    root: &serde_yaml::Mapping,
    key: &str,
    error: &str,
) -> Result<serde_yaml::Mapping, String> {
    match root.get(yaml_key(key)) {
        None | Some(serde_yaml::Value::Null) => Ok(serde_yaml::Mapping::new()),
        Some(serde_yaml::Value::Mapping(mapping)) => Ok(mapping.clone()),
        Some(_) => Err(error.to_owned()),
    }
}

fn validate_duration(value: &str, field: &str) -> Result<(), String> {
    parse_duration_seconds(value, field).map(|_| ())
}

fn parse_duration_seconds(value: &str, field: &str) -> Result<f64, String> {
    let suffix = ["ms", "s", "m", "h"]
        .into_iter()
        .find(|suffix| value.ends_with(suffix));
    let Some(suffix) = suffix else {
        return Err(format!("{field}: duration must look like 2s, 500ms or 1m"));
    };
    let number = &value[..value.len() - suffix.len()];
    if number.is_empty()
        || number.len() > 5
        || number.starts_with('0')
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!("{field}: duration must look like 2s, 500ms or 1m"));
    }
    let amount = number
        .parse::<f64>()
        .map_err(|_| format!("{field}: invalid duration"))?;
    Ok(amount
        * match suffix {
            "ms" => 0.001,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => unreachable!(),
        })
}

fn valid_bandwidth(value: &str) -> bool {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > 9 {
        return false;
    }
    let number = &value[..digits];
    if number.len() > 1 && number.starts_with('0') {
        return false;
    }
    let suffix = value[digits..].trim();
    if ![
        "", "bps", "b", "kbps", "kb", "k", "mbps", "mb", "m", "gbps", "gb", "g", "tbps", "tb", "t",
    ]
    .contains(&suffix)
    {
        return false;
    }
    value[digits..]
        .chars()
        .all(|character| character.is_ascii_whitespace())
        || suffix.bytes().all(|byte| byte.is_ascii_alphabetic())
}

fn valid_resolver_address(value: &str) -> bool {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((address, port)) = rest.split_once("]:") else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (address, port)
    } else {
        let Some((host, port)) = value.rsplit_once(':') else {
            return false;
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
        {
            return false;
        }
        (host, port)
    };
    let _ = host;
    !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|port| port <= 65535)
}

fn valid_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
}

fn valid_masquerade_url(value: &str) -> bool {
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(value) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.host().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.fragment().is_none()
}

fn find_assignment<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix).map(str::trim))
}

fn binary_available_on_path(binary: &Path) -> bool {
    if binary.components().count() != 1 {
        return false;
    }
    let Some(name) = binary.file_name() else {
        return false;
    };
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|directory| {
            let candidate = directory.join(name);
            candidate.is_file()
                && candidate
                    .metadata()
                    .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
        })
    })
}

fn parse_jail_list(output: &str) -> Vec<String> {
    let Some((_, value)) = output
        .split_once("Jail list")
        .and_then(|(_, tail)| tail.split_once(':'))
    else {
        return Vec::new();
    };
    value
        .replace(',', " ")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn parse_jail_report(report: &str, jail: &mut Value) {
    for line in report.lines() {
        for (label, field) in [
            ("Currently failed", "failed"),
            ("Currently banned", "banned"),
            ("Total banned", "total"),
        ] {
            if let Some(value) = line
                .split_once(label)
                .and_then(|(_, tail)| tail.split_once(':'))
                .and_then(|(_, tail)| {
                    let digits: String = tail
                        .trim_start()
                        .chars()
                        .take_while(|character| character.is_ascii_digit())
                        .collect();
                    digits.parse::<u64>().ok()
                })
            {
                jail[field] = json!(value);
            }
        }
        if let Some((_, value)) = line
            .split_once("Banned IP list")
            .and_then(|(_, tail)| tail.split_once(':'))
        {
            jail["banned_ips"] = json!(value.split_whitespace().collect::<Vec<_>>());
        }
    }
}

fn require_jail(value: Option<&Value>) -> Result<String, String> {
    let Some(name) = value.and_then(Value::as_str) else {
        return Err("jail name must be 1-64 characters of [A-Za-z0-9_-]".to_owned());
    };
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-')
    {
        return Err("jail name must be 1-64 characters of [A-Za-z0-9_-]".to_owned());
    }
    Ok(name.to_owned())
}

fn require_ip_address(value: Option<&Value>) -> Result<String, String> {
    let Some(address) = value.and_then(Value::as_str) else {
        return Err("address is required".to_owned());
    };
    if address.trim().is_empty() {
        return Err("address is required".to_owned());
    }
    address
        .trim()
        .parse::<IpAddr>()
        .map(|parsed| parsed.to_string())
        .map_err(|_| format!("{address:?} is not a single IP address"))
}

fn value_repr(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::Bool(value)) => if *value { "True" } else { "False" }.to_owned(),
        Some(Value::String(value)) => format!("{value:?}"),
        Some(value) => value.to_string(),
    }
}

fn require_name(value: Option<&Value>) -> Result<String, String> {
    let Some(name) = value.and_then(Value::as_str) else {
        return Err(
            "peer name must be 1-32 characters of [A-Za-z0-9_-], starting with a letter or digit"
                .to_owned(),
        );
    };
    if name.is_empty()
        || name.len() > 32
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(
            "peer name must be 1-32 characters of [A-Za-z0-9_-], starting with a letter or digit"
                .to_owned(),
        );
    }
    Ok(name.to_owned())
}

fn require_key(value: Option<&Value>) -> Result<String, String> {
    let Some(key) = value.and_then(Value::as_str) else {
        return Err("peer public key is not a valid AmneziaWG key".to_owned());
    };
    if !valid_key(key) {
        return Err("peer public key is not a valid AmneziaWG key".to_owned());
    }
    Ok(key.to_owned())
}

fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let temporary = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| e.to_string())?;
    use std::io::Write;
    if let Err(error) = file
        .write_all(contents.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.to_string());
    }
    drop(file);
    std::fs::rename(&temporary, path).map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        e.to_string()
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn random_range(minimum: u32, maximum: u32) -> Result<u32, String> {
    let width = u64::from(maximum - minimum + 1);
    let limit = (u64::from(u32::MAX) + 1) / width * width;
    loop {
        let mut bytes = [0_u8; 4];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|e| e.to_string())?;
        let sample = u64::from(u32::from_ne_bytes(bytes));
        if sample < limit {
            return Ok(minimum + (sample % width) as u32);
        }
    }
}

fn valid_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == PUBLIC_KEY_LEN
        && bytes[PUBLIC_KEY_LEN - 1] == b'='
        && bytes[..PUBLIC_KEY_LEN - 1]
            .iter()
            .copied()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

fn valid_peer_endpoint(value: &str) -> bool {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return address.port() > 0;
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            if host.starts_with('[') && host.ends_with(']') {
                return host[1..host.len() - 1]
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.');
            }
            return !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.');
        }
    }
    false
}

fn python_repr(operation: Option<&str>, raw: &Value) -> String {
    match operation {
        Some(value) => format!("'{value}'"),
        None => match raw {
            Value::Null => "None".to_owned(),
            Value::Bool(value) => if *value { "True" } else { "False" }.to_owned(),
            _ => raw.to_string(),
        },
    }
}

struct MapBuilder(BTreeMap<String, Value>);

impl MapBuilder {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn insert(&mut self, key: &str, value: Value) {
        self.0.insert(key.to_owned(), value);
    }

    fn finish(self) -> AgentResponse {
        self.0.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::{File, FileTimes};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;

    use agent_protocol::decode_request;
    use serde_json::{Value, json};

    use crate::config::AgentConfig;
    use crate::runner::{CommandRunner, RunnerError};

    use super::{Agent, yaml_bool, yaml_get, yaml_mapping, yaml_string};

    fn stats_config(label: &str, url: String) -> AgentConfig {
        let mut config = mutation_config(label);
        config.hysteria_stats_url = url;
        config.hysteria_stats_secret = "stats-test-secret".to_owned();
        config.command_timeout = 3;
        config
    }

    fn mtproto_config(label: &str, url: String) -> AgentConfig {
        let mut config = mutation_config(label);
        config.mtproto_api_url = url;
        config.mtproto_api_token = "telemt-test-token".to_owned();
        config.command_timeout = 3;
        config
    }

    fn hysteria_config(label: &str) -> AgentConfig {
        let mut config = mutation_config(label);
        let path = config.peers_dir.parent().unwrap().join("hysteria.yaml");
        std::fs::write(&path, "listen: :43522\nauth:\n  type: http\n  http:\n    url: https://example.org/authenticate\nobfs:\n  type: salamander\n  salamander:\n    password: InitialObfsSecret\nmasquerade:\n  type: proxy\n  proxy:\n    url: https://www.bing.com/\n    rewriteHost: true\nbandwidth:\n  up: 10mbps\n  extra: preserved\n").unwrap();
        config.hysteria_config = path;
        config
    }

    fn stats_server(replies: Vec<&'static str>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let worker = thread::spawn(move || {
            let mut requests = Vec::new();
            for body in replies {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let mut header_end = None;
                let mut expected = 0usize;
                loop {
                    let count = stream.read(&mut buffer).unwrap();
                    if count == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..count]);
                    if header_end.is_none() {
                        if let Some(position) =
                            request.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            let end = position + 4;
                            let headers =
                                String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                            let length = headers
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length:"))
                                .and_then(|value| value.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            header_end = Some(end);
                            expected = end + length;
                        }
                    }
                    if header_end.is_some_and(|_| request.len() >= expected) {
                        break;
                    }
                }
                requests.push(String::from_utf8_lossy(&request).to_string());
                let response = if body.starts_with("HTTP/1.") {
                    body.to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
            requests
        });
        (address, worker)
    }

    const CLIENT_KEY: &str = "LeezOkX5ZDoMj4rl9My/osXJZRLvoihZAfLerFiyhy8=";
    const SECOND_KEY: &str = "aB3dE6fH9iK2lM5nP8qR1sT4vW7xY0zA3bC6dE9fG1h=";
    const SERVER_PRIVATE: &str = "Seeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee=";
    const SERVER_HPK: &str = "Hpppppppppppppppppppppppppppppppppppppppppp=";

    struct FakeRunner {
        calls: Mutex<Vec<Vec<String>>>,
        responses: BTreeMap<String, Result<String, String>>,
    }

    impl FakeRunner {
        fn new(responses: &[(&str, &str)]) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: responses
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), Ok((*value).to_owned())))
                    .collect(),
            }
        }

        fn key(argv: &[String]) -> String {
            argv.iter().skip(1).cloned().collect::<Vec<_>>().join(" ")
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, argv: &[String], _stdin: Option<&str>) -> Result<String, RunnerError> {
            self.calls.lock().unwrap().push(argv.to_vec());
            let command = Self::key(argv);
            match self
                .responses
                .iter()
                .filter(|(key, _)| command == **key || command.starts_with(&format!("{key} ")))
                .max_by_key(|(key, _)| key.len())
                .map(|(_, value)| value)
            {
                Some(Ok(value)) => Ok(value.clone()),
                Some(Err(error)) => Err(RunnerError::Failed {
                    command: argv
                        .iter()
                        .skip(1)
                        .take(2)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" "),
                    detail: error.clone(),
                }),
                None => Err(RunnerError::Failed {
                    command: Self::key(argv),
                    detail: "unexpected command".to_owned(),
                }),
            }
        }
    }

    fn config() -> AgentConfig {
        let mut values = BTreeMap::new();
        values.insert(
            "PEERS_DIR".to_owned(),
            std::env::temp_dir()
                .join("awg-panel-rust-tests")
                .display()
                .to_string(),
        );
        AgentConfig::from_values(values).unwrap()
    }

    fn mutation_config(label: &str) -> AgentConfig {
        let root =
            std::env::temp_dir().join(format!("awg-panel-rust-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let interface_config = root.join("awg0.conf");
        std::fs::write(&interface_config, "[Interface]\nAddress = 10.66.0.1/24\nPrivateKey = server-secret\nListenPort = 1234\nS1 = 153\nHeaderProtectionKey = server-hpk\nJc = 4\nJmin = 32\nJmax = 700\nContentPaddingAddition = 8-32\nRandomTrailers = on\n").unwrap();
        let values = BTreeMap::from([
            (
                "PEERS_DIR".to_owned(),
                root.join("peers").display().to_string(),
            ),
            (
                "INTERFACE_CONFIG".to_owned(),
                interface_config.display().to_string(),
            ),
            ("PUBLIC_ENDPOINT".to_owned(), "192.0.2.10".to_owned()),
        ]);
        AgentConfig::from_values(values).unwrap()
    }

    fn fail2ban_config(label: &str) -> AgentConfig {
        let mut config = mutation_config(label);
        config.fail2ban_bin = config.peers_dir.parent().unwrap().join("fail2ban-client");
        std::fs::write(&config.fail2ban_bin, "fake executable").unwrap();
        std::fs::set_permissions(&config.fail2ban_bin, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        config
    }

    fn dump_line(
        key: &str,
        endpoint: &str,
        address: &str,
        handshake: u64,
        rx: u64,
        tx: u64,
    ) -> String {
        [
            key,
            "(none)",
            endpoint,
            address,
            &handshake.to_string(),
            &rx.to_string(),
            &tx.to_string(),
            "off",
        ]
        .join("\t")
    }

    #[test]
    fn create_writes_private_dropin_and_returns_client_profile() {
        let config = mutation_config("create");
        let runner = FakeRunner::new(&[
            ("genkey", "client-private-key"),
            ("pubkey", CLIENT_KEY),
            ("show awg0 allowed-ips", ""),
            ("show awg0 public-key", SERVER_PRIVATE),
            ("show awg0 listen-port", "1234"),
            ("addconf awg0", ""),
        ]);
        let agent = Agent::new(config.clone(), runner);
        let result =
            agent.handle(decode_request(br#"{"operation":"create","name":"anna"}"#).unwrap());
        assert_eq!(result["name"], "anna", "response: {result:?}");
        assert_eq!(result["address"], "10.66.0.2");
        assert_eq!(result["public_key"], CLIENT_KEY);
        assert!(
            result["config"]
                .as_str()
                .unwrap()
                .contains("AllowedIPs = 0.0.0.0/0, ::/0")
        );
        let dropin = config.peers_dir.join("anna.conf");
        assert!(
            std::fs::read_to_string(&dropin)
                .unwrap()
                .contains(&format!("PublicKey = {CLIENT_KEY}"))
        );
        assert_eq!(
            std::fs::metadata(&dropin).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(config.peers_dir.join(".lock").exists());
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn create_rolls_back_dropin_when_addconf_fails() {
        let config = mutation_config("create-rollback");
        let runner = FakeRunner::new(&[
            ("genkey", "client-private-key"),
            ("pubkey", CLIENT_KEY),
            ("show awg0 allowed-ips", ""),
            ("show awg0 public-key", SERVER_PRIVATE),
            ("show awg0 listen-port", "1234"),
        ]);
        let result = Agent::new(config.clone(), runner)
            .handle(decode_request(br#"{"operation":"create","name":"orphan"}"#).unwrap());
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("unexpected command")
        );
        assert!(!config.peers_dir.join("orphan.conf").exists());
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn enable_disable_delete_follow_legacy_file_and_runtime_order() {
        let config = mutation_config("peer-actions");
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        std::fs::write(
            config.peers_dir.join("test.conf.disabled"),
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n"),
        )
        .unwrap();
        let runner = FakeRunner::new(&[
            ("addconf awg0", ""),
            (&format!("set awg0 peer {CLIENT_KEY} remove"), ""),
        ]);
        let agent = Agent::new(config.clone(), runner);
        let enable = agent.handle(
            decode_request(
                format!(r#"{{"operation":"enable","public_key":"{CLIENT_KEY}"}}"#).as_bytes(),
            )
            .unwrap(),
        );
        assert_eq!(enable["status"], "active", "response: {enable:?}");
        assert!(config.peers_dir.join("test.conf").exists());
        let disable = agent.handle(
            decode_request(
                format!(r#"{{"operation":"disable","public_key":"{CLIENT_KEY}"}}"#).as_bytes(),
            )
            .unwrap(),
        );
        assert_eq!(disable["status"], "disabled");
        assert!(config.peers_dir.join("test.conf.disabled").exists());
        let delete = agent.handle(
            decode_request(
                format!(r#"{{"operation":"delete","public_key":"{CLIENT_KEY}"}}"#).as_bytes(),
            )
            .unwrap(),
        );
        assert_eq!(delete["status"], "deleted");
        assert!(!config.peers_dir.join("test.conf.disabled").exists());
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn enable_restores_disabled_filename_when_runtime_apply_fails() {
        let config = mutation_config("enable-rollback");
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        let disabled = config.peers_dir.join("test.conf.disabled");
        std::fs::write(
            &disabled,
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n"),
        )
        .unwrap();
        let mut responses = BTreeMap::new();
        responses.insert(
            "addconf awg0".to_owned(),
            Err("runtime rejected peer".to_owned()),
        );
        let runner = FakeRunner {
            calls: Mutex::new(Vec::new()),
            responses,
        };
        let agent = Agent::new(config.clone(), runner);
        let response = agent.handle(
            decode_request(
                format!(r#"{{"operation":"enable","public_key":"{CLIENT_KEY}"}}"#).as_bytes(),
            )
            .unwrap(),
        );
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("runtime rejected peer")
        );
        assert!(disabled.exists());
        assert!(!config.peers_dir.join("test.conf").exists());
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn migrate_moves_legacy_blocks_and_creates_metadata_preserving_backup() {
        let config = mutation_config("migrate");
        let legacy = format!(
            "{}\n# panel-peer:{CLIENT_KEY}:legacy-one\n[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n",
            std::fs::read_to_string(&config.interface_config).unwrap()
        );
        std::fs::write(&config.interface_config, &legacy).unwrap();
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));
        let result = agent.migrate().unwrap();
        assert_eq!(result["migrated"], json!(["legacy-one"]));
        let backup = PathBuf::from(result["backup"].as_str().unwrap());
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), legacy);
        let rewritten = std::fs::read_to_string(&config.interface_config).unwrap();
        assert!(!rewritten.contains("panel-peer:"));
        assert!(!rewritten.contains("[Peer]"));
        let dropin = config.peers_dir.join("legacy-one.conf");
        assert!(
            std::fs::read_to_string(&dropin)
                .unwrap()
                .contains(&format!("PublicKey = {CLIENT_KEY}"))
        );
        assert_eq!(
            std::fs::metadata(&dropin).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let second = agent.migrate().unwrap();
        assert_eq!(second["migrated"], json!([]));
        assert_eq!(second["backup"], Value::Null);
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn migrate_refuses_existing_dropin_and_rolls_back_earlier_staged_peers() {
        let config = mutation_config("migrate-rollback");
        let legacy = format!(
            "{}\n# panel-peer:{CLIENT_KEY}:first\n[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n# panel-peer:{SECOND_KEY}:taken\n[Peer]\nPublicKey = {SECOND_KEY}\nAllowedIPs = 10.66.0.3/32\n",
            std::fs::read_to_string(&config.interface_config).unwrap()
        );
        std::fs::write(&config.interface_config, &legacy).unwrap();
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        std::fs::write(
            config.peers_dir.join("taken.conf"),
            format!("[Peer]\nPublicKey = {SECOND_KEY}\nAllowedIPs = 10.66.0.9/32\n"),
        )
        .unwrap();
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));
        let error = agent.migrate().unwrap_err();
        assert!(error.contains("drop-in for taken already exists; refusing to migrate"));
        assert!(!config.peers_dir.join("first.conf").exists());
        assert_eq!(
            std::fs::read_to_string(&config.interface_config).unwrap(),
            legacy
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn apply_all_reapplies_active_peers_and_skips_disabled() {
        let config = mutation_config("apply-all");
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        std::fs::write(
            config.peers_dir.join("a.conf"),
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n"),
        )
        .unwrap();
        std::fs::write(
            config.peers_dir.join("b.conf.disabled"),
            format!("[Peer]\nPublicKey = {SECOND_KEY}\nAllowedIPs = 10.66.0.3/32\n"),
        )
        .unwrap();
        let runner = FakeRunner::new(&[("show awg0 dump", ""), ("addconf awg0", "")]);
        let agent = Agent::new(config.clone(), runner);
        let report = agent.apply_all().unwrap();
        assert_eq!(report["applied"], json!(["a"]));
        assert_eq!(report["skipped_disabled"], json!(["b"]));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn apply_all_rolls_back_previously_applied_peers_after_failure() {
        let config = mutation_config("apply-rollback");
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        let first = config.peers_dir.join("a.conf");
        let second = config.peers_dir.join("b.conf");
        std::fs::write(
            &first,
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n"),
        )
        .unwrap();
        std::fs::write(
            &second,
            format!("[Peer]\nPublicKey = {SECOND_KEY}\nAllowedIPs = 10.66.0.3/32\n"),
        )
        .unwrap();
        let mut responses = BTreeMap::new();
        responses.insert(
            format!("addconf awg0 {}", first.display()),
            Ok(String::new()),
        );
        responses.insert(
            format!("addconf awg0 {}", second.display()),
            Err("second peer failed".to_owned()),
        );
        responses.insert(
            format!("set awg0 peer {CLIENT_KEY} remove"),
            Ok(String::new()),
        );
        responses.insert("show awg0 dump".to_owned(), Ok(String::new()));
        let runner = FakeRunner {
            calls: Mutex::new(Vec::new()),
            responses,
        };
        let agent = Agent::new(config.clone(), runner);
        let error = agent.apply_all().unwrap_err();
        assert!(error.contains("second peer failed"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn apply_all_does_not_remove_a_peer_that_preexisted_the_attempt() {
        let config = mutation_config("apply-preexisting");
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        let first = config.peers_dir.join("a.conf");
        let second = config.peers_dir.join("b.conf");
        std::fs::write(
            &first,
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n"),
        )
        .unwrap();
        std::fs::write(
            &second,
            format!("[Peer]\nPublicKey = {SECOND_KEY}\nAllowedIPs = 10.66.0.3/32\n"),
        )
        .unwrap();
        let existing = dump_line(CLIENT_KEY, "(none)", "10.66.0.2/32", 0, 0, 0);
        let mut responses = BTreeMap::new();
        responses.insert("show awg0 dump".to_owned(), Ok(existing));
        responses.insert(
            format!("addconf awg0 {}", first.display()),
            Ok(String::new()),
        );
        responses.insert(
            format!("addconf awg0 {}", second.display()),
            Err("second peer failed".to_owned()),
        );
        let runner = FakeRunner {
            calls: Mutex::new(Vec::new()),
            responses,
        };
        let agent = Agent::new(config.clone(), runner);
        let error = agent.apply_all().unwrap_err();
        assert!(error.contains("second peer failed"));
        assert!(!error.contains("rollback failed"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn backup_timestamp_uses_utc_compact_format() {
        assert_eq!(
            super::backup_timestamp(std::time::UNIX_EPOCH),
            "19700101-000000"
        );
    }

    #[test]
    fn status_matches_python_response_shape_and_counts_managed_peers() {
        let config = config();
        let _ = std::fs::remove_dir_all(&config.peers_dir);
        std::fs::create_dir_all(&config.peers_dir).unwrap();
        std::fs::write(
            config.peers_dir.join("active.conf"),
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.2/32\n"),
        )
        .unwrap();
        std::fs::write(
            config.peers_dir.join("off.conf.disabled"),
            format!("[Peer]\nPublicKey = {CLIENT_KEY}\nAllowedIPs = 10.66.0.3/32\n"),
        )
        .unwrap();
        let runner = FakeRunner::new(&[
            ("--version", "amneziawg-tools v3.1-test"),
            ("show awg0 listen-port", "1234"),
            (
                "show awg0 allowed-ips",
                &format!("{CLIENT_KEY} 10.66.0.2/32"),
            ),
        ]);
        let agent = Agent::new(config.clone(), runner);
        let request = decode_request(br#"{"operation":"status"}"#).unwrap();
        let result = agent.handle(request);
        assert_eq!(result["available"], true);
        assert_eq!(result["interface"], "awg0");
        assert_eq!(result["version"], "amneziawg-tools v3.1-test");
        assert_eq!(result["port"], 1234);
        assert_eq!(result["peers"], 1);
        assert_eq!(result["managed"], 1);
        assert_eq!(result["disabled"], 1);
        std::fs::remove_dir_all(&config.peers_dir).unwrap();
    }

    #[test]
    fn status_returns_unavailable_detail_if_interface_commands_fail() {
        let agent = Agent::new(config(), FakeRunner::new(&[]));
        let result = agent.handle(decode_request(br#"{"operation":"status"}"#).unwrap());
        assert_eq!(result["available"], false);
        assert_eq!(result["detail"], "AmneziaWG interface is unavailable");
    }

    #[test]
    fn peers_parses_dump_but_never_returns_server_private_key_or_hpk() {
        let dump = [
            [
                SERVER_PRIVATE,
                SERVER_HPK,
                "42511",
                "(none)",
                "(none)",
                "(none)",
                "(none)",
                "off",
            ]
            .join("\t"),
            dump_line(
                CLIENT_KEY,
                "[2001:db8::1]:51820",
                "10.66.0.2/32",
                1793996402,
                319,
                640,
            ),
        ]
        .join("\n");
        let runner = FakeRunner::new(&[("show awg0 dump", &dump)]);
        let agent = Agent::new(config(), runner);
        let result = agent.handle(decode_request(br#"{"operation":"peers"}"#).unwrap());
        assert_eq!(result["interface"], "awg0");
        assert_eq!(result["error"], Value::Null);
        assert_eq!(
            result["peers"][0],
            json!({
                "public_key": CLIENT_KEY,
                "endpoint": "[2001:db8::1]:51820",
                "handshake_at": 1793996402_u64,
                "rx": 319,
                "tx": 640,
            })
        );
        let serialized = serde_json::to_string(&result).unwrap();
        assert!(!serialized.contains(SERVER_PRIVATE));
        assert!(!serialized.contains(SERVER_HPK));
    }

    #[test]
    fn peers_returns_error_field_instead_of_top_level_failure() {
        let agent = Agent::new(config(), FakeRunner::new(&[]));
        let result = agent.handle(decode_request(br#"{"operation":"peers"}"#).unwrap());
        assert_eq!(result["peers"], json!([]));
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("unexpected command")
        );
    }

    #[test]
    fn fail2ban_reports_jails_counters_and_banned_addresses() {
        let config = fail2ban_config("fail2ban-status");
        let report = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 1\n|  `- File list: /var/log/auth.log\n`- Actions\n   |- Currently banned: 2\n   |- Total banned: 10\n   `- Banned IP list: 203.0.113.9 2001:db8::1\n";
        let runner = FakeRunner::new(&[
            ("status sshd", report),
            (
                "status",
                "Status\n|- Number of jail: 1\n`- Jail list:\tsshd\n",
            ),
            ("ping", "pong"),
        ]);
        let agent = Agent::new(config.clone(), runner);
        let result = agent.handle(decode_request(br#"{"operation":"fail2ban"}"#).unwrap());
        assert_eq!(result["installed"], true);
        assert_eq!(result["running"], true);
        assert_eq!(
            result["jails"][0],
            json!({
                "name":"sshd",
                "failed":1,
                "banned":2,
                "total":10,
                "banned_ips":["203.0.113.9", "2001:db8::1"]
            })
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn fail2ban_preserves_partial_status_when_listing_or_jail_status_fails() {
        let config = fail2ban_config("fail2ban-partial");
        let runner = FakeRunner::new(&[("ping", "pong"), ("status", "Status without jail list")]);
        let result = Agent::new(config.clone(), runner)
            .handle(decode_request(br#"{"operation":"fail2ban"}"#).unwrap());
        assert_eq!(
            Value::Object(result),
            json!({"installed":true,"running":true,"jails":[]})
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn f2b_validates_input_and_invokes_only_the_allowlisted_client_command() {
        let config = fail2ban_config("f2b-actions");
        let jail_report = "Currently failed: 1\nCurrently banned: 2\nTotal banned: 10\nBanned IP list: 203.0.113.9\n";
        let runner = FakeRunner::new(&[
            ("status sshd", jail_report),
            ("set sshd banip 203.0.113.10", ""),
            ("status", "Jail list: sshd"),
            ("ping", "pong"),
        ]);
        let agent = Agent::new(config.clone(), runner);
        let result = agent.handle(
            decode_request(
                br#"{"operation":"f2b","action":"ban","jail":"sshd","ip":" 203.0.113.10 "}"#,
            )
            .unwrap(),
        );
        assert_eq!(result["action"], "ban");
        assert_eq!(result["jail"], "sshd");
        assert_eq!(result["ip"], "203.0.113.10");
        assert_eq!(result["banned"], 2);
        assert_eq!(result["banned_ips"], json!(["203.0.113.9"]));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn f2b_rejects_invalid_action_jail_and_non_host_ip_before_mutation() {
        let config = fail2ban_config("f2b-invalid");
        let runner = FakeRunner::new(&[]);
        let agent = Agent::new(config.clone(), runner);
        for (request, expected) in [
            (
                json!({"operation":"f2b","action":"stop","jail":"sshd","ip":"203.0.113.9"}),
                "unknown ban action",
            ),
            (
                json!({"operation":"f2b","action":"ban","jail":"sshd; rm","ip":"203.0.113.9"}),
                "jail name",
            ),
            (
                json!({"operation":"f2b","action":"ban","jail":"sshd","ip":"203.0.113.9/32"}),
                "not a single IP",
            ),
            (
                json!({"operation":"f2b","action":"ban","jail":"sshd","ip":""}),
                "address is required",
            ),
        ] {
            let response = agent.handle(decode_request(request.to_string().as_bytes()).unwrap());
            assert!(
                response["error"].as_str().unwrap().contains(expected),
                "{response:?}"
            );
        }
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn f2b_reports_unknown_jail_and_unavailable_service() {
        let config = fail2ban_config("f2b-state");
        let runner = FakeRunner::new(&[("status", "Jail list: sshd"), ("ping", "pong")]);
        let agent = Agent::new(config.clone(), runner);
        let unknown = agent.handle(
            decode_request(
                br#"{"operation":"f2b","action":"ban","jail":"recidive","ip":"203.0.113.9"}"#,
            )
            .unwrap(),
        );
        assert!(unknown["error"].as_str().unwrap().contains("unknown jail"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());

        let mut absent = config;
        absent.fail2ban_bin = absent.peers_dir.join("missing-fail2ban-client");
        let not_installed = Agent::new(absent, FakeRunner::new(&[])).handle(
            decode_request(
                br#"{"operation":"f2b","action":"ban","jail":"sshd","ip":"203.0.113.9"}"#,
            )
            .unwrap(),
        );
        assert!(
            not_installed["error"]
                .as_str()
                .unwrap()
                .contains("not installed")
        );
    }

    #[test]
    fn f2b_refuses_a_stopped_service_and_returns_client_command_errors() {
        let config = fail2ban_config("f2b-command-errors");
        let stopped = FakeRunner {
            calls: Mutex::new(Vec::new()),
            responses: BTreeMap::from([("ping".to_owned(), Err("daemon unavailable".to_owned()))]),
        };
        let request = decode_request(
            br#"{"operation":"f2b","action":"unban","jail":"sshd","ip":"203.0.113.9"}"#,
        )
        .unwrap();
        let response = Agent::new(config.clone(), stopped).handle(request.clone());
        assert_eq!(response["error"], "fail2ban is not running");

        let failed_set = FakeRunner {
            calls: Mutex::new(Vec::new()),
            responses: BTreeMap::from([
                ("ping".to_owned(), Ok("pong".to_owned())),
                ("status".to_owned(), Ok("Jail list: sshd".to_owned())),
                (
                    "set sshd unbanip 203.0.113.9".to_owned(),
                    Err("permission denied".to_owned()),
                ),
            ]),
        };
        let response = Agent::new(config.clone(), failed_set).handle(request);
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("set sshd failed: permission denied"),
            "{response:?}"
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_stats_fetches_online_and_traffic_with_auth_and_filters_values() {
        let (url, server) = stats_server(vec![
            r#"{"anna":2,"bogus":"not-number","":1}"#,
            r#"{"anna":{"tx":900,"rx":400},"broken":{"tx":"no"}}"#,
        ]);
        let config = stats_config("hy2-stats", url);
        let runner = FakeRunner::new(&[(
            "show -p ActiveEnterTimestamp",
            "Mon Dec 01 09:00:00 UTC 2026",
        )]);
        let result = Agent::new(config.clone(), runner)
            .handle(decode_request(br#"{"operation":"hy2_stats"}"#).unwrap());
        let requests = server.join().unwrap();
        assert_eq!(result["configured"], true);
        assert_eq!(result["online"], json!({"anna":2}));
        assert_eq!(result["traffic"], json!({"anna":{"tx":900,"rx":400}}));
        assert_eq!(result["server_started_at"], "Mon Dec 01 09:00:00 UTC 2026");
        assert!(requests[0].starts_with("GET /online "));
        assert!(requests[1].starts_with("GET /traffic "));
        assert!(requests.iter().all(|request| {
            request
                .to_ascii_lowercase()
                .contains("authorization: stats-test-secret")
        }));
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("stats-test-secret")
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_stats_without_url_does_not_make_requests() {
        let config = mutation_config("hy2-stats-unconfigured");
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"hy2_stats"}"#).unwrap());
        assert_eq!(result["configured"], false);
        assert_eq!(result["online"], json!({}));
        assert_eq!(result["traffic"], json!({}));
        assert!(result["error"].as_str().unwrap().contains("trafficStats"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_streams_exposes_only_allowlisted_fields() {
        let (url, server) = stats_server(vec![
            r#"{"streams":[{"auth":"anna","req_addr":"example.org:443","tx":12,"rx":34,"private":"do-not-return"}]}"#,
        ]);
        let config = stats_config("hy2-streams", url);
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"hy2_streams"}"#).unwrap());
        let requests = server.join().unwrap();
        assert_eq!(result["total_streams"], 1);
        assert_eq!(
            result["streams"][0],
            json!({
                "state":null,"auth":"anna","connection":null,"stream":null,
                "req_addr":"example.org:443","hooked_req_addr":null,"tx":12,"rx":34,
                "initial_at":null,"last_active_at":null
            })
        );
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("do-not-return")
        );
        assert!(requests[0].starts_with("GET /dump/streams "));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_streams_defaults_missing_streams_field_to_empty_array_like_python() {
        let (url, server) = stats_server(vec!["{}"]);
        let config = stats_config("hy2-streams-missing-field", url);
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"hy2_streams"}"#).unwrap());
        server.join().unwrap();
        assert_eq!(result["configured"], true);
        assert_eq!(result["streams"], json!([]));
        assert_eq!(result["total_streams"], 0);
        assert_eq!(result["error"], Value::Null);
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hysteria_yaml_boolean_display_matches_python_truthiness() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            "string_false: 'false'\nempty_string: ''\nzero: 0\nnonzero: 1\nempty_list: []\nlist: [x]\nempty_map: {}\nmap: {x: y}\nnull_value: null\n",
        )
        .unwrap();
        let mapping = parsed.as_mapping().unwrap();
        assert!(yaml_bool(yaml_get(Some(mapping), "string_false"), false));
        assert!(!yaml_bool(yaml_get(Some(mapping), "empty_string"), true));
        assert!(!yaml_bool(yaml_get(Some(mapping), "zero"), true));
        assert!(yaml_bool(yaml_get(Some(mapping), "nonzero"), false));
        assert!(!yaml_bool(yaml_get(Some(mapping), "empty_list"), true));
        assert!(yaml_bool(yaml_get(Some(mapping), "list"), false));
        assert!(!yaml_bool(yaml_get(Some(mapping), "empty_map"), true));
        assert!(yaml_bool(yaml_get(Some(mapping), "map"), false));
        assert!(!yaml_bool(yaml_get(Some(mapping), "null_value"), true));
    }

    #[test]
    fn hy2_stats_rejects_non_object_api_payload() {
        let (url, server) = stats_server(vec!["[1,2]"]);
        let config = stats_config("hy2-stats-non-object", url);
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"hy2_stats"}"#).unwrap());
        let _ = server.join().unwrap();
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("not a JSON object")
        );
        assert_eq!(result["online"], json!({}));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_kick_posts_validated_names_to_fixed_endpoint() {
        let (url, server) = stats_server(vec!["{}"]);
        let config = stats_config("hy2-kick", url);
        let result = Agent::new(config.clone(), FakeRunner::new(&[])).handle(
            decode_request(br#"{"operation":"hy2_kick","names":["anna","boris"]}"#).unwrap(),
        );
        let requests = server.join().unwrap();
        assert_eq!(Value::Object(result), json!({"kicked":["anna","boris"]}));
        assert!(requests[0].starts_with("POST /kick "));
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: stats-test-secret")
        );
        assert!(requests[0].ends_with("[\"anna\",\"boris\"]"));
        let invalid = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"hy2_kick","names":["bad name"]}"#).unwrap());
        assert!(invalid["error"].as_str().unwrap().contains("peer name"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_config_reads_yaml_fields_and_defaults() {
        let mut config = mutation_config("hy2-config-read");
        let path = config.peers_dir.parent().unwrap().join("hysteria.yaml");
        std::fs::write(&path, "listen: :43522\nobfs:\n  type: salamander\n  salamander:\n    password: ObfsSecret\ncongestion:\n  type: bbr\n  bbrProfile: aggressive\nbandwidth:\n  up: 20mbps\ndisableUDP: true\nmasquerade:\n  type: proxy\n  proxy:\n    url: https://example.org/\n").unwrap();
        config.hysteria_config = path;
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"hy2_config"}"#).unwrap());
        assert_eq!(result["configured"], true);
        assert_eq!(result["listen"], ":43522");
        assert_eq!(result["obfs_type"], "salamander");
        assert_eq!(result["congestion"], "bbr");
        assert_eq!(result["bbr_profile"], "aggressive");
        assert_eq!(result["bandwidth_up"], "20mbps");
        assert_eq!(result["bandwidth_down"], "");
        assert_eq!(result["disable_udp"], true);
        assert_eq!(result["udp_idle_timeout"], "60s");
        assert_eq!(result["quic_max_incoming_streams"], 1024);
        assert_eq!(result["masquerade_proxy_url"], "https://example.org/");
        assert_eq!(result["masquerade_rewrite_host"], false);
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hysteria_reports_version_port_obfs_pin_and_service_state() {
        let mut config = mutation_config("hysteria-info");
        let root = config.peers_dir.parent().unwrap();
        let yaml = root.join("hysteria.yaml");
        let cert = root.join("tls.crt");
        std::fs::write(&yaml, "listen: :43522\nobfs:\n  type: salamander\n  salamander:\n    password: ObfsSecret\nauth:\n  type: http\n").unwrap();
        std::fs::write(&cert, "test certificate").unwrap();
        config.hysteria_config = yaml;
        config.hysteria_cert = cert;
        let runner = FakeRunner::new(&[
            ("version", "Version: 2.13.0"),
            ("is-active hysteria-server", "active"),
            ("x509 -noout", "sha256 Fingerprint=03:10:AA"),
        ]);
        let result = Agent::new(config.clone(), runner)
            .handle(decode_request(br#"{"operation":"hysteria"}"#).unwrap());
        assert_eq!(result["installed"], true);
        assert_eq!(result["port"], "43522");
        assert_eq!(
            result["obfs"],
            json!({"type":"salamander","password":"ObfsSecret"})
        );
        assert_eq!(result["auth_type"], "http");
        assert_eq!(result["state"], "active");
        assert_eq!(result["version"], "2.13.0");
        assert_eq!(result["pin_sha256"], "0310AA");
        assert_eq!(result["error"], Value::Null);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn hy2_apply_config_updates_supported_fields_backs_up_and_restarts() {
        let config = hysteria_config("hy2-apply-success");
        let before = std::fs::read(&config.hysteria_config).unwrap();
        let runner = FakeRunner::new(&[
            ("restart hysteria-server", ""),
            ("is-active hysteria-server", "active"),
        ]);
        let request = br#"{"operation":"hy2_apply_config","config":{"congestion":"reno","bbr_profile":"standard","bandwidth_up":"20mbps","bandwidth_down":"100mbps","disable_udp":false,"udp_idle_timeout":"90s","speed_test":true,"sniff_enabled":true,"sniff_timeout":"3s","quic_max_idle_timeout":"45s","quic_max_incoming_streams":2048,"quic_disable_path_mtu_discovery":true,"resolver_type":"tls","resolver_addr":"1.1.1.1:853","resolver_timeout":"10s","resolver_sni":"cloudflare-dns.com","resolver_insecure":false}}"#;
        let result = Agent::new(config.clone(), runner).handle(decode_request(request).unwrap());
        assert_eq!(result["applied"], true, "{result:?}");
        let backup = PathBuf::from(result["backup"].as_str().unwrap());
        assert_eq!(std::fs::read(&backup).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let changed: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&config.hysteria_config).unwrap())
                .unwrap();
        let root = changed.as_mapping().unwrap();
        assert_eq!(
            yaml_string(yaml_get(
                Some(yaml_mapping(yaml_get(Some(root), "congestion")).unwrap()),
                "type"
            )),
            Some("reno")
        );
        assert_eq!(
            yaml_string(yaml_get(
                Some(yaml_mapping(yaml_get(Some(root), "bandwidth")).unwrap()),
                "extra"
            )),
            Some("preserved")
        );
        assert_eq!(
            yaml_string(yaml_get(
                Some(yaml_mapping(yaml_get(Some(root), "auth")).unwrap()),
                "type"
            )),
            Some("http")
        );
        assert_eq!(
            yaml_string(yaml_get(
                Some(yaml_mapping(yaml_get(Some(root), "resolver")).unwrap()),
                "type"
            )),
            Some("tls")
        );
        assert!(yaml_bool(
            yaml_get(
                Some(
                    yaml_mapping(yaml_get(
                        Some(yaml_mapping(yaml_get(Some(root), "masquerade")).unwrap()),
                        "proxy"
                    ))
                    .unwrap()
                ),
                "rewriteHost"
            ),
            false
        ));
        assert_eq!(
            std::fs::metadata(&config.hysteria_config)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_apply_config_updates_masquerade_proxy_and_rewrite_host() {
        let config = hysteria_config("hy2-apply-masquerade");
        let runner = FakeRunner::new(&[
            ("restart hysteria-server", ""),
            ("is-active hysteria-server", "active"),
        ]);
        let result = Agent::new(config.clone(), runner).handle(
            decode_request(br#"{"operation":"hy2_apply_config","config":{"masquerade_proxy_url":"https://example.org/landing","masquerade_rewrite_host":false}}"#).unwrap(),
        );
        assert_eq!(result["applied"], true, "{result:?}");
        let changed: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&config.hysteria_config).unwrap())
                .unwrap();
        let root = changed.as_mapping().unwrap();
        let masquerade = yaml_mapping(yaml_get(Some(root), "masquerade")).unwrap();
        let proxy = yaml_mapping(yaml_get(Some(masquerade), "proxy")).unwrap();
        assert_eq!(
            yaml_string(yaml_get(Some(proxy), "url")),
            Some("https://example.org/landing")
        );
        assert!(!yaml_bool(yaml_get(Some(proxy), "rewriteHost"), true));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_apply_config_rejects_invalid_values_without_changing_file() {
        let config = hysteria_config("hy2-apply-invalid");
        let before = std::fs::read(&config.hysteria_config).unwrap();
        for payload in [
            json!({"congestion":"invalid"}),
            json!({"congestion":7}),
            json!({"udp_idle_timeout":"1s"}),
            json!({"udp_idle_timeout":60}),
            json!({"udp_idle_timeout":"601s"}),
            json!({"quic_max_idle_timeout":"121s"}),
            json!({"quic_max_incoming_streams":7}),
            json!({"quic_max_incoming_streams":"1024"}),
            json!({"resolver_type":"tls","resolver_addr":"bad"}),
            json!({"resolver_type":"tls","resolver_addr":"1.1.1.1:853","resolver_sni":"bad name"}),
            json!({"disable_udp":"false"}),
            json!({"masquerade_proxy_url":"https://user:pass@example.org/"}),
            json!({"masquerade_proxy_url":123}),
            json!({"masquerade_proxy_url":"https://example.org/#fragment"}),
            json!({"unknown_field":true}),
        ] {
            let request = json!({"operation":"hy2_apply_config","config":payload});
            let result = Agent::new(config.clone(), FakeRunner::new(&[]))
                .handle(decode_request(request.to_string().as_bytes()).unwrap());
            assert!(
                result.contains_key("error"),
                "payload={payload:?}, response={result:?}"
            );
            assert_eq!(std::fs::read(&config.hysteria_config).unwrap(), before);
        }
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_apply_config_rolls_back_original_file_when_restart_fails() {
        let config = hysteria_config("hy2-apply-rollback");
        let before = std::fs::read(&config.hysteria_config).unwrap();
        let runner = FakeRunner {
            calls: Mutex::new(Vec::new()),
            responses: BTreeMap::from([(
                "restart hysteria-server".to_owned(),
                Err("restart failed".to_owned()),
            )]),
        };
        let result = Agent::new(config.clone(), runner).handle(
            decode_request(br#"{"operation":"hy2_apply_config","config":{"congestion":"reno"}}"#)
                .unwrap(),
        );
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("previous config restored")
        );
        assert_eq!(std::fs::read(&config.hysteria_config).unwrap(), before);
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn hy2_apply_config_waits_until_stats_api_is_ready_after_restart() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            for status in [503, 503, 200] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0_u8; 2048];
                let _ = stream.read(&mut request).unwrap();
                let reason = if status == 200 {
                    "OK"
                } else {
                    "Service Unavailable"
                };
                stream.write_all(format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes()).unwrap();
            }
        });
        let mut config = hysteria_config("hy2-api-readiness");
        config.hysteria_stats_url = url;
        config.hysteria_stats_secret = "readiness-secret".to_owned();
        let runner = FakeRunner::new(&[
            ("restart hysteria-server", ""),
            ("is-active hysteria-server", "active"),
        ]);
        let result = Agent::new(config.clone(), runner).handle(
            decode_request(br#"{"operation":"hy2_apply_config","config":{"congestion":"bbr"}}"#)
                .unwrap(),
        );
        server.join().unwrap();
        assert_eq!(result["applied"], true, "{result:?}");
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mt_stats_reads_user_counters_without_returning_links_or_secrets() {
        let (url, server) = stats_server(vec![
            r#"{"ok":true,"data":[{"username":"anna","enabled":true,"current_connections":3,"active_unique_ips":2,"active_unique_ips_list":["203.0.113.1"],"total_octets":900,"links":{"tls":["secret-link"]},"secret":"hidden"},{"enabled":true},{"username":"boris","current_connections":0}]}"#,
        ]);
        let config = mtproto_config("mt-stats", url);
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"mt_stats"}"#).unwrap());
        let requests = server.join().unwrap();
        assert_eq!(result["configured"], true);
        assert_eq!(result["users"].as_array().unwrap().len(), 2);
        assert_eq!(result["users"][0]["connections"], 3);
        assert_eq!(result["users"][0]["unique_ips"], 2);
        assert!(result["users"][0].get("links").is_none());
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("secret-link")
        );
        assert!(requests[0].starts_with("GET /v1/users "));
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: telemt-test-token")
        );
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("telemt-test-token")
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_snapshot_reads_users_censorship_and_engine_info() {
        let (url, server) = stats_server(vec![
            r#"{"ok":true,"data":[{"username":"anna","links":{"tls":["tg://tls"],"secure":[],"classic":[],"tls_domains":[{"domain":"one.example","link":"tg://one"}]}}]}"#,
            r#"{"ok":true,"revision":"rev-7","data":{"censorship":{"tls_domain":"one.example","tls_domains":["old.example"],"unknown_sni_action":"reject","mask":true}}}"#,
            r#"{"ok":true,"data":{"version":"3.5.16","uptime_seconds":123,"config_path":"/etc/telemt.toml"}}"#,
        ]);
        let config = mtproto_config("mt-snapshot", url);
        let runner = FakeRunner::new(&[("is-active telemt", "active")]);
        let result = Agent::new(config.clone(), runner)
            .handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());
        let requests = server.join().unwrap();
        assert_eq!(result["reachable"], true);
        assert_eq!(result["state"], "active");
        assert_eq!(result["version"], "3.5.16");
        assert_eq!(result["uptime_seconds"], 123);
        assert_eq!(result["users"][0]["links"]["tls"][0], "tg://tls");
        assert_eq!(result["censorship"]["tls_domain"], "one.example");
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().all(|request| {
            request
                .to_ascii_lowercase()
                .contains("authorization: telemt-test-token")
        }));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_unconfigured_messages_match_python_reference() {
        let config = mutation_config("mt-unconfigured-messages");
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));

        let snapshot = agent.handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());
        let stats = agent.handle(decode_request(br#"{"operation":"mt_stats"}"#).unwrap());

        assert_eq!(
            snapshot["error"],
            "MTPROTO_API_URL пуст: раздел не обращается к движку telemt на узле"
        );
        assert_eq!(stats["error"], "MTPROTO_API_URL пуст");
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_control_api_error_messages_match_python_reference() {
        let (url, server) = stats_server(vec![
            r#"{"ok":false,"error":{"code":"api_disabled","message":"Control API выключен"}}"#,
        ]);
        let config = mtproto_config("mt-api-error-envelope", url);
        let report = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());
        let _ = server.join().unwrap();

        assert_eq!(report["error"], "api_disabled: Control API выключен");
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_invalid_control_api_payload_messages_match_python_reference() {
        let cases = [
            (
                r#"<html>502 Bad Gateway</html>"#,
                "Control API telemt ответил не JSON",
            ),
            (r#"[1,2,3]"#, "Control API telemt ответил не объектом JSON"),
            (
                r#"{"ok":true,"data":{}}"#,
                "/v1/users вернул не список клиентов",
            ),
        ];

        for (index, (reply, expected)) in cases.into_iter().enumerate() {
            let (url, server) = stats_server(vec![reply]);
            let config = mtproto_config(&format!("mt-invalid-envelope-{index}"), url);
            let report = Agent::new(config.clone(), FakeRunner::new(&[]))
                .handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());
            let _ = server.join().unwrap();
            assert_eq!(report["error"], expected, "case {index}");
            let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
        }
    }

    #[test]
    fn mtproto_http_status_fallback_includes_reason_like_python_reference() {
        let (url, server) = stats_server(vec![
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        let config = mtproto_config("mt-http-status-fallback", url);
        let report = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());
        let _ = server.join().unwrap();

        assert_eq!(
            report["error"],
            "telemt отверг запрос: http 503 Service Unavailable"
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_http_status_prefers_engine_error_code_like_python_reference() {
        let (url, server) = stats_server(vec![
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 44\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":{\"code\":\"unauthorized\"}}",
        ]);
        let config = mtproto_config("mt-http-status-engine-code", url);
        let report = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());
        let _ = server.join().unwrap();

        assert_eq!(report["error"], "telemt отверг запрос: unauthorized");
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_socket_failure_uses_reference_error_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let config = mtproto_config("mt-socket-failure-prefix", url);
        let report = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"mtproto"}"#).unwrap());

        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .starts_with("Control API telemt не ответил:")
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_create_returns_generated_secret_and_action_uses_fixed_paths() {
        let (url, server) = stats_server(vec![
            r#"{"ok":true,"revision":"r1","data":{"user":{"username":"anna","enabled":true},"secret":"one-time-secret"}}"#,
            r#"{"ok":true,"revision":"r2","data":{"user":{"username":"anna","enabled":false}}}"#,
            r#"{"ok":true,"revision":"r3","data":{"user":{"username":"anna","enabled":true}}}"#,
        ]);
        let config = mtproto_config("mt-create-action", url);
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));
        let created = agent
            .handle(decode_request(br#"{"operation":"mtproto_create","name":"anna"}"#).unwrap());
        assert_eq!(created["secret"], "one-time-secret");
        let disabled = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"anna","action":"disable"}"#)
                .unwrap(),
        );
        let enabled = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"anna","action":"enable"}"#)
                .unwrap(),
        );
        let requests = server.join().unwrap();
        assert_eq!(disabled["action"], "disable");
        assert_eq!(enabled["action"], "enable");
        assert!(requests[0].starts_with("POST /v1/users "));
        assert!(requests[0].ends_with("{\"username\":\"anna\"}"));
        assert!(requests[1].starts_with("POST /v1/users/anna/disable "));
        assert!(requests[2].starts_with("POST /v1/users/anna/enable "));
        let invalid = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"../etc","action":"delete"}"#)
                .unwrap(),
        );
        assert!(invalid["error"].as_str().unwrap().contains("peer name"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_rotate_and_delete_use_only_the_supported_user_routes() {
        let (url, server) = stats_server(vec![
            r#"{"ok":true,"revision":"r3","data":{"user":{"username":"anna","enabled":true,"links":{"tls":["fresh-link"]}}}}"#,
            r#"{"ok":true,"revision":"r4","data":{}}"#,
        ]);
        let config = mtproto_config("mt-rotate-delete", url);
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));
        let rotated = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"anna","action":"rotate"}"#)
                .unwrap(),
        );
        let deleted = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"anna","action":"delete"}"#)
                .unwrap(),
        );
        let requests = server.join().unwrap();
        assert_eq!(rotated["user"]["links"]["tls"][0], "fresh-link");
        assert_eq!(deleted["action"], "delete");
        assert!(requests[0].starts_with("POST /v1/users/anna/rotate-secret "));
        assert!(requests[1].starts_with("DELETE /v1/users/anna "));
        let invalid = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"anna","action":"restart"}"#)
                .unwrap(),
        );
        assert!(
            invalid["error"]
                .as_str()
                .unwrap()
                .contains("unknown mtproto action")
        );
        let invalid_action_and_name = agent.handle(
            decode_request(br#"{"operation":"mtproto_action","name":"../etc","action":"restart"}"#)
                .unwrap(),
        );
        assert_eq!(
            invalid_action_and_name["error"],
            "unknown mtproto action 'restart'"
        );
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_domain_and_pool_use_revision_guarded_drain_patches() {
        let (url, server) = stats_server(vec![
            r#"{"ok":true,"revision":"rev-1","data":{"censorship":{"tls_domain":"current.example","tls_domains":["old.example"]}}}"#,
            r#"{"ok":true,"revision":"rev-2","data":{"runtime_reload_required":false,"process_restart_required":false,"deferred_process_fields":[]}}"#,
            r#"{"ok":true,"revision":"rev-2","data":{"censorship":{"tls_domain":"current.example","tls_domains":["old.example"]}}}"#,
            r#"{"ok":true,"revision":"rev-3","data":{"runtime_reload_required":true,"process_restart_required":false,"deferred_process_fields":[]}}"#,
        ]);
        let config = mtproto_config("mt-domain-pool", url);
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));
        let changed = agent.handle(
            decode_request(
                br#"{"operation":"mtproto_domain","domain":"New.Example","keep_previous":true}"#,
            )
            .unwrap(),
        );
        assert_eq!(changed["domain"], "new.example");
        assert_eq!(changed["pool"], json!(["current.example", "old.example"]));
        assert_eq!(changed["reload"]["state"], "unchanged");
        let pooled = agent.handle(decode_request(br#"{"operation":"mtproto_pool","domains":["OLD.example","current.example","old.example"]}"#).unwrap());
        assert_eq!(pooled["pool"], json!(["old.example"]));
        let requests = server.join().unwrap();
        assert!(requests[1].starts_with("PATCH /v1/config?reload=drain&timeout_secs=30 "));
        assert!(requests[1].to_ascii_lowercase().contains("if-match: rev-1"));
        assert!(requests[1].ends_with("{\"censorship\":{\"tls_domain\":\"new.example\",\"tls_domains\":[\"current.example\",\"old.example\"]}}"));
        assert!(requests[3].to_ascii_lowercase().contains("if-match: rev-2"));
        let invalid = agent.handle(
            decode_request(
                br#"{"operation":"mtproto_domain","domain":"bad/path","keep_previous":false}"#,
            )
            .unwrap(),
        );
        assert!(invalid["error"].as_str().unwrap().contains("domain"));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn mtproto_domain_and_pool_wait_for_reload_terminal_states_and_preserve_metadata() {
        let (url, server) = stats_server(vec![
            r#"{"ok":true,"revision":"rev-1","data":{"censorship":{"tls_domain":"current.example","tls_domains":["old.example"]}}}"#,
            r#"{"ok":true,"revision":"rev-2","data":{"reload":{"reload_id":"reload-domain"},"runtime_reload_required":true,"process_restart_required":false,"deferred_process_fields":[]}}"#,
            r#"{"ok":true,"data":{"state":"pending","generation":2}}"#,
            r#"{"ok":true,"data":{"state":"succeeded","generation":2,"started_at":"2026-12-01T10:00:00Z"}}"#,
            r#"{"ok":true,"revision":"rev-2","data":{"censorship":{"tls_domain":"new.example","tls_domains":["current.example","old.example"]}}}"#,
            r#"{"ok":true,"revision":"rev-3","data":{"reload":{"id":"reload-pool"},"runtime_reload_required":true,"process_restart_required":true,"deferred_process_fields":["workers"]}}"#,
            r#"{"ok":true,"data":{"state":"rolled_back","generation":3,"error":"config validation"}}"#,
        ]);
        let config = mtproto_config("mt-reload-terminal", url);
        let agent = Agent::new(config.clone(), FakeRunner::new(&[]));
        let changed = agent.handle(
            decode_request(
                br#"{"operation":"mtproto_domain","domain":"New.Example","keep_previous":true}"#,
            )
            .unwrap(),
        );
        assert_eq!(changed["domain"], "new.example");
        assert_eq!(changed["pool"], json!(["current.example", "old.example"]));
        assert_eq!(changed["reload"]["state"], "succeeded");
        assert_eq!(changed["reload"]["reload_id"], "reload-domain");
        assert_eq!(changed["reload"]["generation"], 2);
        assert_eq!(changed["reload"]["runtime_reload_required"], true);
        assert_eq!(changed["reload"]["process_restart_required"], false);
        assert_eq!(changed["reload"]["revision"], "rev-2");

        let pooled = agent.handle(
            decode_request(
                br#"{"operation":"mtproto_pool","domains":["Older.Example","Oldest.Example","new.example"]}"#,
            )
            .unwrap(),
        );
        assert_eq!(pooled["pool"], json!(["older.example", "oldest.example"]));
        assert_eq!(pooled["reload"]["state"], "rolled_back");
        assert_eq!(pooled["reload"]["reload_id"], "reload-pool");
        assert_eq!(pooled["reload"]["error"], "config validation");
        assert_eq!(pooled["reload"]["runtime_reload_required"], true);
        assert_eq!(pooled["reload"]["process_restart_required"], true);
        assert_eq!(
            pooled["reload"]["deferred_process_fields"],
            json!(["workers"])
        );
        assert_eq!(pooled["reload"]["revision"], "rev-3");

        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 7);
        assert!(requests[1].starts_with("PATCH /v1/config?reload=drain&timeout_secs=30 "));
        assert!(requests[1].to_ascii_lowercase().contains("if-match: rev-1"));
        assert!(requests[1].ends_with(
            "{\"censorship\":{\"tls_domain\":\"new.example\",\"tls_domains\":[\"current.example\",\"old.example\"]}}"
        ));
        assert!(requests[2].starts_with("GET /v1/system/reload/reload-domain "));
        assert!(requests[3].starts_with("GET /v1/system/reload/reload-domain "));
        assert!(requests[5].to_ascii_lowercase().contains("if-match: rev-2"));
        assert!(requests[5].ends_with(
            "{\"censorship\":{\"tls_domains\":[\"older.example\",\"oldest.example\"]}}"
        ));
        assert!(requests[6].starts_with("GET /v1/system/reload/reload-pool "));
        assert!(requests.iter().all(|request| {
            request
                .to_ascii_lowercase()
                .contains("authorization: telemt-test-token")
        }));
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn backups_lists_encrypted_archives_newest_first_and_reports_presence() {
        let mut config = mutation_config("backup-listing");
        let root = config.peers_dir.parent().unwrap();
        config.backup_dir = root.join("backups");
        config.backup_source_db = root.join("panel.sqlite3");
        config.backup_key_file = root.join("backup.key");
        std::fs::create_dir_all(&config.backup_dir).unwrap();
        std::fs::write(config.backup_dir.join("older.tar.gz.enc"), b"x").unwrap();
        std::fs::write(config.backup_dir.join("newer.tar.gz.enc"), b"12345678").unwrap();
        std::fs::write(config.backup_dir.join("notes.txt"), b"not archive").unwrap();
        std::fs::write(&config.backup_source_db, b"db").unwrap();
        std::fs::write(&config.backup_key_file, b"key").unwrap();
        let now = std::time::SystemTime::now();
        let older = File::options()
            .write(true)
            .open(config.backup_dir.join("older.tar.gz.enc"))
            .unwrap();
        older
            .set_times(FileTimes::new().set_modified(now - Duration::from_secs(86_400)))
            .unwrap();
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"backups"}"#).unwrap());
        assert_eq!(result["exists"], true);
        assert_eq!(result["count"], 2);
        assert_eq!(result["archives"][0]["name"], "newer.tar.gz.enc");
        assert_eq!(result["archives"][0]["size"], 8);
        assert!(
            result["archives"][0]["created"]
                .as_str()
                .unwrap()
                .ends_with("UTC")
        );
        assert_eq!(result["source_present"], true);
        assert_eq!(result["key_present"], true);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn backups_reports_missing_directory_without_failing() {
        let mut config = mutation_config("backup-missing");
        let root = config.peers_dir.parent().unwrap();
        config.backup_dir = root.join("backups");
        config.backup_source_db = root.join("panel.sqlite3");
        config.backup_key_file = root.join("backup.key");
        let result = Agent::new(config.clone(), FakeRunner::new(&[]))
            .handle(decode_request(br#"{"operation":"backups"}"#).unwrap());
        assert_eq!(result["exists"], false);
        assert_eq!(result["count"], 0);
        assert_eq!(result["archives"], json!([]));
        assert_eq!(result["retention"], 7);
        assert_eq!(result["source_present"], false);
        assert_eq!(result["key_present"], false);
        let _ = std::fs::remove_dir_all(config.peers_dir.parent().unwrap());
    }

    #[test]
    fn settings_exposes_only_secret_presence_flags() {
        let mut values = BTreeMap::new();
        values.insert("PUBLIC_ENDPOINT".to_owned(), "198.51.100.10".to_owned());
        values.insert(
            "HYSTERIA_STATS_SECRET".to_owned(),
            "secret-value".to_owned(),
        );
        values.insert("MTPROTO_API_TOKEN".to_owned(), "token-value".to_owned());
        let config = AgentConfig::from_values(values).unwrap();
        let agent = Agent::new(config, FakeRunner::new(&[]));
        let result = agent.handle(decode_request(br#"{"operation":"settings"}"#).unwrap());
        assert_eq!(result["endpoint"], "198.51.100.10");
        assert_eq!(result["hysteria_stats_secret_present"], true);
        assert_eq!(result["mtproto_api_token_present"], true);
        let serialized = serde_json::to_string(&result).unwrap();
        assert!(!serialized.contains("secret-value"));
        assert!(!serialized.contains("token-value"));
    }

    #[test]
    fn dispatch_is_allowlisted_and_unsupported_operation_matches_python() {
        let agent = Agent::new(config(), FakeRunner::new(&[]));
        let result =
            agent.handle(decode_request(br#"{"operation":"shell","command":"id"}"#).unwrap());
        assert_eq!(result["error"], "unsupported operation 'shell'");
        let missing = agent.handle(decode_request(br#"{}"#).unwrap());
        assert_eq!(missing["error"], "unsupported operation None");
    }

    #[test]
    fn malformed_unicode_public_key_is_rejected_without_panicking() {
        let agent = Agent::new(config(), FakeRunner::new(&[]));
        let request = decode_request(
            r#"{"operation":"delete","public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaé="}"#.as_bytes(),
        ).unwrap();
        let response = agent.handle(request);
        assert_eq!(
            response["error"],
            "peer public key is not a valid AmneziaWG key"
        );
    }
}
