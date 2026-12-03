use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequest, Json, Path, Query, RawForm, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::agent_client::AgentClient;
use crate::audit::AuditLogger;
use crate::auth;
use crate::config::PanelConfig;
use crate::presence::Presence;
use crate::security::{new_csrf_token, verify_csrf};
use crate::session::SessionCodec;
use crate::templates::TemplateEngine;

const SESSION_COOKIE: &str = "awg_panel_session";
const SESSION_MAX_AGE: u64 = 8 * 60 * 60;
type Hy2PageData = (Vec<Value>, Vec<Value>, Vec<Value>, Vec<Value>);

/// Immutable dependencies shared by request handlers.
/// SQLite connections are opened per operation, never shared across Tokio tasks.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<PanelConfig>,
    pub sessions: Arc<SessionCodec>,
    pub templates: Arc<TemplateEngine>,
    pub audit: Arc<AuditLogger>,
    pub agent: Arc<AgentClient>,
    pub presence: Arc<Presence>,
}

/// Tracks the original and current Starlette-compatible session values.
/// Starlette re-signs every non-empty session on every response, refreshing its
/// eight-hour inactivity window even when a handler only reads session data.
#[derive(Debug)]
struct PanelSession {
    value: Value,
    original: Value,
}

impl Deref for PanelSession {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for PanelSession {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

trait SessionCookieState {
    fn cookie_value(&self) -> Option<&Value>;
    fn should_set_cookie(&self) -> bool;
}

impl SessionCookieState for PanelSession {
    fn cookie_value(&self) -> Option<&Value> {
        (!session_is_empty(&self.value)).then_some(&self.value)
    }

    fn should_set_cookie(&self) -> bool {
        !session_is_empty(&self.value) || !session_is_empty(&self.original)
    }
}

impl SessionCookieState for Value {
    fn cookie_value(&self) -> Option<&Value> {
        (!session_is_empty(self)).then_some(self)
    }

    fn should_set_cookie(&self) -> bool {
        !session_is_empty(self)
    }
}

fn session_is_empty(session: &Value) -> bool {
    session.as_object().is_none_or(serde_json::Map::is_empty)
}

impl AppState {
    pub fn new(config: PanelConfig, templates: TemplateEngine) -> Self {
        let sessions = SessionCodec::new(&config.session_secret, 8 * 60 * 60);
        let audit = AuditLogger::new(config.audit_log.clone());
        let agent = AgentClient::new(config.agent_socket.clone(), config.agent_timeout);
        let presence = Presence::new(Arc::new(agent.clone()), config.database_path.clone());
        Self {
            config: Arc::new(config),
            sessions: Arc::new(sessions),
            templates: Arc::new(templates),
            audit: Arc::new(audit),
            agent: Arc::new(agent),
            presence: Arc::new(presence),
        }
    }
}

/// Build the Axum router with the Python panel's browser routes and engine callback.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(dashboard_page))
        .route("/static/styles.css", get(stylesheet))
        .route("/login", get(login_page).post(login_submit))
        .route("/password", get(password_page).post(password_submit))
        .route("/settings", get(settings_page).post(settings_submit))
        .route("/users", get(users_page).post(create_user))
        .route("/users/config", get(new_config_page))
        .route("/users/config/download", get(download_new_config))
        .route("/users/config/qr", get(config_qr))
        .route(
            "/users/{user_id}/{action}",
            axum::routing::post(user_action),
        )
        .route("/hysteria", get(hysteria_page).post(create_hy2_user))
        .route(
            "/hysteria/config",
            axum::routing::post(hysteria_config_apply),
        )
        .route(
            "/hysteria/{user_id}/{action}",
            axum::routing::post(hy2_user_action),
        )
        .route("/hysteria/{user_id}/qr", get(hy2_user_qr))
        .route("/services", get(services_page))
        .route("/fail2ban", axum::routing::post(fail2ban_action))
        .route("/mtproto", get(mtproto_page).post(mtproto_create))
        .route("/mtproto/domain", axum::routing::post(mtproto_domain))
        .route("/mtproto/pool", axum::routing::post(mtproto_pool))
        .route(
            "/mtproto/{name}/{action}",
            get(mtproto_qr).post(mtproto_action),
        )
        .route("/backups", get(backups_page))
        .route("/docs/hysteria2-settings", get(hysteria_settings_page))
        .route("/hysteria/streams", get(hysteria_streams_page))
        .route("/logout", axum::routing::post(logout))
        .route("/authenticate", axum::routing::post(hy2_authenticate))
        .layer(from_fn_with_state(state.clone(), force_password_change))
        .layer(from_fn_with_state(state.clone(), refresh_session_cookie))
        .with_state(state)
}

/// Serve the panel on an already-bound listener. ConnectInfo is installed by
/// Axum so login throttling always uses the actual TCP peer, never a forwarded
/// request header.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
) -> Result<(), std::io::Error> {
    expire_users(&state).await;
    state.presence.sample().await;
    let presence = state.presence.clone();
    let worker = tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(crate::presence::POLL_SECONDS));
        interval.tick().await;
        loop {
            interval.tick().await;
            presence.sample().await;
        }
    });
    let expiry_state = state.clone();
    let expiry_worker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            expire_users(&expiry_state).await;
        }
    });
    let result = axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        shutdown_signal().await;
    })
    .await;
    worker.abort();
    expiry_worker.abort();
    let _ = worker.await;
    let _ = expiry_worker.await;
    result
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn expire_users(state: &AppState) {
    let database_path = state.config.database_path.clone();
    let today = local_date();
    let today_for_peers = today.clone();
    let peers = tokio::task::spawn_blocking(move || -> Result<Vec<(i64, Option<String>)>, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        let mut statement = connection.prepare(
            "SELECT id,public_key FROM vpn_user WHERE status='active' AND expires_at IS NOT NULL AND expires_at < ?1",
        ).map_err(|error| error.to_string())?;
        statement.query_map([&today_for_peers], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }).await;
    let Ok(Ok(peers)) = peers else {
        return;
    };
    let mut disabled_ids = Vec::new();
    for (id, public_key) in peers {
        let disabled = if let Some(public_key) = public_key.filter(|key| !key.is_empty()) {
            let result = state
                .agent
                .request("disable", json!({"public_key": public_key}))
                .await;
            !agent_reply_failed(&result)
        } else {
            true
        };
        if disabled {
            disabled_ids.push(id);
        }
    }
    // Match the Python context-manager boundary: all successful VPN disable
    // updates and the Hysteria expiry update commit together, after agent calls.
    let database_path = state.config.database_path.clone();
    let names = tokio::task::spawn_blocking(move || -> Result<Vec<String>, String> {
        let mut connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        let transaction = connection.transaction().map_err(|error| error.to_string())?;
        for id in disabled_ids {
            transaction
                .execute("UPDATE vpn_user SET status='disabled' WHERE id=?1", [id])
                .map_err(|error| error.to_string())?;
        }
        let names = {
            let mut statement = transaction.prepare(
                "SELECT name FROM hysteria_user WHERE status='active' AND expires_at IS NOT NULL AND expires_at < ?1",
            ).map_err(|error| error.to_string())?;
            statement.query_map([&today], |row| row.get::<_, String>(0))
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?
        };
        transaction.execute(
            "UPDATE hysteria_user SET status='disabled' WHERE status='active' AND expires_at IS NOT NULL AND expires_at < ?1",
            [&today],
        ).map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(names)
    }).await;
    let Ok(Ok(names)) = names else {
        return;
    };
    if !names.is_empty() {
        let result = state
            .agent
            .request("hy2_kick", json!({"names": names}))
            .await;
        if agent_reply_failed(&result) {
            state.audit.record(
                "HY2_EXPIRY_KICK_FAIL",
                "local",
                &[("count", names.len().to_string())],
            );
        }
    }
}

/// Match Python's `bool(reply.get("error"))` semantics for legacy agent replies.
/// In particular, an explicit JSON null or empty string is not an error.
fn agent_reply_failed(reply: &Value) -> bool {
    fn truthy(value: &Value) -> bool {
        match value {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
            Value::String(value) => !value.is_empty(),
            Value::Array(value) => !value.is_empty(),
            Value::Object(value) => !value.is_empty(),
        }
    }
    reply.get("error").is_some_and(truthy)
}

/// Return a displayable error while preserving string messages verbatim.
fn agent_reply_error_text(reply: &Value) -> Option<String> {
    if !agent_reply_failed(reply) {
        return None;
    }
    reply.get("error").map(|value| match value {
        Value::String(message) => message.clone(),
        other => other.to_string(),
    })
}

async fn healthz() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({"status": "ok"}))
}

async fn hy2_authenticate(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    payload: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let payload = match payload {
        Ok(Json(payload)) if payload.is_object() => payload,
        Ok(Json(payload)) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "detail": [{
                        "type": "dict_type",
                        "loc": ["body"],
                        "msg": "Input should be a valid dictionary",
                        "input": payload
                    }]
                })),
            )
                .into_response();
        }
        _ => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "detail": [{
                        "type": "dict_type",
                        "loc": ["body"],
                        "msg": "Input should be a valid dictionary"
                    }]
                })),
            )
                .into_response();
        }
    };
    let source = remote.ip();
    if !is_local_auth_source(source) {
        state.audit.record(
            "HY2_AUTH_FAIL",
            &source.to_string(),
            &[("user", "hy2".to_owned())],
        );
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false}))).into_response();
    }
    let auth = payload.get("auth").and_then(Value::as_str).unwrap_or("");
    if auth.is_empty() {
        return Json(json!({"ok": false})).into_response();
    }
    let peer = payload
        .get("addr")
        .and_then(Value::as_str)
        .map(|address| client_address(address, source))
        .unwrap_or_else(|| source.to_string());
    let database_path = state.config.database_path.clone();
    let auth = auth.to_owned();
    let today = local_date();
    let lookup = tokio::task::spawn_blocking(move || -> Result<Option<String>, crate::db::DbError> {
        let connection = crate::db::connect(&database_path)?;
        let row = connection
            .query_row(
                "SELECT id, name FROM hysteria_user WHERE password=?1 AND status='active' AND (expires_at IS NULL OR expires_at >= ?2)",
                rusqlite::params![auth, today],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((id, name)) = row {
            connection.execute(
                "UPDATE hysteria_user SET last_used_at=CURRENT_TIMESTAMP WHERE id=?1",
                [id],
            )?;
            Ok(Some(name))
        } else {
            Ok(None)
        }
    })
    .await;
    match lookup {
        Ok(Ok(Some(name))) => {
            state
                .audit
                .record("HY2_AUTH_OK", &peer, &[("user", name.clone())]);
            Json(json!({"ok": true, "id": name})).into_response()
        }
        Ok(Ok(None)) => {
            state
                .audit
                .record("HY2_AUTH_FAIL", &peer, &[("user", "hy2".to_owned())]);
            Json(json!({"ok": false})).into_response()
        }
        Ok(Err(_)) | Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn is_local_auth_source(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_loopback()
                || (address.octets()[0] == 172 && (16..=31).contains(&address.octets()[1]))
        }
        IpAddr::V6(address) => address == Ipv6Addr::LOCALHOST,
    }
}

fn client_address(raw: &str, fallback: IpAddr) -> String {
    let raw = raw.trim();
    let candidate = if raw.starts_with('[') {
        raw.split_once(']')
            .map(|(address, _)| address.trim_start_matches('['))
            .unwrap_or(raw)
    } else if raw.matches(':').count() == 1 {
        raw.rsplit_once(':')
            .map(|(address, _)| address)
            .unwrap_or(raw)
    } else {
        raw
    };
    candidate
        .parse::<IpAddr>()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| fallback.to_string())
}

fn local_date() -> String {
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    let mut broken_down = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::localtime_r(&now, &mut broken_down) }.is_null() {
        return "1970-01-01".to_owned();
    }
    let format = b"%Y-%m-%d\0";
    let mut buffer = [0_i8; 16];
    let length = unsafe {
        libc::strftime(
            buffer.as_mut_ptr(),
            buffer.len(),
            format.as_ptr().cast(),
            &broken_down,
        )
    };
    let bytes = buffer[..length]
        .iter()
        .map(|byte| *byte as u8)
        .collect::<Vec<_>>();
    String::from_utf8(bytes).unwrap_or_else(|_| "1970-01-01".to_owned())
}

fn utc_date(timestamp: u64) -> String {
    let Ok(timestamp) = libc::time_t::try_from(timestamp) else {
        return "1970-01-01".to_owned();
    };
    let mut broken_down = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::gmtime_r(&timestamp, &mut broken_down) }.is_null() {
        return "1970-01-01".to_owned();
    }
    format!(
        "{:04}-{:02}-{:02}",
        broken_down.tm_year + 1900,
        broken_down.tm_mon + 1,
        broken_down.tm_mday
    )
}

fn user_stamp(value: Option<&str>) -> String {
    let Some(value) = value else {
        return "—".to_owned();
    };
    let prefix = value.get(..19).unwrap_or(value);
    let bytes = prefix.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b' ' | b'T')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return value.to_owned();
    }
    let parse = |start: usize, end: usize| prefix[start..end].parse::<i64>().ok();
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse(0, 4),
        parse(5, 7),
        parse(8, 10),
        parse(11, 13),
        parse(14, 16),
        parse(17, 19),
    ) else {
        return value.to_owned();
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return value.to_owned(),
    };
    if year < 1 || day < 1 || day > month_days || hour > 23 || minute > 59 || second > 59 {
        return value.to_owned();
    }

    // SQLite CURRENT_TIMESTAMP is UTC. Convert the civil UTC date to an epoch
    // value, then use localtime_r just as Python's datetime.astimezone() does.
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days_since_epoch = era * 146_097 + day_of_era - 719_468;
    let epoch = days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second;
    let epoch = epoch as libc::time_t;
    let mut local = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::localtime_r(&epoch, &mut local) }.is_null() {
        return value.to_owned();
    }
    let format = b"%d.%m.%Y %H:%M\0";
    let mut buffer = [0_i8; 32];
    let length = unsafe {
        libc::strftime(
            buffer.as_mut_ptr(),
            buffer.len(),
            format.as_ptr().cast(),
            &local,
        )
    };
    String::from_utf8(buffer[..length].iter().map(|byte| *byte as u8).collect())
        .unwrap_or_else(|_| value.to_owned())
}

async fn stylesheet() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../../../static/styles.css"),
    )
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    login: String,
    password: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct LogoutForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct PasswordForm {
    current_password: String,
    new_password: String,
    csrf_token: String,
}

#[derive(Debug, Default, Deserialize)]
struct StreamsQuery {
    #[serde(default)]
    user: String,
}

#[derive(Debug, Deserialize)]
struct CreateUserForm {
    name: String,
    #[serde(default)]
    expires_at: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct UserActionForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct CreateHy2Form {
    name: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    expires_at: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct Hy2ActionForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct Hy2ConfigForm {
    #[serde(default = "default_congestion")]
    congestion: String,
    #[serde(default = "default_bbr_profile")]
    bbr_profile: String,
    #[serde(default)]
    bandwidth_up: String,
    #[serde(default)]
    bandwidth_down: String,
    #[serde(default = "default_false")]
    disable_udp: String,
    #[serde(default = "default_udp_idle_timeout")]
    udp_idle_timeout: String,
    #[serde(default = "default_false")]
    speed_test: String,
    #[serde(default = "default_false")]
    sniff_enabled: String,
    #[serde(default = "default_sniff_timeout")]
    sniff_timeout: String,
    #[serde(default)]
    obfs_password: String,
    #[serde(default = "default_quic_idle_timeout")]
    quic_max_idle_timeout: String,
    #[serde(default = "default_quic_streams")]
    quic_max_incoming_streams: String,
    #[serde(default = "default_false")]
    quic_disable_path_mtu_discovery: String,
    #[serde(default = "default_resolver_type")]
    resolver_type: String,
    #[serde(default)]
    resolver_addr: String,
    #[serde(default = "default_resolver_timeout")]
    resolver_timeout: String,
    #[serde(default)]
    resolver_sni: String,
    #[serde(default = "default_false")]
    resolver_insecure: String,
    #[serde(default)]
    masquerade_proxy_url: String,
    #[serde(default = "default_true")]
    masquerade_rewrite_host: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct Fail2banForm {
    action: String,
    jail: String,
    ip: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct MtprotoCreateForm {
    name: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct MtprotoActionForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
struct MtprotoDomainForm {
    domain: String,
    #[serde(default)]
    keep_previous: String,
    csrf_token: String,
}

/// FastAPI/Pydantic-compatible URL-encoded form extraction. Axum's built-in
/// `Form<T>` stops at the first serde error and emits a plain-text rejection;
/// FastAPI returns every missing/invalid field in a JSON `detail` array.
struct FastApiForm<T>(T);

trait FastApiFormData: DeserializeOwned {
    fn validation_errors(fields: &[(String, String)]) -> Vec<Value>;
}

fn missing_field_error(field: &str) -> Value {
    json!({
        "type": "missing",
        "loc": ["body", field],
        "msg": "Field required",
        "input": null
    })
}

macro_rules! impl_fastapi_form {
    ($type:ty, [$($required:literal),* $(,)?]) => {
        impl FastApiFormData for $type {
            fn validation_errors(fields: &[(String, String)]) -> Vec<Value> {
                let mut errors = Vec::new();
                $(
                    if !fields.iter().any(|(name, _)| name == $required) {
                        errors.push(missing_field_error($required));
                    }
                )*
                errors
            }
        }
    };
}

impl_fastapi_form!(LoginForm, ["login", "password", "csrf_token"]);
impl_fastapi_form!(LogoutForm, ["csrf_token"]);
impl_fastapi_form!(
    PasswordForm,
    ["current_password", "new_password", "csrf_token"]
);
impl_fastapi_form!(CreateUserForm, ["name", "csrf_token"]);
impl_fastapi_form!(UserActionForm, ["csrf_token"]);
impl_fastapi_form!(CreateHy2Form, ["name", "csrf_token"]);
impl_fastapi_form!(Hy2ActionForm, ["csrf_token"]);
impl_fastapi_form!(Fail2banForm, ["action", "jail", "ip", "csrf_token"]);
impl_fastapi_form!(MtprotoCreateForm, ["name", "csrf_token"]);
impl_fastapi_form!(MtprotoActionForm, ["csrf_token"]);
impl_fastapi_form!(MtprotoDomainForm, ["domain", "csrf_token"]);

impl FastApiFormData for Hy2ConfigForm {
    fn validation_errors(fields: &[(String, String)]) -> Vec<Value> {
        let mut errors = Vec::new();
        if let Some((_, value)) = fields
            .iter()
            .find(|(name, _)| name == "quic_max_incoming_streams")
            && pydantic_int_string(value).is_none()
        {
            errors.push(json!({
                "type": "int_parsing",
                "loc": ["body", "quic_max_incoming_streams"],
                "msg": "Input should be a valid integer, unable to parse string as an integer",
                "input": value
            }));
        }
        if !fields.iter().any(|(name, _)| name == "csrf_token") {
            errors.push(missing_field_error("csrf_token"));
        }
        errors
    }
}

impl<S, T> FromRequest<S> for FastApiForm<T>
where
    S: Send + Sync,
    T: FastApiFormData,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let is_urlencoded = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| {
                value
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        let request_path = req.uri().path().to_owned();
        let body = Bytes::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;

        // FormData.get() in Starlette returns the last value for scalar fields.
        // Normalize duplicate keys accordingly; list-valued endpoints use RawForm
        // directly and retain every occurrence.
        let mut fields: Vec<(String, String)> = Vec::new();
        if is_urlencoded {
            for (key, value) in url::form_urlencoded::parse(&body) {
                if let Some((_, previous)) =
                    fields.iter_mut().find(|(name, _)| name == key.as_ref())
                {
                    *previous = value.into_owned();
                } else {
                    fields.push((key.into_owned(), value.into_owned()));
                }
            }
        }

        let mut errors = Vec::new();
        let form_errors = T::validation_errors(&fields);
        // FastAPI aggregates path and body validation before calling the route.
        // These are the only typed-form routes with integer path parameters.
        let segments = request_path.split('/').collect::<Vec<_>>();
        if segments.len() >= 4
            && matches!(segments[1], "users" | "hysteria")
            && segments[2].parse::<i64>().is_err()
        {
            errors.push(json!({
                "type": "int_parsing",
                "loc": ["path", "user_id"],
                "msg": "Input should be a valid integer, unable to parse string as an integer",
                "input": segments[2]
            }));
        }
        errors.extend(form_errors);
        if !errors.is_empty() {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"detail": errors})),
            )
                .into_response());
        }

        let normalized = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter())
            .finish();
        match serde_urlencoded::from_str::<T>(&normalized) {
            Ok(value) => Ok(Self(value)),
            Err(error) => Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "detail": [{
                        "type": "value_error",
                        "loc": ["body"],
                        "msg": "Input should be a valid value",
                        "input": null,
                        "ctx": {"error": error.to_string()}
                    }]
                })),
            )
                .into_response()),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct MtprotoQrQuery {
    #[serde(default)]
    domain: String,
}

fn default_congestion() -> String {
    "bbr".to_owned()
}
fn default_bbr_profile() -> String {
    "standard".to_owned()
}
fn default_false() -> String {
    "false".to_owned()
}
fn default_true() -> String {
    "true".to_owned()
}
fn default_udp_idle_timeout() -> String {
    "60s".to_owned()
}
fn default_sniff_timeout() -> String {
    "2s".to_owned()
}
fn default_quic_idle_timeout() -> String {
    "30s".to_owned()
}
fn default_quic_streams() -> String {
    "1024".to_owned()
}

/// Canonicalize the string forms accepted by Pydantic's `int` validator.
/// Empty HTML form values use FastAPI's declared default; integer-valued
/// decimal strings and underscores are accepted, while exponents/fractions
/// are rejected. Keep the result as decimal text so Python-sized integers are
/// not truncated to a Rust machine integer before the host-agent validates it.
fn pydantic_int_string(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return Some("1024".to_owned());
    }
    let integer = if let Some((integer, fraction)) = value.split_once('.') {
        if fraction.is_empty() || !fraction.bytes().all(|byte| byte == b'0') {
            return None;
        }
        integer
    } else {
        value
    };
    let (sign, digits) = match integer.as_bytes().first() {
        Some(b'+') => ("", &integer[1..]),
        Some(b'-') => ("-", &integer[1..]),
        _ => ("", integer),
    };
    let bytes = digits.as_bytes();
    if bytes.is_empty()
        || !bytes.iter().enumerate().all(|(index, byte)| {
            byte.is_ascii_digit()
                || (*byte == b'_'
                    && index > 0
                    && index + 1 < bytes.len()
                    && bytes[index - 1].is_ascii_digit()
                    && bytes[index + 1].is_ascii_digit())
        })
    {
        return None;
    }
    let digits = digits.replace('_', "");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        Some("0".to_owned())
    } else {
        Some(format!("{sign}{digits}"))
    }
}
fn default_resolver_type() -> String {
    "system".to_owned()
}
fn default_resolver_timeout() -> String {
    "4s".to_owned()
}

async fn force_password_change(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let session = read_session(&state, request.headers());
    let forced = session.get("admin_id").and_then(Value::as_i64) == Some(1)
        && session
            .get("force_password")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let path = request.uri().path();
    if forced
        && path != "/password"
        && !path.starts_with("/static")
        && !matches!(path, "/logout" | "/favicon.ico")
    {
        let mut response = Redirect::to("/password")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
        set_session_cookie(&mut response, &state, &session);
        return response;
    }
    next.run(request).await
}

/// Starlette SessionMiddleware persists every non-empty session, even on a
/// handler that only reads it. Apply that behavior centrally so direct Html,
/// redirects, 404s and extractor rejections refresh the same inactivity window.
async fn refresh_session_cookie(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let session = read_session(&state, request.headers());
    let mut response = next.run(request).await;
    if !response.headers().contains_key(header::SET_COOKIE) {
        set_session_cookie(&mut response, &state, &session);
    }
    response
}

async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) == Some(1) {
        return Redirect::to("/")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let Ok(csrf) = new_csrf_token() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(object) = session.as_object_mut() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    object.insert("csrf".to_owned(), Value::String(csrf.clone()));
    match state
        .templates
        .render("login.html", json!({"csrf": csrf, "error": null}))
    {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(error) => {
            eprintln!("dashboard template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<LoginForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if csrf.is_empty() || !verify_csrf(&csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }

    let source_ip = remote.ip().to_string();
    let result = match auth::login(
        &state.config.database_path,
        &form.login,
        &form.password,
        &source_ip,
    ) {
        Ok(result) => result,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    state.audit.record(
        if result.authenticated {
            "LOGIN_OK"
        } else {
            "FAILED_LOGIN"
        },
        &source_ip,
        &[("user", form.login.clone())],
    );

    if !result.authenticated {
        let Ok(csrf) = new_csrf_token() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        session["csrf"] = Value::String(csrf.clone());
        let message = if result.rate_limited {
            "Слишком много попыток. Повторите через 15 минут."
        } else {
            "Неверный логин или пароль."
        };
        return match state
            .templates
            .render("login.html", json!({"csrf": csrf, "error": message}))
        {
            Ok(body) => html_with_session(StatusCode::UNAUTHORIZED, body, &state, &session),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }

    let Ok(csrf) = new_csrf_token() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let session = json!({
        "admin_id": 1,
        "csrf": csrf,
        "force_password": result.force_password_change,
    });
    let location = if result.force_password_change {
        "/password"
    } else {
        "/"
    };
    redirect_with_session(location, &state, &session)
}

async fn password_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let forced = session
        .get("force_password")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let error = session
        .get("flash")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(object) = session.as_object_mut() {
        object.remove("flash");
    }
    match state.templates.render(
        "password.html",
        json!({"csrf": csrf, "forced": forced, "error": error}),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(error) => {
            eprintln!("dashboard template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn password_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<PasswordForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    match auth::change_password(
        &state.config.database_path,
        &form.current_password,
        &form.new_password,
    ) {
        Ok(Some(message)) => {
            session["flash"] = Value::String(message.to_owned());
            redirect_with_session("/password", &state, &session)
        }
        Ok(None) => {
            state
                .audit
                .record("PASSWORD_CHANGED", &remote.ip().to_string(), &[]);
            let session = json!({"flash": "Пароль обновлён. Войдите заново."});
            redirect_with_session("/login", &state, &session)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn settings_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let node = state.agent.request("settings", json!({})).await;
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error = session
        .get("flash")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(object) = session.as_object_mut() {
        object.remove("flash");
    }
    match state.templates.render(
        "settings.html",
        json!({
            "csrf": csrf,
            "section": "settings",
            "back": {"href": "/", "label": "← На главную"},
            "interface": node.get("interface").cloned().unwrap_or(Value::Null),
            "node": node,
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn settings_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<PasswordForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    match auth::change_password(
        &state.config.database_path,
        &form.current_password,
        &form.new_password,
    ) {
        Ok(Some(message)) => {
            session["flash"] = Value::String(message.to_owned());
            redirect_with_session("/settings", &state, &session)
        }
        Ok(None) => {
            state
                .audit
                .record("PASSWORD_CHANGED", &remote.ip().to_string(), &[]);
            let session = json!({"flash": "Пароль обновлён. Войдите заново."});
            redirect_with_session("/login", &state, &session)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn dashboard_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    expire_users(&state).await;
    state.presence.refresh_if_stale().await;
    let (status, fail2ban) = tokio::join!(
        state.agent.request("status", json!({})),
        state.agent.request("fail2ban", json!({})),
    );
    let database_path = state.config.database_path.clone();
    let counts = tokio::task::spawn_blocking(move || -> Result<(i64, i64, Vec<String>, Vec<String>), String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        let (total, active): (i64, i64) = connection.query_row(
            "SELECT count(*), coalesce(sum(status='active'),0) FROM vpn_user",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).map_err(|error| error.to_string())?;
        let awg_keys = {
            let mut statement = connection.prepare("SELECT public_key FROM vpn_user WHERE status='active' AND public_key IS NOT NULL").map_err(|error| error.to_string())?;
            statement.query_map([], |row| row.get::<_, String>(0)).map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>().map_err(|error| error.to_string())?
        };
        let hy2_names = {
            let mut statement = connection.prepare("SELECT name FROM hysteria_user WHERE status='active'").map_err(|error| error.to_string())?;
            statement.query_map([], |row| row.get::<_, String>(0)).map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>().map_err(|error| error.to_string())?
        };
        Ok((total, active, awg_keys, hy2_names))
    }).await;
    let Ok(Ok((total, active, awg_keys, hy2_names))) = counts else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mt_names = state.presence.mt_enabled_names().await;
    let live = state
        .presence
        .live_context(&awg_keys, &hy2_names, &mt_names)
        .await;
    let (mt_configured, mt_error) = state.presence.mt_status().await;
    let mt = json!({
        "configured": mt_configured,
        "clients": state.presence.mt_client_count().await,
        "error": mt_error
    });
    let awg = awg_status_view(status);
    match state.templates.render(
        "dashboard.html",
        json!({
            "csrf": session.get("csrf").and_then(Value::as_str).unwrap_or(""),
            "section": "overview",
            "interface": awg.get("interface").cloned().unwrap_or(Value::Null),
            "awg": awg,
            "fail2ban": fail2ban,
            "users": total,
            "active": active,
            "mt": mt,
            "live": live,
            "error": null
        }),
    ) {
        Ok(body) => Html(body).into_response(),
        Err(error) => {
            eprintln!("dashboard template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn users_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    expire_users(&state).await;
    state.presence.refresh_if_stale().await;
    let (status, node, hy2_info) = tokio::join!(
        state.agent.request("status", json!({})),
        state.agent.request("settings", json!({})),
        state.agent.request("hysteria", json!({})),
    );
    let database_path = state.config.database_path.clone();
    let rows = tokio::task::spawn_blocking(move || -> Result<(Vec<Value>, Vec<Value>), String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        let mut awg = Vec::new();
        {
            let mut statement = connection.prepare(
                "SELECT id,name,status,expires_at,created_at,public_key FROM vpn_user ORDER BY id DESC",
            ).map_err(|error| error.to_string())?;
            let mapped = statement.query_map([], |row| {
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "name": row.get::<_, String>(1)?,
                    "status": row.get::<_, String>(2)?,
                    "expires_at": row.get::<_, Option<String>>(3)?,
                    "created_at": row.get::<_, String>(4)?,
                    "public_key": row.get::<_, Option<String>>(5)?
                }))
            }).map_err(|error| error.to_string())?;
            for row in mapped { awg.push(row.map_err(|error| error.to_string())?); }
        }
        let mut hysteria = Vec::new();
        {
            let mut statement = connection.prepare(
                "SELECT id,name,password,status,expires_at,created_at,last_used_at FROM hysteria_user ORDER BY id DESC",
            ).map_err(|error| error.to_string())?;
            let mapped = statement.query_map([], |row| {
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "name": row.get::<_, String>(1)?,
                    "password": row.get::<_, String>(2)?,
                    "status": row.get::<_, String>(3)?,
                    "expires_at": row.get::<_, Option<String>>(4)?,
                    "created_at": row.get::<_, String>(5)?,
                    "last_used_at": row.get::<_, Option<String>>(6)?
                }))
            }).map_err(|error| error.to_string())?;
            for row in mapped { hysteria.push(row.map_err(|error| error.to_string())?); }
        }
        Ok((awg, hysteria))
    }).await;
    let (mut users, mut links) = match rows {
        Ok(Ok(rows)) => rows,
        other => {
            eprintln!("users page database query failed: {other:?}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let awg_status = awg_status_view(status);
    let endpoint = if !agent_reply_failed(&node) {
        node.get("endpoint")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    };
    let port = hy2_info.get("port").and_then(hysteria_port);
    for user in &mut users {
        let key = user.get("public_key").and_then(Value::as_str).unwrap_or("");
        user["live"] = state.presence.awg_state(key).await;
    }
    for link in &mut links {
        let password = link.get("password").and_then(Value::as_str).unwrap_or("");
        let uri = match (endpoint.as_deref(), port) {
            (Some(endpoint), Some(port)) => hysteria_link(
                password,
                endpoint,
                port,
                hy2_info.get("pin_sha256").and_then(Value::as_str),
                hy2_info.get("sni").and_then(Value::as_str),
                hy2_info.get("obfs").and_then(Value::as_object),
            ),
            _ => String::new(),
        };
        link["link"] = Value::String(uri);
        link["created"] = Value::String(user_stamp(link.get("created_at").and_then(Value::as_str)));
        link["used"] = Value::String(user_stamp(link.get("last_used_at").and_then(Value::as_str)));
        let name = link
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        link["live"] = state.presence.hy2_state(&name).await;
    }
    let active_keys = users
        .iter()
        .filter(|user| user.get("status").and_then(Value::as_str) == Some("active"))
        .filter_map(|user| {
            user.get("public_key")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect::<Vec<_>>();
    let active_hy2 = links
        .iter()
        .filter(|user| user.get("status").and_then(Value::as_str) == Some("active"))
        .filter_map(|user| user.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect::<Vec<_>>();
    let live = state
        .presence
        .live_context(&active_keys, &active_hy2, &[])
        .await;
    let error = take_flash(&mut session);
    match state.templates.render(
        "users.html",
        json!({
            "csrf": session.get("csrf").and_then(Value::as_str).unwrap_or(""),
            "section": "users",
            "back": {"href": "/", "label": "← На главную"},
            "interface": awg_status.get("interface").cloned().unwrap_or(Value::Null),
            "awg": awg_status,
            "users": users,
            "links": links,
            "hy2": {"info": hy2_info, "endpoint": endpoint},
            "live": live,
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(error) => {
            eprintln!("users template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn hysteria_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }

    expire_users(&state).await;
    state.presence.refresh_if_stale().await;
    let (node, info, config, status) = tokio::join!(
        state.agent.request("settings", json!({})),
        state.agent.request("hysteria", json!({})),
        state.agent.request("hy2_config", json!({})),
        state.agent.request("status", json!({})),
    );
    let endpoint = if !agent_reply_failed(&node) {
        node.get("endpoint")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let today = utc_date(now);
    let month_start = format!(
        "{}-{:02}-01",
        &today[0..4],
        today[5..7].parse::<u32>().unwrap_or(1)
    );
    let history_start = utc_date(now.saturating_sub(29 * 24 * 60 * 60));
    let database_path = state.config.database_path.clone();
    let today_for_query = today.clone();
    let month_for_query = month_start.clone();
    let history_for_query = history_start.clone();
    let data = tokio::task::spawn_blocking(move || -> Result<Hy2PageData, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        let links = {
            let mut statement = connection.prepare(
                "SELECT id,name,password,status,expires_at,created_at,last_used_at FROM hysteria_user ORDER BY id DESC",
            ).map_err(|error| error.to_string())?;
            let rows = statement.query_map([], |row| Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "name": row.get::<_, String>(1)?,
                "password": row.get::<_, String>(2)?,
                "status": row.get::<_, String>(3)?,
                "expires_at": row.get::<_, Option<String>>(4)?,
                "created_at": row.get::<_, String>(5)?,
                "last_used_at": row.get::<_, Option<String>>(6)?
            }))).map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|error| error.to_string())?
        };
        let totals = |start: &str, end: &str| -> Result<Vec<Value>, String> {
            let mut statement = connection.prepare(
                "SELECT name,SUM(tx) AS tx,SUM(rx) AS rx FROM hy2_traffic_daily WHERE day>=?1 AND day<=?2 GROUP BY name ORDER BY SUM(tx+rx) DESC,name",
            ).map_err(|error| error.to_string())?;
            let rows = statement.query_map(rusqlite::params![start, end], |row| Ok(json!({
                "name": row.get::<_, String>(0)?,
                "tx": row.get::<_, i64>(1)?,
                "rx": row.get::<_, i64>(2)?
            }))).map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|error| error.to_string())
        };
        let today_totals = totals(&today_for_query, &today_for_query)?;
        let month_totals = totals(&month_for_query, &today_for_query)?;
        let history = {
            let mut statement = connection.prepare(
                "SELECT day,SUM(tx) AS tx,SUM(rx) AS rx FROM hy2_traffic_daily WHERE day>=?1 AND day<=?2 GROUP BY day ORDER BY day",
            ).map_err(|error| error.to_string())?;
            let rows = statement.query_map(rusqlite::params![history_for_query, today_for_query], |row| Ok(json!({
                "day": row.get::<_, String>(0)?,
                "tx": row.get::<_, i64>(1)?,
                "rx": row.get::<_, i64>(2)?
            }))).map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|error| error.to_string())?
        };
        Ok((links, today_totals, month_totals, history))
    }).await;
    let Ok(Ok((mut links, today_totals, month_totals, history))) = data else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    for link in &mut links {
        let password = link.get("password").and_then(Value::as_str).unwrap_or("");
        let uri = match (
            endpoint.as_deref(),
            info.get("port").and_then(hysteria_port),
        ) {
            (Some(endpoint), Some(port)) => hysteria_link(
                password,
                endpoint,
                port,
                info.get("pin_sha256").and_then(Value::as_str),
                info.get("sni").and_then(Value::as_str),
                info.get("obfs").and_then(Value::as_object),
            ),
            _ => String::new(),
        };
        link["link"] = Value::String(uri);
        link["created"] = Value::String(user_stamp(link.get("created_at").and_then(Value::as_str)));
        link["used"] = Value::String(user_stamp(link.get("last_used_at").and_then(Value::as_str)));
        let name = link
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        link["live"] = state.presence.hy2_state(&name).await;
    }
    let live = state.presence.live_context(&[], &[], &[]).await;
    let host_status = match node.get("error").and_then(Value::as_str) {
        Some(error) if error.starts_with("host-side adapter") => "ХОСТ: агент не ответил",
        _ => "ХОСТ: агент отвечает",
    };
    let awg = awg_status_view(status);
    let error = take_flash(&mut session);
    let context = json!({
        "csrf": session.get("csrf").and_then(Value::as_str).unwrap_or(""),
        "section": "hysteria",
        "back": {"href": "/", "label": "← На главную"},
        "interface": awg.get("interface").cloned().unwrap_or(Value::Null),
        "host_status": host_status,
        "links": links,
        "hy2": {"info": info, "endpoint": endpoint},
        "config": config,
        "today": today,
        "month_start": month_start,
        "today_totals": today_totals,
        "month_totals": month_totals,
        "history": history,
        "hy2_error": live.get("errors").and_then(|errors| errors.get("hy2")).cloned().unwrap_or(Value::Null),
        "error": error
    });
    match state.templates.render("hysteria.html", context) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(error) => {
            eprintln!("Hysteria2 template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    FastApiForm(form): FastApiForm<CreateUserForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    let name = form.name.trim().to_owned();
    if !valid_peer_name(&name) {
        return flash_redirect(
            "/users",
            &state,
            &mut session,
            "Имя peer недоступно: 1-32 символа [A-Za-z0-9_-], начинается с буквы или цифры.",
        );
    }
    let expires_at = if form.expires_at.trim().is_empty() {
        None
    } else if let Some(normalized) = normalize_iso_date(form.expires_at.trim()) {
        Some(normalized)
    } else {
        return flash_redirect(
            "/users",
            &state,
            &mut session,
            "Дата окончания доступа указана в неверном формате.",
        );
    };
    let mt_names = state.presence.mt_names().await;
    let database_path = state.config.database_path.clone();
    let check_name = name.clone();
    let duplicate = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        for table in ["vpn_user", "hysteria_user"] {
            let sql = format!("SELECT 1 FROM {table} WHERE name=?1 LIMIT 1");
            let found: Option<i64> = connection
                .query_row(&sql, [&check_name], |row| row.get(0))
                .optional()
                .map_err(|error| error.to_string())?;
            if found.is_some() {
                return Ok(true);
            }
        }
        Ok(mt_names.contains(&check_name))
    })
    .await;
    match duplicate {
        Ok(Ok(true)) => {
            return flash_redirect(
                "/users",
                &state,
                &mut session,
                &format!("Имя {name} уже занято."),
            );
        }
        Ok(Ok(false)) => {}
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    let result = state.agent.request("create", json!({"name": name})).await;
    if let Some(error) = agent_reply_error_text(&result) {
        return flash_redirect(
            "/users",
            &state,
            &mut session,
            &format!("Сервер не создал peer: {error}"),
        );
    }
    let returned_name = result.get("name").and_then(Value::as_str).unwrap_or("");
    let public_key = result
        .get("public_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    let address = result.get("address").and_then(Value::as_str).unwrap_or("");
    let config = result.get("config").and_then(Value::as_str).unwrap_or("");
    if !valid_peer_name(returned_name) || public_key.is_empty() || config.is_empty() {
        let _ = state
            .agent
            .request("delete", json!({"public_key": public_key}))
            .await;
        return flash_redirect(
            "/users",
            &state,
            &mut session,
            "Хост-агент вернул неполный профиль клиента.",
        );
    }
    let database_path = state.config.database_path.clone();
    let returned_name = returned_name.to_owned();
    let config_name = returned_name.clone();
    let public_key = public_key.to_owned();
    let address = address.to_owned();
    let insert_key = public_key.clone();
    let insert = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        connection.execute(
            "INSERT INTO vpn_user (name,status,expires_at,public_key,address) VALUES (?1,'active',?2,?3,?4)",
            rusqlite::params![returned_name, expires_at, insert_key, address],
        ).map_err(|error| error.to_string())?;
        Ok(())
    }).await;
    let insert_error = match insert {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(error) => Some(error.to_string()),
    };
    if let Some(insert_error) = insert_error {
        let _ = state
            .agent
            .request("delete", json!({"public_key": public_key}))
            .await;
        return flash_redirect(
            "/users",
            &state,
            &mut session,
            &format!("Не удалось сохранить пользователя: {insert_error}"),
        );
    }
    session["new_config"] = Value::String(config.to_owned());
    session["new_config_name"] = Value::String(config_name);
    redirect_with_session("/users/config", &state, &session)
}

async fn new_config_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    match state.templates.render(
        "config.html",
        json!({
            "csrf": session.get("csrf").and_then(Value::as_str).unwrap_or(""),
            "section": "users",
            "back": {"href": "/users", "label": "← Назад к пользователям"},
            "interface": null,
            "host_status": "хост-агент здесь не опрашивался",
            "config": session.get("new_config").cloned().unwrap_or(Value::Null),
            "error": null
        }),
    ) {
        Ok(body) => Html(body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn download_new_config(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let config = session
        .get("new_config")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let name = session
        .get("new_config_name")
        .and_then(Value::as_str)
        .filter(|name| valid_peer_name(name))
        .unwrap_or("amneziawg")
        .to_owned();
    if let Some(object) = session.as_object_mut() {
        object.remove("new_config");
        object.remove("new_config_name");
    }
    let Some(config) = config else {
        return redirect_with_session("/users/config", &state, &session);
    };
    let mut response = config.into_response();
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-wireguard-profile"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}.conf\"")) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    set_session_cookie(&mut response, &state, &session);
    response
}

async fn config_qr(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let Some(config) = session.get("new_config").and_then(Value::as_str) else {
        return Redirect::to("/users/config")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    };
    match qr_png(config) {
        Ok(bytes) => {
            let mut response = bytes.into_response();
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn user_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((raw_user_id, action)): Path<(String, String)>,
    FastApiForm(form): FastApiForm<UserActionForm>,
) -> Response {
    // FastAPI validates the annotated integer path parameter before entering
    // the endpoint, including for unauthenticated requests.
    let Ok(user_id) = raw_user_id.parse::<i64>() else {
        return path_integer_error("user_id", &raw_user_id);
    };
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    if !matches!(action.as_str(), "enable" | "disable" | "delete") {
        return (StatusCode::NOT_FOUND, Html("Unsupported action")).into_response();
    }
    let database_path = state.config.database_path.clone();
    let public_key = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        connection
            .query_row(
                "SELECT public_key FROM vpn_user WHERE id=?1",
                [user_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map(|key| key.flatten().filter(|key| !key.is_empty()))
            .map_err(|error| error.to_string())
    })
    .await;
    let Ok(Ok(Some(public_key))) = public_key else {
        return (StatusCode::NOT_FOUND, Html("User not found")).into_response();
    };
    let result = state
        .agent
        .request(&action, json!({"public_key": public_key}))
        .await;
    if let Some(error) = agent_reply_error_text(&result) {
        return flash_redirect(
            "/users",
            &state,
            &mut session,
            &format!("Сервер не выполнил {action}: {error}"),
        );
    }
    let database_path = state.config.database_path.clone();
    let update = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        if action == "delete" {
            connection
                .execute("DELETE FROM vpn_user WHERE id=?1", [user_id])
                .map_err(|error| error.to_string())?;
        } else {
            let status = if action == "enable" {
                "active"
            } else {
                "disabled"
            };
            connection
                .execute(
                    "UPDATE vpn_user SET status=?1 WHERE id=?2",
                    rusqlite::params![status, user_id],
                )
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    })
    .await;
    if !matches!(update, Ok(Ok(()))) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Redirect::to("/users")
        .into_response()
        .with_status(StatusCode::SEE_OTHER)
}

async fn create_hy2_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    FastApiForm(form): FastApiForm<CreateHy2Form>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    let name = form.name.trim().to_owned();
    let password = form.password.trim().to_owned();
    if !valid_peer_name(&name) {
        return flash_redirect(
            "/hysteria",
            &state,
            &mut session,
            "Имя недоступно: 1-32 символа [A-Za-z0-9_-], начинается с буквы или цифры.",
        );
    }
    if !password.is_empty() && password.chars().count() < 8 {
        return flash_redirect(
            "/hysteria",
            &state,
            &mut session,
            "Пароль ссылки короче 8 символов — оставьте поле пустым, чтобы сгенерировать.",
        );
    }
    let expires_at = if form.expires_at.trim().is_empty() {
        None
    } else if let Some(normalized) = normalize_iso_date(form.expires_at.trim()) {
        Some(normalized)
    } else {
        return flash_redirect(
            "/hysteria",
            &state,
            &mut session,
            "Дата окончания доступа указана в неверном формате.",
        );
    };
    let mt_names = state.presence.mt_names().await;
    let database_path = state.config.database_path.clone();
    let check_name = name.clone();
    let duplicate = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        for table in ["vpn_user", "hysteria_user"] {
            let sql = format!("SELECT 1 FROM {table} WHERE name=?1 LIMIT 1");
            let found: Option<i64> = connection
                .query_row(&sql, [&check_name], |row| row.get(0))
                .optional()
                .map_err(|error| error.to_string())?;
            if found.is_some() {
                return Ok(true);
            }
        }
        Ok(mt_names.contains(&check_name))
    })
    .await;
    match duplicate {
        Ok(Ok(true)) => {
            return flash_redirect(
                "/hysteria",
                &state,
                &mut session,
                &format!("Имя {name} уже занято — оно используется в другом протоколе."),
            );
        }
        Ok(Ok(false)) => {}
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    let password = if password.is_empty() {
        match generate_hy2_password() {
            Ok(password) => password,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        password
    };
    let database_path = state.config.database_path.clone();
    let name_for_insert = name.clone();
    let password_for_insert = password.clone();
    let insert = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        connection.execute(
            "INSERT INTO hysteria_user (name,password,status,expires_at) VALUES (?1,?2,'active',?3)",
            rusqlite::params![name_for_insert, password_for_insert, expires_at],
        ).map_err(|error| {
            // Python catches sqlite3.IntegrityError for this INSERT and maps
            // every constraint violation to the duplicate-password flash.
            // Keep the same behavior for unique name/password and trigger
            // constraints rather than pre-querying only the password index.
            if matches!(
                &error,
                rusqlite::Error::SqliteFailure(code, _)
                    if code.code == rusqlite::ErrorCode::ConstraintViolation
            ) {
                "password_duplicate".to_owned()
            } else {
                error.to_string()
            }
        })?;
        Ok(())
    }).await;
    match insert {
        Ok(Ok(())) => Redirect::to("/hysteria")
            .into_response()
            .with_status(StatusCode::SEE_OTHER),
        Ok(Err(error)) if error == "password_duplicate" => flash_redirect(
            "/hysteria",
            &state,
            &mut session,
            "Такая ссылка уже есть — пароль повторяется с другим клиентом.",
        ),
        Ok(Err(error)) => flash_redirect(
            "/hysteria",
            &state,
            &mut session,
            &format!("Не удалось создать ссылку: {error}"),
        ),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn hysteria_config_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<Hy2ConfigForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }

    // Keep the Python route's payload contract: empty optional secrets and
    // masquerade URLs are omitted so the agent preserves their current values.
    let parsed_streams =
        pydantic_int_string(&form.quic_max_incoming_streams).unwrap_or_else(|| "1024".to_owned());
    // Values outside i64 are necessarily outside Hysteria's supported 8..65535
    // range. Use an out-of-range integer sentinel so the native agent returns
    // the same validation error as Python, without enabling serde_json's
    // arbitrary_precision mode (which changes Value's shape for MiniJinja).
    let quic_streams = parsed_streams.parse::<i64>().unwrap_or_else(|_| {
        if parsed_streams.starts_with('-') {
            -1
        } else {
            65_536
        }
    });
    let mut config = json!({
        "congestion": form.congestion,
        "bbr_profile": form.bbr_profile,
        "bandwidth_up": form.bandwidth_up.trim(),
        "bandwidth_down": form.bandwidth_down.trim(),
        "disable_udp": form.disable_udp == "true",
        "udp_idle_timeout": form.udp_idle_timeout.trim(),
        "speed_test": form.speed_test == "true",
        "sniff_enabled": form.sniff_enabled == "true",
        "sniff_timeout": form.sniff_timeout.trim(),
        "quic_max_idle_timeout": form.quic_max_idle_timeout.trim(),
        "quic_max_incoming_streams": quic_streams,
        "quic_disable_path_mtu_discovery": form.quic_disable_path_mtu_discovery == "true",
        "resolver_type": form.resolver_type,
        "resolver_addr": form.resolver_addr.trim(),
        "resolver_timeout": form.resolver_timeout.trim(),
        "resolver_sni": form.resolver_sni.trim(),
        "resolver_insecure": form.resolver_insecure == "true"
    });
    if !form.obfs_password.trim().is_empty() {
        config["obfs_password"] = Value::String(form.obfs_password.trim().to_owned());
    }
    if !form.masquerade_proxy_url.trim().is_empty() {
        config["masquerade_proxy_url"] = Value::String(form.masquerade_proxy_url.trim().to_owned());
        config["masquerade_rewrite_host"] = Value::Bool(form.masquerade_rewrite_host == "true");
    }

    let result = state
        .agent
        .request("hy2_apply_config", json!({"config": config}))
        .await;
    if let Some(error) = agent_reply_error_text(&result) {
        return flash_redirect(
            "/hysteria",
            &state,
            &mut session,
            &format!("Конфигурация Hysteria2 не применена: {error}"),
        );
    }

    let backup = result
        .get("backup")
        .and_then(Value::as_str)
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_owned();
    state.audit.record(
        "HY2_CONFIG_CHANGED",
        &remote.ip().to_string(),
        &[("backup", backup)],
    );
    session["flash"] = Value::String(
        "Конфигурация применена. Сервер перезапущен; резервная копия сохранена на узле.".to_owned(),
    );
    state.presence.sample().await;
    redirect_with_session("/hysteria", &state, &session)
}

async fn hy2_user_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    Path((raw_user_id, action)): Path<(String, String)>,
    FastApiForm(form): FastApiForm<Hy2ActionForm>,
) -> Response {
    // Match FastAPI's path-parameter validation order (before auth checks).
    let Ok(user_id) = raw_user_id.parse::<i64>() else {
        return path_integer_error("user_id", &raw_user_id);
    };
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    if !matches!(action.as_str(), "enable" | "disable" | "delete" | "rotate") {
        return (StatusCode::NOT_FOUND, Html("Unsupported action")).into_response();
    }
    let database_path = state.config.database_path.clone();
    let selected = tokio::task::spawn_blocking(
        move || -> Result<Option<(String, Option<String>)>, String> {
            let connection =
                crate::db::connect(&database_path).map_err(|error| error.to_string())?;
            connection
                .query_row(
                    "SELECT name,password FROM hysteria_user WHERE id=?1",
                    [user_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|error| error.to_string())
        },
    )
    .await;
    let Ok(Ok(Some((name, _)))) = selected else {
        return (StatusCode::NOT_FOUND, Html("User not found")).into_response();
    };
    let rotated = if action == "rotate" {
        match generate_hy2_password() {
            Ok(password) => Some(password),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        None
    };
    let database_path = state.config.database_path.clone();
    let action_for_db = action.clone();
    let rotated_for_db = rotated.clone();
    let update = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        match action_for_db.as_str() {
            "delete" => { connection.execute("DELETE FROM hysteria_user WHERE id=?1", [user_id]).map_err(|error| error.to_string())?; }
            "rotate" => { connection.execute("UPDATE hysteria_user SET password=?1,status='active',last_used_at=NULL WHERE id=?2", rusqlite::params![rotated_for_db.unwrap_or_default(), user_id]).map_err(|error| error.to_string())?; }
            "enable" | "disable" => {
                let status = if action_for_db == "enable" { "active" } else { "disabled" };
                connection.execute("UPDATE hysteria_user SET status=?1 WHERE id=?2", rusqlite::params![status,user_id]).map_err(|error| error.to_string())?;
            }
            _ => unreachable!(),
        }
        Ok(())
    }).await;
    if !matches!(update, Ok(Ok(()))) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if matches!(action.as_str(), "disable" | "delete" | "rotate") {
        let kicked = state
            .agent
            .request("hy2_kick", json!({"names":[name]}))
            .await;
        if let Some(error) = agent_reply_error_text(&kicked) {
            state.audit.record(
                "HY2_KICK_FAIL",
                &remote.ip().to_string(),
                &[("user", name.clone()), ("action", action.clone())],
            );
            session["flash"] = Value::String(format!(
                "Доступ обновлён, но активную сессию {name} не удалось завершить: {error}"
            ));
        } else {
            state.audit.record(
                "HY2_KICK_OK",
                &remote.ip().to_string(),
                &[("user", name.clone()), ("action", action.clone())],
            );
            let message =
                format!("Операция {action} выполнена; активные подключения {name} завершены.");
            session["flash"] = Value::String(message);
        }
    }
    state.audit.record(
        "HY2_USER_ACTION",
        &remote.ip().to_string(),
        &[("user", name), ("action", action)],
    );
    redirect_with_session("/hysteria", &state, &session)
}

async fn hy2_user_qr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_user_id): Path<String>,
) -> Response {
    // FastAPI parses user_id before executing the authentication check.
    let Ok(user_id) = raw_user_id.parse::<i64>() else {
        return path_integer_error("user_id", &raw_user_id);
    };
    let session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let database_path = state.config.database_path.clone();
    let password = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        connection
            .query_row(
                "SELECT password FROM hysteria_user WHERE id=?1",
                [user_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())
    })
    .await;
    let Ok(Ok(Some(password))) = password else {
        return (StatusCode::NOT_FOUND, Html("Link not available")).into_response();
    };
    let (node, info) = tokio::join!(
        state.agent.request("settings", json!({})),
        state.agent.request("hysteria", json!({})),
    );
    let endpoint = if !agent_reply_failed(&node) {
        node.get("endpoint").and_then(Value::as_str)
    } else {
        None
    };
    let port = info.get("port").and_then(hysteria_port);
    let (Some(endpoint), Some(port)) = (endpoint, port) else {
        return (StatusCode::NOT_FOUND, Html("Link not available")).into_response();
    };
    let link = hysteria_link(
        &password,
        endpoint,
        port,
        info.get("pin_sha256").and_then(Value::as_str),
        info.get("sni").and_then(Value::as_str),
        info.get("obfs").and_then(Value::as_object),
    );
    match qr_png(&link) {
        Ok(bytes) => {
            let mut response = bytes.into_response();
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn services_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let (status, mt, fail2ban) = tokio::join!(
        state.agent.request("status", json!({})),
        state.agent.request("mtproto", json!({})),
        state.agent.request("fail2ban", json!({})),
    );
    let awg = awg_status_view(status);
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error = take_flash(&mut session);
    match state.templates.render(
        "services.html",
        json!({
            "csrf": csrf,
            "section": "services",
            "back": {"href": "/", "label": "← На главную"},
            "interface": awg.get("interface").cloned().unwrap_or(Value::Null),
            "awg": awg,
            "mt": mt,
            "fail2ban": fail2ban,
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn fail2ban_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<Fail2banForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    if !matches!(form.action.as_str(), "ban" | "unban") {
        return (StatusCode::NOT_FOUND, Html("Unsupported action")).into_response();
    }

    let result = state
        .agent
        .request(
            "f2b",
            json!({"action": form.action, "jail": form.jail, "ip": form.ip}),
        )
        .await;
    let failure = agent_reply_error_text(&result);
    state.audit.record(
        if form.action == "ban" {
            "F2B_BAN"
        } else {
            "F2B_UNBAN"
        },
        &remote.ip().to_string(),
        &[
            ("jail", form.jail.clone()),
            ("target", form.ip.clone()),
            (
                "result",
                if failure.is_some() { "error" } else { "ok" }.to_owned(),
            ),
        ],
    );
    let message = if let Some(failure) = failure {
        format!("Fail2ban не выполнил команду по {}: {failure}", form.ip)
    } else if form.action == "ban" {
        format!(
            "{} забанен в jail {}, всего в бане {}.",
            form.ip,
            form.jail,
            result.get("banned").unwrap_or(&Value::Null)
        )
    } else {
        format!(
            "Бан по {} снят в jail {}; неудачные попытки этого адреса обнулены.",
            form.ip, form.jail
        )
    };
    flash_redirect("/services", &state, &mut session, &message)
}

async fn mtproto_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    state.presence.refresh_if_stale().await;
    let mut snapshot = mtproto_view(&state).await;
    let mut enabled_names = Vec::new();
    if let Some(users) = snapshot.get_mut("users").and_then(Value::as_array_mut) {
        for user in users {
            let name = user
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if user.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                enabled_names.push(name.clone());
            }
            user["live"] = state.presence.mt_state(&name).await;
        }
    }
    let live = state.presence.live_context(&[], &[], &enabled_names).await;
    let host_status = host_note(&snapshot);
    let error = take_flash(&mut session);
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    match state.templates.render(
        "mtproto.html",
        json!({
            "csrf": csrf,
            "section": "mtproto",
            "back": {"href": "/", "label": "← На главную"},
            "interface": null,
            "host_status": host_status,
            "mt": snapshot,
            "users": snapshot.get("users").cloned().unwrap_or_else(|| json!([])),
            "live": live,
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(error) => {
            eprintln!("MTProto template render failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn mtproto_view(state: &AppState) -> Value {
    let mut snapshot = state.agent.request("mtproto", json!({})).await;
    let primary = snapshot
        .pointer("/censorship/tls_domain")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if let Some(users) = snapshot.get_mut("users").and_then(Value::as_array_mut) {
        for user in users {
            let links = user.get("links").and_then(Value::as_object);
            let tls = links
                .and_then(|links| links.get("tls"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut domains = Vec::<Value>::new();
            if let Some(link) = tls
                .first()
                .and_then(Value::as_str)
                .filter(|link| !link.is_empty())
            {
                domains.push(json!({
                    "domain": if primary.is_empty() { "домен не настроен" } else { &primary },
                    "link": link
                }));
            }
            if let Some(extra) = links
                .and_then(|links| links.get("tls_domains"))
                .and_then(Value::as_array)
            {
                for item in extra {
                    let Some(link) = item
                        .get("link")
                        .and_then(Value::as_str)
                        .filter(|link| !link.is_empty())
                    else {
                        continue;
                    };
                    if domains
                        .iter()
                        .any(|existing| existing.get("link").and_then(Value::as_str) == Some(link))
                    {
                        continue;
                    }
                    domains.push(json!({
                        "domain": item.get("domain").and_then(Value::as_str).unwrap_or(""),
                        "link": link
                    }));
                }
            }
            let dd_links = links
                .and_then(|links| links.get("secure"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let preferred = domains
                .first()
                .and_then(|item| item.get("link"))
                .cloned()
                .or_else(|| dd_links.first().cloned())
                .unwrap_or_else(|| Value::String(String::new()));
            user["domains"] = Value::Array(domains);
            user["dd_links"] = Value::Array(dd_links);
            user["link"] = preferred;
            user["traffic"] = Value::String(format_human_bytes(user.get("octets")));
            user["quota"] = Value::String(format_human_bytes(user.get("data_quota_bytes")));
        }
    }
    snapshot
}

fn format_human_bytes(value: Option<&Value>) -> String {
    let number = value.and_then(Value::as_u64).or_else(|| {
        value
            .and_then(Value::as_i64)
            .and_then(|value| u64::try_from(value).ok())
    });
    number
        .map(crate::presence::human_bytes)
        .unwrap_or_else(|| "—".to_owned())
}

fn mt_failure_note(action: &str, name: &str, failure: &str) -> String {
    if action == "delete" && failure.contains("last_user_forbidden") {
        return format!(
            "Клиент {name} — последний в конфиге движка. Без хотя бы одной записи telemt не стартует после перезагрузки, поэтому удаление запрещено (409 last_user_forbidden). Его можно выключить или заменить ему секрет."
        );
    }
    if action == "create" && failure.contains("user_exists") {
        return format!(
            "Клиент {name} уже есть в конфиге движка — имя не должно повторяться даже среди выключенных (409 user_exists)."
        );
    }
    let action_word = match action {
        "enable" => "включение",
        "disable" => "выключение",
        "delete" => "удаление",
        "rotate" => "замену секрета",
        "create" => "создание",
        _ => action,
    };
    format!("Движок не выполнил {action_word} клиента {name}: {failure}")
}

fn mt_reload_note(status: &Value) -> String {
    match status
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
    {
        "succeeded" => "перегрузка генерации завершена".to_owned(),
        "pending" => {
            "перегрузка генерации ещё идёт — обновите страницу через несколько секунд".to_owned()
        }
        "unchanged" => {
            "движок не стал поднимать новую генерацию: в конфиге ничего не изменилось".to_owned()
        }
        "rolled_back" => "движок откатил перегрузку, работает прежняя конфигурация".to_owned(),
        "failed" => format!(
            "движок не применил перегрузку: {}",
            status
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("без описания")
        ),
        state => format!("состояние перегрузки: {state}"),
    }
}

async fn mtproto_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<MtprotoCreateForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    let name = form.name.trim().to_owned();
    if !valid_peer_name(&name) {
        return flash_redirect(
            "/mtproto",
            &state,
            &mut session,
            "Имя недоступно: 1-32 символа [A-Za-z0-9_-], начинается с буквы или цифры.",
        );
    }
    let mt_stats = state.agent.request("mt_stats", json!({})).await;
    let mt_names = mt_stats
        .get("users")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| row.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let database_path = state.config.database_path.clone();
    let check_name = name.clone();
    let duplicate = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let connection = crate::db::connect(&database_path).map_err(|error| error.to_string())?;
        for table in ["vpn_user", "hysteria_user"] {
            let sql = format!("SELECT 1 FROM {table} WHERE name=?1 LIMIT 1");
            let found: Option<i64> = connection
                .query_row(&sql, [&check_name], |row| row.get(0))
                .optional()
                .map_err(|error| error.to_string())?;
            if found.is_some() {
                return Ok(true);
            }
        }
        Ok(mt_names.contains(&check_name))
    })
    .await;
    match duplicate {
        Ok(Ok(true)) => {
            return flash_redirect(
                "/mtproto",
                &state,
                &mut session,
                &format!("Имя {name} уже занято в другом протоколе."),
            );
        }
        Ok(Ok(false)) => {}
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    let result = state
        .agent
        .request("mtproto_create", json!({"name": name}))
        .await;
    let failure = agent_reply_error_text(&result);
    state.audit.record(
        "MT_USER_ADD",
        &remote.ip().to_string(),
        &[
            ("user", name.clone()),
            (
                "result",
                if failure.is_some() { "error" } else { "ok" }.to_owned(),
            ),
        ],
    );
    let message = failure.map_or_else(
        || format!("Клиент {name} создан и добавлен в конфиг движка."),
        |failure| mt_failure_note("create", &name, &failure),
    );
    flash_redirect("/mtproto", &state, &mut session, &message)
}

async fn mtproto_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    Path((name, action)): Path<(String, String)>,
    FastApiForm(form): FastApiForm<MtprotoActionForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    if !matches!(action.as_str(), "enable" | "disable" | "delete" | "rotate") {
        return (StatusCode::NOT_FOUND, Html("Unsupported action")).into_response();
    }
    let result = state
        .agent
        .request("mtproto_action", json!({"name": name, "action": action}))
        .await;
    let failure = agent_reply_error_text(&result);
    let event = match action.as_str() {
        "enable" => "MT_USER_ENABLE",
        "disable" => "MT_USER_DISABLE",
        "delete" => "MT_USER_DELETE",
        _ => "MT_USER_ROTATE",
    };
    state.audit.record(
        event,
        &remote.ip().to_string(),
        &[
            ("user", name.clone()),
            (
                "result",
                if failure.is_some() { "error" } else { "ok" }.to_owned(),
            ),
        ],
    );
    let message = if let Some(failure) = failure {
        mt_failure_note(&action, &name, &failure)
    } else {
        match action.as_str() {
            "disable" => format!(
                "{name} выключен: новые соединения отвергаются, живые сессии движок оборвал."
            ),
            "enable" => format!("{name} снова принимается узлом."),
            "rotate" => {
                format!("Секрет {name} заменён — прежняя ссылка больше не работает, выдайте новую.")
            }
            _ => format!("{name} удалён из конфига движка вместе с его адресами в квотах."),
        }
    };
    flash_redirect("/mtproto", &state, &mut session, &message)
}

async fn mtproto_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    FastApiForm(form): FastApiForm<MtprotoDomainForm>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    let domain = form.domain.trim().to_owned();
    let result = state
        .agent
        .request(
            "mtproto_domain",
            json!({"domain": domain, "keep_previous": form.keep_previous == "on"}),
        )
        .await;
    let failure = agent_reply_error_text(&result);
    state.audit.record(
        "MT_DOMAIN",
        &remote.ip().to_string(),
        &[
            ("domain", domain.clone()),
            (
                "result",
                if failure.is_some() { "error" } else { "ok" }.to_owned(),
            ),
        ],
    );
    let message = if let Some(failure) = failure {
        format!("Подменный домен не применён: {failure}")
    } else {
        let pool = result
            .get("pool")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        format!(
            "Домен {} записан в конфиг движка, {}.{}",
            result
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or(&domain),
            mt_reload_note(result.get("reload").unwrap_or(&Value::Null)),
            if pool.is_empty() {
                " Прежние домены из пула сняты: старые ee-ссылки больше не примут.".to_owned()
            } else {
                format!(
                    " В пуле остались прежние: {} — ссылки на них продолжают работать.",
                    pool.join(", ")
                )
            }
        )
    };
    flash_redirect("/mtproto", &state, &mut session, &message)
}

async fn mtproto_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    RawForm(body): RawForm,
) -> Response {
    let mut csrf_token = None;
    let mut submitted_domains = Vec::new();
    for (key, value) in url::form_urlencoded::parse(&body) {
        match key.as_ref() {
            "csrf_token" => csrf_token = Some(value.into_owned()),
            "domains" => submitted_domains.push(value.into_owned()),
            _ => {}
        }
    }
    let mut missing_fields = Vec::new();
    if submitted_domains.is_empty() {
        missing_fields.push(json!({
            "type": "missing",
            "loc": ["body", "domains"],
            "msg": "Field required",
            "input": null
        }));
    }
    if csrf_token.is_none() {
        missing_fields.push(json!({
            "type": "missing",
            "loc": ["body", "csrf_token"],
            "msg": "Field required",
            "input": null
        }));
    }
    if !missing_fields.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": missing_fields})),
        )
            .into_response();
    }
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, csrf_token.as_deref().unwrap_or("")) {
        return (StatusCode::BAD_REQUEST, "Invalid request").into_response();
    }
    let domains = submitted_domains
        .iter()
        .map(|domain| domain.trim().to_ascii_lowercase())
        .filter(|domain| !domain.is_empty())
        .collect::<Vec<_>>();
    let result = state
        .agent
        .request("mtproto_pool", json!({"domains": domains}))
        .await;
    let failure = agent_reply_error_text(&result);
    state.audit.record(
        "MT_POOL",
        &remote.ip().to_string(),
        &[
            ("domains", domains.join(",")),
            (
                "result",
                if failure.is_some() { "error" } else { "ok" }.to_owned(),
            ),
        ],
    );
    let message = if let Some(failure) = failure {
        format!("Пул доменов не изменён: {failure}")
    } else {
        let pool = result
            .get("pool")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if pool.is_empty() {
            "Пул очищен — действителен только основной домен.".to_owned()
        } else {
            format!("В пуле: {}", pool.join(", "))
        }
    };
    flash_redirect("/mtproto", &state, &mut session, &message)
}

async fn mtproto_qr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, action)): Path<(String, String)>,
    Query(query): Query<MtprotoQrQuery>,
) -> Response {
    let session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    if action != "qr" {
        return (StatusCode::NOT_FOUND, Html("Not found")).into_response();
    }
    let snapshot = mtproto_view(&state).await;
    let Some(user) = snapshot
        .get("users")
        .and_then(Value::as_array)
        .and_then(|users| {
            users
                .iter()
                .find(|user| user.get("name").and_then(Value::as_str) == Some(&name))
        })
    else {
        return (StatusCode::NOT_FOUND, Html("Client not found")).into_response();
    };
    let wanted = query.domain.trim().to_ascii_lowercase();
    let domains = user.get("domains").and_then(Value::as_array);
    let mut link = domains
        .into_iter()
        .flatten()
        .filter(|item| {
            item.get("link")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        })
        .find(|item| {
            wanted.is_empty() || item.get("domain").and_then(Value::as_str).unwrap_or("") == wanted
        })
        .and_then(|item| item.get("link").and_then(Value::as_str))
        .map(str::to_owned)
        .unwrap_or_default();
    if link.is_empty() {
        link = user
            .get("dd_links")
            .and_then(Value::as_array)
            .and_then(|links| links.first())
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
    }
    if link.is_empty() {
        return (StatusCode::NOT_FOUND, Html("Link not available")).into_response();
    }
    match qr_png(&link) {
        Ok(bytes) => {
            let mut response = bytes.into_response();
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn backups_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let backups = state.agent.request("backups", json!({})).await;
    let host_status = if backups
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|error| error.starts_with("host-side adapter"))
    {
        "ХОСТ: агент не ответил"
    } else {
        "ХОСТ: агент отвечает"
    };
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error = take_flash(&mut session);
    match state.templates.render(
        "backups.html",
        json!({
            "csrf": csrf,
            "section": "backups",
            "back": {"href": "/", "label": "← На главную"},
            "interface": null,
            "host_status": host_status,
            "backups": backups,
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn hysteria_settings_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error = take_flash(&mut session);
    match state.templates.render(
        "hysteria_settings.html",
        json!({
            "csrf": csrf,
            "section": "hysteria",
            "back": {"href": "/hysteria", "label": "← Hysteria2"},
            "interface": null,
            "host_status": "HYSTERIA2 / СПРАВОЧНИК",
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn hysteria_streams_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<StreamsQuery>,
) -> Response {
    let mut session = read_session(&state, &headers);
    if session.get("admin_id").and_then(Value::as_i64) != Some(1) {
        return Redirect::to("/login")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let snapshot = state.agent.request("hy2_streams", json!({})).await;
    let mut streams = snapshot
        .get("streams")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !query.user.is_empty() {
        streams.retain(|item| item.get("auth").and_then(Value::as_str) == Some(&query.user));
    }
    let csrf = session
        .get("csrf")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error = take_flash(&mut session);
    match state.templates.render(
        "hysteria_streams.html",
        json!({
            "csrf": csrf,
            "section": "hysteria",
            "back": {"href": "/hysteria", "label": "← Hysteria2"},
            "interface": null,
            "host_status": "ХОСТ: Hysteria2",
            "streams": streams,
            "selected_user": query.user,
            "snapshot": snapshot,
            "error": error
        }),
    ) {
        Ok(body) => html_with_session(StatusCode::OK, body, &state, &session),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn awg_status_view(status: Value) -> Value {
    let available = status
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let detail = status
        .get("detail")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let version = status
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let summary = if !available {
        detail
            .clone()
            .unwrap_or_else(|| "adapter unavailable".to_owned())
    } else {
        version.clone().unwrap_or_else(|| "available".to_owned())
    };
    json!({
        "available": available,
        "interface": status.get("interface").cloned().unwrap_or(Value::Null),
        "version": version,
        "detail": detail,
        "port": status.get("port").cloned().unwrap_or(Value::Null),
        "peers": status.get("peers").cloned().unwrap_or(Value::Null),
        "managed": status.get("managed").and_then(Value::as_i64).unwrap_or(0),
        "disabled": status.get("disabled").and_then(Value::as_i64).unwrap_or(0),
        "summary": summary
    })
}

fn host_note(reply: &Value) -> &'static str {
    if reply
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|error| error.starts_with("host-side adapter"))
    {
        "ХОСТ: агент не ответил"
    } else {
        "ХОСТ: агент отвечает"
    }
}

fn path_integer_error(parameter: &str, input: &str) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "detail": [{
                "type": "int_parsing",
                "loc": ["path", parameter],
                "msg": "Input should be a valid integer, unable to parse string as an integer",
                "input": input
            }]
        })),
    )
        .into_response()
}

fn take_flash(session: &mut Value) -> Option<String> {
    session
        .as_object_mut()
        .and_then(|object| object.remove("flash"))
        .and_then(|value| value.as_str().map(str::to_owned))
}

fn flash_redirect(
    location: &str,
    state: &AppState,
    session: &mut PanelSession,
    message: &str,
) -> Response {
    session["flash"] = Value::String(message.to_owned());
    redirect_with_session(location, state, session)
}

fn valid_peer_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-')
}

fn normalize_iso_date(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        if !bytes[..4].iter().all(u8::is_ascii_digit)
            || !bytes[5..7].iter().all(u8::is_ascii_digit)
            || !bytes[8..].iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let year = value[0..4].parse::<i64>().ok()?;
        let month = value[5..7].parse::<i64>().ok()?;
        let day = value[8..10].parse::<i64>().ok()?;
        return valid_calendar_date(year, month, day)
            .then(|| format!("{year:04}-{month:02}-{day:02}"));
    }
    if bytes.len() == 8 && bytes.iter().all(u8::is_ascii_digit) {
        let year = value[0..4].parse::<i64>().ok()?;
        let month = value[4..6].parse::<i64>().ok()?;
        let day = value[6..8].parse::<i64>().ok()?;
        return valid_calendar_date(year, month, day)
            .then(|| format!("{year:04}-{month:02}-{day:02}"));
    }

    // datetime.date.fromisoformat() also accepts ISO week dates, with or
    // without separators; an omitted weekday means Monday.
    let rest = value.get(4..)?;
    let (rest, separated) = match rest.strip_prefix('-') {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let rest = rest.strip_prefix('W')?;
    if !bytes[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !rest
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'-')
    {
        return None;
    }
    let (week_text, weekday_text) = if let Some((week, day)) = rest.split_once('-') {
        if !separated {
            return None;
        }
        (week, Some(day))
    } else if rest.len() == 3 {
        if separated {
            return None;
        }
        (&rest[..2], Some(&rest[2..]))
    } else {
        (rest, None)
    };
    if week_text.len() != 2 || !week_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let year = value[0..4].parse::<i64>().ok()?;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let week = week_text.parse::<i64>().ok()?;
    let weekday = match weekday_text {
        Some(text) if text.len() == 1 && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            text.parse::<i64>().ok()?
        }
        Some(_) => return None,
        None => 1,
    };
    if !(1..=53).contains(&week) || !(1..=7).contains(&weekday) {
        return None;
    }
    let jan4 = days_from_civil(year, 1, 4);
    let first_monday = jan4 - (jan4 + 3).rem_euclid(7);
    let target = first_monday + (week - 1) * 7 + weekday - 1;
    let next_jan4 = days_from_civil(year + 1, 1, 4);
    let next_first_monday = next_jan4 - (next_jan4 + 3).rem_euclid(7);
    if target >= next_first_monday {
        return None;
    }
    let (calendar_year, month, day) = civil_from_days(target);
    if !(1..=9999).contains(&calendar_year) {
        return None;
    }
    Some(format!("{calendar_year:04}-{month:02}-{day:02}"))
}

fn valid_calendar_date(year: i64, month: i64, day: i64) -> bool {
    if !(1..=9999).contains(&year) {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719468;
    let era = if days >= 0 { days } else { days - 146096 } / 146097;
    let day_of_era = days - era * 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn hysteria_port(value: &Value) -> Option<u64> {
    let port = value
        .as_u64()
        .or_else(|| value.as_str()?.parse::<u64>().ok())?;
    (1..=u16::MAX as u64).contains(&port).then_some(port)
}
fn hysteria_link(
    password: &str,
    host: &str,
    port: u64,
    pin: Option<&str>,
    sni: Option<&str>,
    obfs: Option<&serde_json::Map<String, Value>>,
) -> String {
    let mut options = vec![("insecure", "1".to_owned())];
    if let Some(pin) = pin.filter(|value| !value.is_empty()) {
        options.push(("pinSHA256", pin.to_owned()));
    }
    if let Some(sni) = sni.filter(|value| !value.is_empty()) {
        options.push(("sni", sni.to_owned()));
    }
    if let Some(obfs) = obfs {
        if let (Some(kind), Some(password)) = (
            obfs.get("type").and_then(Value::as_str),
            obfs.get("password").and_then(Value::as_str),
        ) {
            if !kind.is_empty() && !password.is_empty() {
                options.push(("obfs", kind.to_owned()));
                options.push(("obfs-password", password.to_owned()));
            }
        }
    }
    let query = options
        .iter()
        .map(|(key, value)| format!("{key}={}", percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!(
        "hysteria2://{}@{host}:{port}/?{query}",
        percent_encode(password)
    )
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn generate_hy2_password() -> Result<String, getrandom::Error> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let limit = 256 - (256 % ALPHABET.len());
    let mut output = String::with_capacity(20);
    let mut random = [0_u8; 32];
    while output.len() < 20 {
        getrandom::fill(&mut random)?;
        for byte in random {
            if (byte as usize) < limit {
                output.push(ALPHABET[(byte as usize) % ALPHABET.len()] as char);
                if output.len() == 20 {
                    break;
                }
            }
        }
    }
    Ok(output)
}

fn qr_png(payload: &str) -> Result<Vec<u8>, String> {
    use qrcodegen::{QrCode, QrCodeEcc};

    let qr = QrCode::encode_text(payload, QrCodeEcc::Medium)
        .map_err(|error| format!("QR encoding failed: {error:?}"))?;
    let scale = 6_u32;
    let border = 4_u32;
    let modules = u32::try_from(qr.size()).map_err(|_| "invalid QR dimensions".to_owned())?;
    let dimension = (modules + border * 2) * scale;
    let mut pixels = vec![255_u8; (dimension * dimension) as usize];
    for y in 0..modules {
        for x in 0..modules {
            if !qr.get_module(x as i32, y as i32) {
                continue;
            }
            let left = (x + border) * scale;
            let top = (y + border) * scale;
            for py in top..top + scale {
                let start = (py * dimension + left) as usize;
                pixels[start..start + scale as usize].fill(0);
            }
        }
    }
    let mut output = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut output, dimension, dimension);
        encoder.set_color(png::ColorType::Grayscale);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|error| format!("PNG header failed: {error}"))?;
        writer
            .write_image_data(&pixels)
            .map_err(|error| format!("PNG data failed: {error}"))?;
    }
    Ok(output)
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    FastApiForm(form): FastApiForm<LogoutForm>,
) -> Response {
    let session = read_session(&state, &headers);
    let csrf = session.get("csrf").and_then(Value::as_str).unwrap_or("");
    if csrf.is_empty() || !verify_csrf(csrf, &form.csrf_token) {
        return Redirect::to("/")
            .into_response()
            .with_status(StatusCode::SEE_OTHER);
    }
    let mut response = Redirect::to("/login")
        .into_response()
        .with_status(StatusCode::SEE_OTHER);
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "awg_panel_session=null; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict",
        ),
    );
    response
}

fn read_session(state: &AppState, headers: &HeaderMap) -> PanelSession {
    let Some(cookie_header) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        let value = json!({});
        return PanelSession {
            original: value.clone(),
            value,
        };
    };
    let Some(cookie) = cookie_header
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find_map(|(name, value)| (name == SESSION_COOKIE).then_some(value))
    else {
        let value = json!({});
        return PanelSession {
            original: value.clone(),
            value,
        };
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let value = state
        .sessions
        .decode(cookie, now)
        .unwrap_or_else(|| json!({}));
    PanelSession {
        original: value.clone(),
        value,
    }
}

fn html_with_session(
    status: StatusCode,
    body: String,
    state: &AppState,
    session: &PanelSession,
) -> Response {
    let mut response = (status, Html(body)).into_response();
    set_session_cookie(&mut response, state, session);
    response
}

fn redirect_with_session<S: SessionCookieState>(
    location: &str,
    state: &AppState,
    session: &S,
) -> Response {
    let mut response = Redirect::to(location)
        .into_response()
        .with_status(StatusCode::SEE_OTHER);
    set_session_cookie(&mut response, state, session);
    response
}

fn set_session_cookie<S: SessionCookieState>(
    response: &mut Response,
    state: &AppState,
    session: &S,
) {
    if !session.should_set_cookie() {
        return;
    }
    let Some(session_value) = session.cookie_value() else {
        let cookie = format!(
            "{SESSION_COOKIE}=null; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict"
        );
        if let Ok(cookie) = HeaderValue::from_str(&cookie) {
            response.headers_mut().insert(header::SET_COOKIE, cookie);
        }
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let Ok(value) = state.sessions.encode(session_value, now) else {
        return;
    };
    let cookie = format!(
        "{SESSION_COOKIE}={value}; Path=/; Max-Age={SESSION_MAX_AGE}; HttpOnly; SameSite=Strict"
    );
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
}

trait WithStatus {
    fn with_status(self, status: StatusCode) -> Response;
}

impl WithStatus for Response {
    fn with_status(mut self, status: StatusCode) -> Response {
        *self.status_mut() = status;
        self
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::body::Body;
    use axum::extract::{ConnectInfo, FromRequest};
    use axum::http::{Request, StatusCode, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::{
        AppState, CreateUserForm, FastApiForm, agent_reply_error_text, agent_reply_failed,
        expire_users, normalize_iso_date, pydantic_int_string, router,
    };
    use super::{client_address, is_local_auth_source, user_stamp};
    use crate::agent_client::AgentClient;
    use crate::config::PanelConfig;
    use crate::templates::TemplateEngine;

    static NEXT_TEST_DATABASE: AtomicU64 = AtomicU64::new(0);
    #[test]
    fn hysteria_port_accepts_python_agent_string_and_numeric_json_values() {
        assert_eq!(super::hysteria_port(&json!("443")), Some(443));
        assert_eq!(super::hysteria_port(&json!(443)), Some(443));
        assert_eq!(super::hysteria_port(&json!("not-a-port")), None);
        assert_eq!(super::hysteria_port(&json!("0")), None);
        assert_eq!(super::hysteria_port(&json!("65536")), None);

        let port = super::hysteria_port(&json!("443")).unwrap();
        let link = super::hysteria_link(
            "client-secret",
            "vpn.example.org",
            port,
            Some("pin-sha256"),
            Some("sni.example.org"),
            Some(
                json!({"type":"salamander","password":"obfs-secret"})
                    .as_object()
                    .unwrap(),
            ),
        );
        assert!(link.starts_with("hysteria2://client-secret@vpn.example.org:443/"));
        let png = super::qr_png(&link).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn user_stamp_converts_sqlite_utc_timestamp_to_local_display_format() {
        let formatted = user_stamp(Some("2026-01-02 03:04:05.000"));
        assert_eq!(formatted.len(), 16);
        assert_eq!(&formatted[2..3], ".");
        assert_eq!(&formatted[5..6], ".");
        assert_eq!(&formatted[10..11], " ");
        assert_eq!(&formatted[13..14], ":");
        assert_eq!(user_stamp(None), "—");
        assert_eq!(user_stamp(Some("not-a-timestamp")), "not-a-timestamp");
    }

    #[test]
    fn python_iso_date_formats_are_accepted_and_normalized() {
        for (input, expected) in [
            ("2026-12-01", "2026-12-01"),
            ("20261201", "2026-12-01"),
            ("2026-W49-2", "2026-12-01"),
            ("2026W492", "2026-12-01"),
            ("2026-W49", "2026-11-30"),
            ("2026W49", "2026-11-30"),
        ] {
            assert_eq!(
                normalize_iso_date(input).as_deref(),
                Some(expected),
                "{input}"
            );
        }
        for input in [
            "2026-02-30",
            "2025-W53-1",
            "2026-13-01",
            "2026-12",
            "2026W49-2",
            "2026-W492",
            "2026-WР“В©1",
            "💩-12-01",
        ] {
            assert_eq!(normalize_iso_date(input), None, "{input}");
        }
    }

    #[test]
    fn agent_error_truthiness_matches_python_get_semantics() {
        assert!(!agent_reply_failed(&json!({})));
        assert!(!agent_reply_failed(&json!({"error": null})));
        assert!(!agent_reply_failed(&json!({"error": ""})));
        assert!(!agent_reply_failed(&json!({"error": false})));
        assert!(agent_reply_failed(&json!({"error": "operation failed"})));
        assert!(agent_reply_failed(&json!({"error": true})));
        assert!(agent_reply_failed(&json!({"error": {"code": "failed"}})));
        assert_eq!(
            agent_reply_error_text(&json!({"error": "failed"})).as_deref(),
            Some("failed")
        );
        assert_eq!(
            agent_reply_error_text(&json!({"error": true})).as_deref(),
            Some("true")
        );
        assert_eq!(agent_reply_error_text(&json!({"error": null})), None);
    }

    #[test]
    fn hysteria_integer_form_parser_matches_pydantic_string_coercion() {
        for (input, expected) in [
            (" 1", Some("1")),
            ("+1", Some("1")),
            ("-1", Some("-1")),
            ("01", Some("1")),
            ("1_0", Some("10")),
            ("9223372036854775808", Some("9223372036854775808")),
            ("", Some("1024")),
            ("1.0", Some("1")),
            ("1.000", Some("1")),
            ("1e2", None),
            ("1.5", None),
            ("1__0", None),
            ("_10", None),
            ("10_", None),
        ] {
            assert_eq!(
                pydantic_int_string(input).as_deref(),
                expected,
                "input {input:?}"
            );
        }
        let huge = pydantic_int_string("999999999999999999999999999999999999999999").unwrap();
        assert_eq!(huge, "999999999999999999999999999999999999999999");
    }

    fn state() -> AppState {
        let config = PanelConfig {
            database_path: std::env::temp_dir().join("panel-web-router-test.sqlite3"),
            session_secret: "s".repeat(32),
            admin_login: "admin".to_owned(),
            admin_password: None,
            agent_socket: "/run/awg-panel/agent.sock".into(),
            agent_timeout: 5,
            audit_log: String::new(),
        };
        let directory =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        let templates = TemplateEngine::load(&directory).unwrap();
        AppState::new(config, templates)
    }

    fn state_with_database() -> (AppState, std::path::PathBuf) {
        const PYTHON_HASH: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";
        let sequence = NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("panel-web-http-{}-{sequence}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let database_path = root.join("panel.sqlite3");
        crate::db::initialize(&database_path, "operator", Some(PYTHON_HASH)).unwrap();
        let mut state = state();
        Arc::get_mut(&mut state.config).unwrap().database_path = database_path.clone();
        (state, database_path)
    }

    #[tokio::test]
    async fn healthz_preserves_python_status_and_json_content_type() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({"status":"ok"})
        );
    }

    #[tokio::test]
    async fn static_stylesheet_is_served_with_css_content_type() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .uri("/static/styles.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/css; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap();
        assert!(
            String::from_utf8(body.to_vec())
                .unwrap()
                .contains(".login-shell")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fail2ban_action_checks_csrf_and_sends_allowlisted_agent_payload() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let root = std::env::temp_dir().join(format!(
            "panel-web-f2b-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["operation"], "f2b");
            assert_eq!(request["action"], "ban");
            assert_eq!(request["jail"], "sshd");
            assert_eq!(request["ip"], "203.0.113.9");
            reader
                .get_mut()
                .write_all(br#"{"action":"ban","jail":"sshd","ip":"203.0.113.9","banned":4}"#)
                .await
                .unwrap();
        });

        let mut state = state();
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path;
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            state.config.agent_socket.clone(),
            state.config.agent_timeout,
        ));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-f2b"}), now)
            .unwrap();
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/fail2ban")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(
                        "action=ban&jail=sshd&ip=203.0.113.9&csrf_token=csrf-f2b",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/services");
        assert!(response.headers().contains_key(header::SET_COOKIE));
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mtproto_page_renders_engine_users_links_and_live_presence() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let (mut state, database_path) = state_with_database();
        let root = database_path.parent().unwrap().to_path_buf();
        let socket_path = root.join("mtproto-page-agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path;
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            state.config.agent_socket.clone(),
            state.config.agent_timeout,
        ));
        state.presence = Arc::new(crate::presence::Presence::new(
            state.agent.clone(),
            database_path.clone(),
        ));
        let agent = tokio::spawn(async move {
            for _ in 0..4 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = match request["operation"].as_str().unwrap() {
                    "peers" => json!({"peers": []}),
                    "hy2_stats" => json!({"configured": false, "online": {}, "traffic": {}}),
                    "mt_stats" => json!({"configured": true, "users": [{
                        "name":"alice","enabled":true,"connections":2,"unique_ips":1,
                        "octets":2048,"active_ips":["203.0.113.9"]
                    }]}),
                    "mtproto" => json!({
                        "configured":true,"reachable":true,"service":"telemt","state":"active",
                        "version":"3.5.7","uptime_seconds":3600,"error":null,
                        "censorship":{"tls_domain":"new.example.org","tls_domains":["old.example.org"],"unknown_sni_action":"reject","mask":true},
                        "users":[{
                            "name":"alice","enabled":true,"in_runtime":true,"connections":2,
                            "unique_ips":1,"octets":2048,"data_quota_bytes":1048576,
                            "links":{"tls":["ee-tls-primary"],"secure":["dd-secure-link"],
                                "tls_domains":[{"domain":"old.example.org","link":"ee-tls-old"}]}
                        }]
                    }),
                    operation => panic!("unexpected agent operation: {operation}"),
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-mtproto"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/mtproto")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("alice"));
        assert!(html.contains("ee-tls-primary"));
        assert!(html.contains("ee-tls-old"));
        assert!(html.contains("dd-secure-link"));
        assert!(html.contains("КЛИЕНТОВ В КОНФИГЕ"));
        assert!(html.contains("ПОДМЕННЫЙ ДОМЕН"));
        assert!(html.contains("1 адрес(ов)"));
        assert!(html.contains("new.example.org"));
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mtproto_create_actions_domain_pool_and_qr_use_engine_contracts() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let (mut state, database_path) = state_with_database();
        let root = database_path.parent().unwrap().to_path_buf();
        let socket_path = root.join("mtproto-actions-agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path;
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            state.config.agent_socket.clone(),
            state.config.agent_timeout,
        ));
        let agent = tokio::spawn(async move {
            for _ in 0..6 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = match request["operation"].as_str().unwrap() {
                    "mt_stats" => json!({"configured":true,"users":[]}),
                    "mtproto_create" => {
                        assert_eq!(request["name"], "mt-user");
                        json!({"user":{"name":"mt-user"},"secret":"secret-created"})
                    }
                    "mtproto_action" => {
                        assert_eq!(request["name"], "mt-user");
                        assert_eq!(request["action"], "rotate");
                        json!({"action":"rotate","name":"mt-user"})
                    }
                    "mtproto_domain" => {
                        assert_eq!(request["domain"], "next.example.org");
                        assert_eq!(request["keep_previous"], true);
                        json!({"domain":"next.example.org","pool":["old.example.org"],"reload":{"state":"succeeded"}})
                    }
                    "mtproto_pool" => {
                        assert_eq!(
                            request["domains"],
                            json!(["old.example.org", "older.example.org"])
                        );
                        json!({"pool":["old.example.org","older.example.org"]})
                    }
                    "mtproto" => json!({
                        "configured":true,"reachable":true,"error":null,
                        "censorship":{"tls_domain":"next.example.org","tls_domains":[]},
                        "users":[{"name":"mt-user","links":{"tls":["ee-qr-link"],"secure":[],"tls_domains":[]}}]
                    }),
                    operation => panic!("unexpected agent operation: {operation}"),
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-mt-actions"}), now)
            .unwrap();
        let app = router(state);
        let post = |uri: &'static str, body: &'static str| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .extension(ConnectInfo(
                    "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                ))
                .body(Body::from(body))
                .unwrap()
        };

        for (uri, body) in [
            ("/mtproto", "name=mt-user&csrf_token=csrf-mt-actions"),
            ("/mtproto/mt-user/rotate", "csrf_token=csrf-mt-actions"),
            (
                "/mtproto/domain",
                "domain=next.example.org&keep_previous=on&csrf_token=csrf-mt-actions",
            ),
            (
                "/mtproto/pool",
                "domains=Old.Example.org&domains=Older.Example.org&csrf_token=csrf-mt-actions",
            ),
        ] {
            let response = app.clone().oneshot(post(uri, body)).await.unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{uri}");
            assert_eq!(response.headers()[header::LOCATION], "/mtproto");
        }

        let qr = app
            .oneshot(
                Request::builder()
                    .uri("/mtproto/mt-user/qr?domain=next.example.org")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(qr.status(), StatusCode::OK);
        assert_eq!(qr.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(qr.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = axum::body::to_bytes(qr.into_body(), 256 * 1024)
            .await
            .unwrap();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn mtproto_pool_requires_domains_field_instead_of_accidentally_clearing_pool() {
        let state = state();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-mt-pool"}), now)
            .unwrap();
        let app = router(state);
        let unauthenticated_missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto/pool")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unauthenticated_missing.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let body = axum::body::to_bytes(unauthenticated_missing.into_body(), 4096)
            .await
            .unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["detail"][0]["loc"], json!(["body", "domains"]));
        assert_eq!(payload["detail"][1]["loc"], json!(["body", "csrf_token"]));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto/pool")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("csrf_token=csrf-mt-pool"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["detail"][0]["type"], "missing");
        assert_eq!(payload["detail"][0]["loc"], json!(["body", "domains"]));
        assert_eq!(payload["detail"][0]["msg"], "Field required");

        let missing_csrf = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto/pool")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("domains=old.example.org"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(missing_csrf.into_body(), 4096)
            .await
            .unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["detail"][0]["loc"], json!(["body", "csrf_token"]));
    }

    #[tokio::test]
    async fn hysteria_actions_redirect_to_hysteria_and_invalid_numeric_paths_return_422() {
        let (state, database_path) = state_with_database();
        let connection = crate::db::connect(&database_path).unwrap();
        connection
            .execute(
                "INSERT INTO hysteria_user (name,password,status) VALUES ('hy2-client','hy2-secret','disabled')",
                [],
            )
            .unwrap();
        drop(connection);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-hy2-action"}), now)
            .unwrap();
        let app = router(state);
        let unauthenticated_invalid_qr = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/hysteria/not-an-id/qr")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unauthenticated_invalid_qr.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let unauthenticated_invalid_action = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria/not-an-id/enable")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("csrf_token=anything"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unauthenticated_invalid_action.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let unauthenticated_invalid_awg_action = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/users/not-an-id/enable")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("csrf_token=anything"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unauthenticated_invalid_awg_action.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria/1/enable")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("csrf_token=csrf-hy2-action"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/hysteria");

        let invalid = app
            .oneshot(
                Request::builder()
                    .uri("/hysteria/not-an-id/qr")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let _ = std::fs::remove_dir_all(database_path.parent().unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hysteria_page_renders_users_runtime_and_utc_traffic_aggregates() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let (mut state, database_path) = state_with_database();
        let today = super::utc_date(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let connection = crate::db::connect(&database_path).unwrap();
        connection.execute(
            "INSERT INTO hysteria_user (name,password,status,expires_at) VALUES ('hy2-client','secret-pass','active',NULL)",
            [],
        ).unwrap();
        connection
            .execute(
                "INSERT INTO hy2_traffic_daily (day,name,tx,rx) VALUES (?1,'hy2-client',123,456)",
                [&today],
            )
            .unwrap();
        drop(connection);

        let root = database_path.parent().unwrap().to_path_buf();
        let socket_path = root.join("hysteria-page-agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path;
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            state.config.agent_socket.clone(),
            state.config.agent_timeout,
        ));
        state.presence = Arc::new(crate::presence::Presence::new(
            state.agent.clone(),
            database_path.clone(),
        ));
        let agent = tokio::spawn(async move {
            for _ in 0..7 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = match request["operation"].as_str().unwrap() {
                    "peers" => json!({"peers": []}),
                    "hy2_stats" => json!({
                        "configured": true,
                        "online": {"hy2-client": 1},
                        "traffic": {"hy2-client": {"tx": 4096, "rx": 8192}},
                        "server_started_at": "2026-12-01T10:00:00Z"
                    }),
                    "mt_stats" => json!({"configured": false, "users": []}),
                    "settings" => json!({"endpoint": "vpn.example.org"}),
                    "hysteria" => json!({
                        "port": "443",
                        "pin_sha256": "pin-fixture",
                        "sni": "cdn.example.org",
                        "obfs": {"type": "salamander", "password": "obfs-fixture"},
                        "state": "active",
                        "version": "2.13.0",
                        "service": "hysteria-server"
                    }),
                    "hy2_config" => {
                        json!({"configured": true, "masquerade_proxy_url": "https://example.org/"})
                    }
                    "status" => json!({"available": true, "interface": "awg0"}),
                    operation => panic!("unexpected agent operation: {operation}"),
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-hy2-page"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/hysteria")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("hy2-client"));
        assert!(
            html.contains("secret-pass@vpn.example.org:443"),
            "rendered Hysteria2 page did not contain expected link:\n{html}"
        );
        assert!(html.contains("https:&#x2f;&#x2f;example.org&#x2f;"));
        assert!(html.contains("123 Bytes"));
        assert!(html.contains("456 Bytes"));
        assert!(html.contains("Накопленный трафик"));
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn hysteria_config_post_preserves_agent_payload_and_omits_empty_secrets() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let root = std::env::temp_dir().join(format!(
            "panel-web-hy2-config-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["operation"], "hy2_apply_config");
            assert_eq!(request["config"]["congestion"], "bbr");
            assert_eq!(request["config"]["disable_udp"], false);
            assert_eq!(request["config"]["quic_max_incoming_streams"], 2048);
            assert_eq!(
                request["config"]["masquerade_proxy_url"],
                "https://example.org/"
            );
            assert_eq!(request["config"]["masquerade_rewrite_host"], false);
            assert!(request["config"].get("obfs_password").is_none());
            reader
                .get_mut()
                .write_all(br#"{"error":"fixture rejection"}"#)
                .await
                .unwrap();
        });

        let mut state = state();
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path;
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            state.config.agent_socket.clone(),
            state.config.agent_timeout,
        ));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-fixture"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria/config")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000"
                            .parse::<std::net::SocketAddr>()
                            .unwrap(),
                    ))
                    .body(Body::from(concat!(
                        "congestion=bbr&bbr_profile=standard&bandwidth_up=20mbps&",
                        "bandwidth_down=100mbps&disable_udp=false&udp_idle_timeout=60s&",
                        "speed_test=false&sniff_enabled=false&sniff_timeout=2s&",
                        "obfs_password=&quic_max_idle_timeout=30s&",
                        "quic_max_incoming_streams=2048&",
                        "quic_disable_path_mtu_discovery=false&resolver_type=system&",
                        "resolver_addr=&resolver_timeout=4s&resolver_sni=&",
                        "resolver_insecure=false&masquerade_proxy_url=https%3A%2F%2Fexample.org%2F&",
                        "masquerade_rewrite_host=false&csrf_token=csrf-fixture"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/hysteria");
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn authenticate_source_gate_and_client_address_parsing_match_python_contract() {
        assert!(is_local_auth_source("127.0.0.9".parse().unwrap()));
        assert!(is_local_auth_source("::1".parse().unwrap()));
        assert!(is_local_auth_source("172.16.0.1".parse().unwrap()));
        assert!(is_local_auth_source("172.31.255.254".parse().unwrap()));
        assert!(!is_local_auth_source("172.32.0.1".parse().unwrap()));
        assert!(!is_local_auth_source("192.168.1.1".parse().unwrap()));
        assert!(!is_local_auth_source("198.51.100.1".parse().unwrap()));

        let fallback = "127.0.0.1".parse().unwrap();
        assert_eq!(client_address("203.0.113.9:443", fallback), "203.0.113.9");
        assert_eq!(client_address("[2001:db8::9]:443", fallback), "2001:db8::9");
        assert_eq!(client_address("invalid", fallback), "127.0.0.1");
    }

    #[tokio::test]
    async fn authenticate_rejects_non_local_source_and_returns_false_for_bad_password() {
        let (state, database_path) = state_with_database();
        let connection = crate::db::connect(&database_path).unwrap();
        connection
            .execute(
                "INSERT INTO hysteria_user (name, password, status) VALUES ('hy2-client', 'hy2-password', 'active')",
                [],
            )
            .unwrap();
        drop(connection);
        let invalid_body = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authenticate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("[]"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_body.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let invalid_payload = axum::body::to_bytes(invalid_body.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&invalid_payload).unwrap(),
            json!({"detail":[{
                "type":"dict_type",
                "loc":["body"],
                "msg":"Input should be a valid dictionary",
                "input":[]
            }]})
        );

        let remote = ConnectInfo(
            "198.51.100.22:50000"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        );
        let denied = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authenticate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(remote)
                    .body(Body::from(r#"{"auth":"not-a-password"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let local = ConnectInfo("172.20.0.1:50000".parse::<std::net::SocketAddr>().unwrap());
        let rejected = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authenticate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(local)
                    .body(Body::from(r#"{"auth":"not-a-password"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::OK);
        let body = axum::body::to_bytes(rejected.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"ok": false})
        );

        let accepted = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authenticate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(
                        r#"{"auth":"hy2-password","addr":"203.0.113.9:443"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        let body = axum::body::to_bytes(accepted.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"ok": true, "id": "hy2-client"})
        );
        let connection = crate::db::connect(&database_path).unwrap();
        let last_used: Option<String> = connection
            .query_row(
                "SELECT last_used_at FROM hysteria_user WHERE name='hy2-client'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(last_used.is_some());
        let _ = std::fs::remove_dir_all(database_path.parent().unwrap());
    }

    #[tokio::test]
    async fn settings_page_uses_unix_agent_adapter_and_renders_node_snapshot() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let root = std::env::temp_dir().join(format!(
            "panel-web-settings-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            assert!(request.contains("\"operation\":\"settings\""));
            reader
                .get_mut()
                .write_all(
                    br#"{"interface":"awg0","network":"10.66.0.0/24","gateway":"10.66.0.1","error":null}"#,
                )
                .await
                .unwrap();
        });

        let config = PanelConfig {
            database_path: root.join("panel.sqlite3"),
            session_secret: "s".repeat(32),
            admin_login: "admin".to_owned(),
            admin_password: None,
            agent_socket: socket_path,
            agent_timeout: 3,
            audit_log: String::new(),
        };
        let template_directory =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        let state = AppState::new(config, TemplateEngine::load(&template_directory).unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"test-csrf"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/settings")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("10.66.0.0&#x2f;24"));
        assert!(html.contains("10.66.0.1"), "rendered settings page: {html}");
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hysteria_config_negative_quic_stream_count_reaches_agent_validation() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let root = std::env::temp_dir().join(format!(
            "panel-web-hy2-negative-streams-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["operation"], "hy2_apply_config");
            assert_eq!(request["config"]["quic_max_incoming_streams"], -1);
            reader
                .get_mut()
                .write_all(
                    br#"{"error":"quic_max_incoming_streams must be an integer from 8 to 65535"}"#,
                )
                .await
                .unwrap();
        });

        let mut state = state();
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path;
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            state.config.agent_socket.clone(),
            state.config.agent_timeout,
        ));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-negative-streams"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria/config")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(
                        "quic_max_incoming_streams=-1&csrf_token=csrf-negative-streams",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/hysteria");
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn awg_peer_creation_persists_record_and_config_is_consumed_once() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        const PYTHON_HASH: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";
        let root = std::env::temp_dir().join(format!(
            "panel-web-create-peer-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let database_path = root.join("panel.sqlite3");
        crate::db::initialize(&database_path, "operator", Some(PYTHON_HASH)).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let request: Value = serde_json::from_str(&request).unwrap();
            assert_eq!(request["operation"], "create");
            assert_eq!(request["name"], "peer-one");
            reader
                .get_mut()
                .write_all(
                    br#"{"name":"peer-one","public_key":"public-key-fixture","address":"10.66.0.2","config":"[Interface]\nPrivateKey = client-private-key\n"}"#,
                )
                .await
                .unwrap();
        });
        let config = PanelConfig {
            database_path: database_path.clone(),
            session_secret: "s".repeat(32),
            admin_login: "operator".to_owned(),
            admin_password: None,
            agent_socket: socket_path,
            agent_timeout: 3,
            audit_log: String::new(),
        };
        let template_directory =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        let state = AppState::new(config, TemplateEngine::load(&template_directory).unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-fixture"}), now)
            .unwrap();
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/users")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "name=peer-one&expires_at=&csrf_token=csrf-fixture",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/users/config");
        let session_cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_owned();
        let session = state.sessions.decode(&session_cookie, now).unwrap();
        assert_eq!(session["new_config_name"], "peer-one");
        assert!(
            session["new_config"]
                .as_str()
                .unwrap()
                .contains("client-private-key")
        );
        let connection = crate::db::connect(&database_path).unwrap();
        let stored: (String, String, String) = connection
            .query_row(
                "SELECT name, public_key, address FROM vpn_user WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (
                "peer-one".to_owned(),
                "public-key-fixture".to_owned(),
                "10.66.0.2".to_owned()
            )
        );

        let page = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/users/config")
                    .header(
                        header::COOKIE,
                        format!("awg_panel_session={session_cookie}"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let page_body = axum::body::to_bytes(page.into_body(), 16 * 1024)
            .await
            .unwrap();
        assert!(
            String::from_utf8(page_body.to_vec())
                .unwrap()
                .contains("client-private-key")
        );

        let download = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/users/config/download")
                    .header(
                        header::COOKIE,
                        format!("awg_panel_session={session_cookie}"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(download.status(), StatusCode::OK);
        assert_eq!(
            download.headers()[header::CONTENT_TYPE],
            "application/x-wireguard-profile"
        );
        assert_eq!(
            download.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"peer-one.conf\""
        );
        let download_cookie = download.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let cleared = state.sessions.decode(download_cookie, now).unwrap();
        assert!(cleared.get("new_config").is_none());
        let body = axum::body::to_bytes(download.into_body(), 16 * 1024)
            .await
            .unwrap();
        assert!(
            String::from_utf8(body.to_vec())
                .unwrap()
                .contains("client-private-key")
        );
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn one_time_profile_qr_is_png_and_not_cacheable() {
        let state = state();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(
                &json!({"admin_id":1,"csrf":"csrf","new_config":"[Interface]\nPrivateKey = profile-secret\n"}),
                now,
            )
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/users/config/qr")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(body.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[tokio::test]
    async fn hysteria_user_qr_endpoint_returns_png_without_caching() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let (mut state, database_path) = state_with_database();
        let socket_path = database_path.parent().unwrap().join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let connection = crate::db::connect(&database_path).unwrap();
        connection.execute(
            "INSERT INTO hysteria_user (name,password,status) VALUES ('qr-client','qr-secret','active')",
            [],
        ).unwrap();
        drop(connection);
        Arc::get_mut(&mut state.config).unwrap().agent_socket = socket_path.clone();
        state.agent = Arc::new(crate::agent_client::AgentClient::new(
            socket_path,
            state.config.agent_timeout,
        ));

        let agent = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = match request["operation"].as_str().unwrap() {
                    "settings" => json!({"endpoint":"vpn.example.org"}),
                    "hysteria" => json!({
                        "port":"43522",
                        "pin_sha256":"aabbccddeeff",
                        "sni":"www.example.org",
                        "obfs":{"type":"salamander","password":"obfs-secret"}
                    }),
                    operation => panic!("unexpected agent operation: {operation}"),
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/hysteria/1/qr")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(body.starts_with(b"\x89PNG\r\n\x1a\n"));
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(database_path.parent().unwrap());
    }

    #[tokio::test]
    async fn hysteria_user_creation_generates_compatible_password_and_stores_expiry() {
        const PYTHON_HASH: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";
        let root = std::env::temp_dir().join(format!(
            "panel-web-create-hy2-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let database_path = root.join("panel.sqlite3");
        crate::db::initialize(&database_path, "operator", Some(PYTHON_HASH)).unwrap();
        let config = PanelConfig {
            database_path: database_path.clone(),
            session_secret: "s".repeat(32),
            admin_login: "operator".to_owned(),
            admin_password: None,
            agent_socket: root.join("agent.sock"),
            agent_timeout: 2,
            audit_log: String::new(),
        };
        let template_directory =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        let state = AppState::new(config, TemplateEngine::load(&template_directory).unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-fixture"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "name=hy2-client&password=&expires_at=20270131&csrf_token=csrf-fixture",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/hysteria");
        let connection = crate::db::connect(&database_path).unwrap();
        let (password, status, expires): (String, String, Option<String>) = connection
            .query_row(
                "SELECT password,status,expires_at FROM hysteria_user WHERE name='hy2-client'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(password.len(), 20);
        assert!(password.bytes().all(|byte| {
            b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".contains(&byte)
        }));
        assert_eq!(status, "active");
        assert_eq!(expires.as_deref(), Some("2027-01-31"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn dashboard_loads_presence_and_agent_status_without_marking_clients_offline_on_errors() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        const PYTHON_HASH: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";
        let root = std::env::temp_dir().join(format!(
            "panel-web-dashboard-{}-{}",
            std::process::id(),
            NEXT_TEST_DATABASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let database_path = root.join("panel.sqlite3");
        crate::db::initialize(&database_path, "operator", Some(PYTHON_HASH)).unwrap();
        let socket_path = root.join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let agent = tokio::spawn(async move {
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut request = String::new();
                reader.read_line(&mut request).await.unwrap();
                let request: Value = serde_json::from_str(&request).unwrap();
                let response = match request["operation"].as_str().unwrap() {
                    "peers" => json!({"peers": []}),
                    "hy2_stats" => json!({"configured": false}),
                    "mt_stats" => json!({"configured": false, "users": []}),
                    "status" => {
                        json!({"available": true, "interface":"awg0", "version":"1.0", "port":43522, "peers":0, "managed":0, "disabled":0})
                    }
                    "fail2ban" => json!({"installed":false}),
                    operation => panic!("unexpected host operation: {operation}"),
                };
                reader
                    .get_mut()
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });
        let config = PanelConfig {
            database_path,
            session_secret: "s".repeat(32),
            admin_login: "operator".to_owned(),
            admin_password: None,
            agent_socket: socket_path,
            agent_timeout: 3,
            audit_log: String::new(),
        };
        let template_directory =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        let state = AppState::new(config, TemplateEngine::load(&template_directory).unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-fixture"}), now)
            .unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Состояние сервера"));
        assert!(html.contains("AWG0") || html.contains("awg0"));
        assert!(html.contains("AMNEZIAWG"));
        agent.await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn login_accepts_python_scrypt_hash_and_issues_starlette_session_cookie() {
        let (state, database_path) = state_with_database();
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let set_cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_owned();
        let csrf = {
            let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
                .await
                .unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            html.split("name=\"csrf_token\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .to_owned()
        };
        let cookie_pair = set_cookie.split(';').next().unwrap();
        let form =
            format!("login=operator&password=correct+horse+battery+staple&csrf_token={csrf}");
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie_pair)
                    .extension(ConnectInfo(
                        "198.51.100.22:50000"
                            .parse::<std::net::SocketAddr>()
                            .unwrap(),
                    ))
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/password");
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let session = state.sessions.decode(cookie, now).unwrap();
        assert_eq!(session["admin_id"], 1);
        assert_eq!(session["force_password"], true);

        let password_cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let gated = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::COOKIE, &password_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gated.status(), StatusCode::SEE_OTHER);
        assert_eq!(gated.headers()[header::LOCATION], "/password");
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/password")
                    .header(header::COOKIE, &password_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let password_csrf = {
            let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
                .await
                .unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            html.split("name=\"csrf_token\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .to_owned()
        };
        let password_form = format!(
            "current_password=correct+horse+battery+staple&new_password=a+sufficiently+long+password&csrf_token={password_csrf}"
        );
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/password")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, password_cookie)
                    .extension(ConnectInfo(
                        "198.51.100.22:50000"
                            .parse::<std::net::SocketAddr>()
                            .unwrap(),
                    ))
                    .body(Body::from(password_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/login");
        let db = crate::db::connect(&database_path).unwrap();
        let (password_hash, must_change): (String, i64) = db
            .query_row(
                "SELECT password_hash, must_change FROM administrator WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(must_change, 0);
        assert!(crate::security::verify_password(
            "a sufficiently long password",
            &password_hash
        ));
        let _ = std::fs::remove_dir_all(database_path.parent().unwrap());
    }

    #[tokio::test]
    async fn starlette_refreshes_cookie_for_nonempty_session_reads_and_flash_consumption() {
        let state = state();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let unchanged_cookie = state
            .sessions
            .encode(&json!({"admin_id":1,"csrf":"csrf-session"}), now)
            .unwrap();
        let unchanged = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/password")
                    .header(
                        header::COOKIE,
                        format!("awg_panel_session={unchanged_cookie}"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unchanged.status(), StatusCode::OK);
        let refreshed = unchanged.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let refreshed = state.sessions.decode(refreshed, now).unwrap();
        assert_eq!(refreshed["admin_id"], 1);
        assert_eq!(refreshed["csrf"], "csrf-session");

        let flash_cookie = state
            .sessions
            .encode(
                &json!({"admin_id":1,"csrf":"csrf-session","flash":"one-time message"}),
                now,
            )
            .unwrap();
        let consumed = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/password")
                    .header(header::COOKIE, format!("awg_panel_session={flash_cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(consumed.status(), StatusCode::OK);
        let refreshed = consumed.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let refreshed = state.sessions.decode(refreshed, now).unwrap();
        assert!(refreshed.get("flash").is_none());
    }

    #[tokio::test]
    async fn form_validation_returns_fastapi_json_with_all_missing_fields() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"detail": [
                {"type":"missing","loc":["body","name"],"msg":"Field required","input":null},
                {"type":"missing","loc":["body","csrf_token"],"msg":"Field required","input":null}
            ]})
        );
    }

    #[tokio::test]
    async fn form_without_content_type_is_treated_as_empty_form_like_starlette() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let details = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(details["detail"].as_array().unwrap().len(), 2);
        assert_eq!(details["detail"][0]["loc"], json!(["body", "name"]));
        assert_eq!(details["detail"][1]["loc"], json!(["body", "csrf_token"]));
    }

    #[tokio::test]
    async fn non_urlencoded_content_type_is_not_parsed_as_a_form() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("name=present&csrf_token=present"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let details = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(details["detail"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn invalid_integer_path_and_missing_form_field_are_aggregated_like_fastapi() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria/not-an-id/enable")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"detail": [
                {
                    "type":"int_parsing",
                    "loc":["path","user_id"],
                    "msg":"Input should be a valid integer, unable to parse string as an integer",
                    "input":"not-an-id"
                },
                {"type":"missing","loc":["body","csrf_token"],"msg":"Field required","input":null}
            ]})
        );
    }

    #[tokio::test]
    async fn forced_password_middleware_precedes_form_validation() {
        let state = state();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cookie = state
            .sessions
            .encode(
                &json!({"admin_id":1,"csrf":"csrf-forced","force_password":true}),
                now,
            )
            .unwrap();
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mtproto")
                    .header(header::COOKIE, format!("awg_panel_session={cookie}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/password");
        let refreshed = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        assert_eq!(
            state.sessions.decode(refreshed, now + 1).unwrap()["force_password"],
            true
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expiry_commits_vpn_and_hysteria_status_changes_as_one_transaction() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let (mut state, database_path) = state_with_database();
        let socket_path = database_path.parent().unwrap().join("expiry-agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        state.agent = Arc::new(AgentClient::new(socket_path, 3));
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["operation"], "disable");
            assert_eq!(request["public_key"], "expired-vpn-key");
            reader
                .get_mut()
                .write_all(b"{\"error\":null}\n")
                .await
                .unwrap();
        });
        {
            let connection = crate::db::connect(&database_path).unwrap();
            connection.execute(
                "INSERT INTO vpn_user(name,status,expires_at,public_key,address) VALUES ('expired-vpn','active','2000-01-01','expired-vpn-key','10.66.0.2')",
                [],
            ).unwrap();
            connection.execute(
                "INSERT INTO hysteria_user(name,password,status,expires_at) VALUES ('expired-hy2','expired-secret','active','2000-01-01')",
                [],
            ).unwrap();
            connection.execute_batch(
                "CREATE TRIGGER fail_hy2_expiry BEFORE UPDATE ON hysteria_user BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;",
            ).unwrap();
        }

        expire_users(&state).await;
        agent.await.unwrap();
        let connection = crate::db::connect(&database_path).unwrap();
        let vpn_status: String = connection
            .query_row(
                "SELECT status FROM vpn_user WHERE name='expired-vpn'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let hy2_status: String = connection
            .query_row(
                "SELECT status FROM hysteria_user WHERE name='expired-hy2'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(vpn_status, "active");
        assert_eq!(hy2_status, "active");
        let _ = std::fs::remove_dir_all(database_path.parent().unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expiry_disables_rows_atomically_then_kicks_expired_hysteria_users() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let (mut state, database_path) = state_with_database();
        let socket_path = database_path.parent().unwrap().join("expiry-agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        state.agent = Arc::new(AgentClient::new(socket_path, 3));
        let agent = tokio::spawn(async move {
            for expected in ["disable", "hy2_kick"] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(request["operation"], expected);
                if expected == "disable" {
                    assert_eq!(request["public_key"], "expired-vpn-key");
                } else {
                    assert_eq!(request["names"], json!(["expired-hy2"]));
                }
                reader
                    .get_mut()
                    .write_all(b"{\"error\":null}\n")
                    .await
                    .unwrap();
            }
        });
        {
            let connection = crate::db::connect(&database_path).unwrap();
            connection.execute(
                "INSERT INTO vpn_user(name,status,expires_at,public_key,address) VALUES ('expired-vpn','active','2000-01-01','expired-vpn-key','10.66.0.2')",
                [],
            ).unwrap();
            connection.execute(
                "INSERT INTO hysteria_user(name,password,status,expires_at) VALUES ('expired-hy2','expired-secret','active','2000-01-01')",
                [],
            ).unwrap();
        }

        expire_users(&state).await;
        agent.await.unwrap();
        let connection = crate::db::connect(&database_path).unwrap();
        let vpn_status: String = connection
            .query_row(
                "SELECT status FROM vpn_user WHERE name='expired-vpn'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let hy2_status: String = connection
            .query_row(
                "SELECT status FROM hysteria_user WHERE name='expired-hy2'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(vpn_status, "disabled");
        assert_eq!(hy2_status, "disabled");
        let _ = std::fs::remove_dir_all(database_path.parent().unwrap());
    }

    #[tokio::test]
    async fn form_validation_reports_invalid_integer_and_missing_csrf_in_field_order() {
        let response = router(state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/hysteria/config")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(
                        "127.0.0.1:50000".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from("quic_max_incoming_streams=not-an-int"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"detail": [
                {
                    "type":"int_parsing",
                    "loc":["body","quic_max_incoming_streams"],
                    "msg":"Input should be a valid integer, unable to parse string as an integer",
                    "input":"not-an-int"
                },
                {"type":"missing","loc":["body","csrf_token"],"msg":"Field required","input":null}
            ]})
        );
    }

    #[tokio::test]
    async fn scalar_form_fields_use_the_last_repeated_value_like_starlette() {
        let request = Request::builder()
            .method("POST")
            .uri("/users")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("name=first&name=last&csrf_token=token"))
            .unwrap();
        let FastApiForm(form) = FastApiForm::<CreateUserForm>::from_request(request, &())
            .await
            .unwrap();
        assert_eq!(form.name, "last");
        assert_eq!(form.csrf_token, "token");
    }
}
