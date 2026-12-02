use std::fs;
use std::path::Path;

use minijinja::value::Serde;
use minijinja::{AutoEscape, Environment, Error as TemplateError, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TemplateLoadError {
    #[error("template I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("template parse error: {0}")]
    Parse(#[from] TemplateError),
}

pub struct TemplateEngine {
    environment: Environment<'static>,
}

impl TemplateEngine {
    pub fn load(directory: &Path) -> Result<Self, TemplateLoadError> {
        let mut environment = Self::environment();
        let mut paths = fs::read_dir(directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "html")
            })
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let source = fs::read_to_string(&path)?;
            environment.add_template_owned(name.to_owned(), source)?;
        }
        Ok(Self { environment })
    }

    /// Load the complete UI from the binary's embedded resources. Production
    /// deployments do not need the source checkout or a runtime template path.
    pub fn embedded() -> Result<Self, TemplateLoadError> {
        let mut environment = Self::environment();
        for (name, source) in [
            (
                "backups.html",
                include_str!("../../../templates/backups.html"),
            ),
            ("base.html", include_str!("../../../templates/base.html")),
            (
                "config.html",
                include_str!("../../../templates/config.html"),
            ),
            (
                "dashboard.html",
                include_str!("../../../templates/dashboard.html"),
            ),
            (
                "hysteria.html",
                include_str!("../../../templates/hysteria.html"),
            ),
            (
                "hysteria_settings.html",
                include_str!("../../../templates/hysteria_settings.html"),
            ),
            (
                "hysteria_streams.html",
                include_str!("../../../templates/hysteria_streams.html"),
            ),
            (
                "layout.html",
                include_str!("../../../templates/layout.html"),
            ),
            ("login.html", include_str!("../../../templates/login.html")),
            (
                "mtproto.html",
                include_str!("../../../templates/mtproto.html"),
            ),
            (
                "password.html",
                include_str!("../../../templates/password.html"),
            ),
            (
                "services.html",
                include_str!("../../../templates/services.html"),
            ),
            (
                "settings.html",
                include_str!("../../../templates/settings.html"),
            ),
            ("users.html", include_str!("../../../templates/users.html")),
        ] {
            environment.add_template(name, source)?;
        }
        Ok(Self { environment })
    }

    fn environment() -> Environment<'static> {
        let mut environment = Environment::new();
        environment.set_auto_escape_callback(|name| {
            if name.ends_with(".html") {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        });
        environment.add_filter("filesizeformat", |value: u64, binary: bool| {
            let base = if binary { 1024_f64 } else { 1000_f64 };
            let units = if binary {
                ["Bytes", "KiB", "MiB", "GiB", "TiB", "PiB"]
            } else {
                ["Bytes", "kB", "MB", "GB", "TB", "PB"]
            };
            let mut size = value as f64;
            let mut index = 0;
            while size >= base && index < units.len() - 1 {
                size /= base;
                index += 1;
            }
            if index == 0 {
                format!("{} {}", value, units[index])
            } else {
                format!("{size:.1} {}", units[index])
            }
        });
        environment.add_filter("items", |value: Value| -> Vec<(String, String)> {
            value
                .try_iter()
                .ok()
                .map(|keys| {
                    keys.filter_map(|key| {
                        let item = value.get_item(&key).ok()?;
                        Some((key.as_str()?.to_owned(), item.to_string()))
                    })
                    .collect()
                })
                .unwrap_or_default()
        });
        environment
    }

    pub fn render<T: serde::Serialize>(
        &self,
        name: &str,
        context: T,
    ) -> Result<String, TemplateError> {
        self.environment
            .get_template(name)?
            .render(Value::from(Serde(context)))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::TemplateEngine;

    fn templates() -> TemplateEngine {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        TemplateEngine::load(&directory).unwrap()
    }

    #[test]
    fn loads_all_existing_html_templates() {
        let engine = templates();
        let rendered = engine
            .render("login.html", json!({"csrf":"token-123","error":null}))
            .unwrap();
        assert!(rendered.contains("name=\"csrf_token\" value=\"token-123\""));
        assert!(rendered.contains("/static/styles.css"));
    }

    #[test]
    fn embedded_bundle_renders_without_a_runtime_template_directory() {
        let engine = TemplateEngine::embedded().unwrap();
        let rendered = engine
            .render("login.html", json!({"csrf":"embedded-token","error":null}))
            .unwrap();
        assert!(rendered.contains("name=\"csrf_token\" value=\"embedded-token\""));
        let mtproto = engine
            .render(
                "mtproto.html",
                json!({
                    "csrf":"embedded-token","section":"mtproto",
                    "back":{"href":"/","label":"home"},"interface":null,
                    "host_status":"ХОСТ: агент отвечает","mt":{"users":[],"censorship":{}},
                    "users":[],"live":{"errors":{},"poll_seconds":30},"error":null
                }),
            )
            .unwrap();
        assert!(mtproto.contains("MTProto"));
    }

    #[test]
    fn autoescapes_untrusted_template_values() {
        let engine = templates();
        let rendered = engine
            .render(
                "login.html",
                json!({"csrf":"<script>alert(1)</script>","error":null}),
            )
            .unwrap();
        assert!(rendered.contains("&lt;script&gt;alert(1)&lt;&#x2f;script&gt;"));
        assert!(!rendered.contains("<script>alert(1)</script>"));
    }

    #[test]
    fn renders_read_only_pages_with_python_route_context_shapes() {
        let engine = templates();
        let common = json!({
            "csrf": "csrf-fixture",
            "section": "services",
            "back": {"href": "/", "label": "← На главную"},
            "interface": "awg0",
            "error": null
        });
        let services = engine
            .render(
                "services.html",
                json!({
                    "csrf": common["csrf"],
                    "section": "services",
                    "back": common["back"],
                    "interface": "awg0",
                    "awg": {"available":true,"version":"1.0","summary":"1.0","interface":"awg0","port":43522,"peers":3},
                    "mt": {"configured":false,"error":null},
                    "fail2ban": {"installed":true,"running":true,"jails":[{"name":"sshd","failed":2,"banned":1,"total":4,"banned_ips":["203.0.113.5"]}]},
                    "error": null
                }),
            )
            .unwrap();
        assert!(services.contains("203.0.113.5"));
        assert!(services.contains("/fail2ban"));

        let backups = engine
            .render(
                "backups.html",
                json!({
                    "csrf": common["csrf"], "section":"backups", "back":common["back"],
                    "interface":null, "host_status":"ХОСТ: агент отвечает", "error":null,
                    "backups":{"count":1,"retention":7,"key_present":true,"source_present":true,
                        "archives":[{"created":"2026-12-01 10:00","name":"panel.tar.gz.enc","size":2048}],
                        "directory":"/var/backups/awg-panel","exists":true,"source_db":"/var/lib/awg-panel/panel.sqlite3"}
                }),
            )
            .unwrap();
        assert!(backups.contains("panel.tar.gz.enc"));
        assert!(backups.contains("2.0 KiB"));

        let streams = engine
            .render(
                "hysteria_streams.html",
                json!({
                    "csrf": common["csrf"], "section":"hysteria", "back":common["back"],
                    "interface":null, "host_status":"ХОСТ: Hysteria2", "error":null,
                    "selected_user":"hy2-user", "snapshot":{"error":null},
                    "streams":[{"auth":"hy2-user","state":"active","req_addr":"example.org:443",
                        "hooked_req_addr":"example.org","tx":1024,"rx":2048,"last_active_at":"now"}]
                }),
            )
            .unwrap();
        assert!(streams.contains("hy2-user"));
        assert!(streams.contains("1.0 KiB"));
    }
}
