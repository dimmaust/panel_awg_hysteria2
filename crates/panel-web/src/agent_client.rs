use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Map, Value, json};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AgentClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl AgentClient {
    pub fn new(socket_path: impl Into<PathBuf>, timeout_seconds: u64) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: Duration::from_secs(timeout_seconds),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send the same newline-delimited JSON request as the Python AwgAdapter.
    /// Errors are returned in the legacy `{"error": ...}` object shape.
    #[cfg(unix)]
    pub async fn request(&self, operation: &str, arguments: Value) -> Value {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let mut request = match arguments {
            Value::Object(object) => object,
            _ => Map::new(),
        };
        request.insert("operation".to_owned(), Value::String(operation.to_owned()));
        let mut encoded = match serde_json::to_vec(&Value::Object(request)) {
            Ok(encoded) => encoded,
            Err(_) => return json!({"error": "host-side adapter request is invalid"}),
        };
        encoded.push(b'\n');

        let exchange = async {
            let mut stream = UnixStream::connect(&self.socket_path).await?;
            stream.write_all(&encoded).await?;
            let mut response = Vec::new();
            let mut limited = (&mut stream).take((MAX_RESPONSE_BYTES + 1) as u64);
            limited.read_to_end(&mut response).await?;
            if response.len() > MAX_RESPONSE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "host-side adapter response is too large",
                ));
            }
            let value: Value = serde_json::from_slice(&response).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "host-side adapter returned a malformed reply",
                )
            })?;
            if !value.is_object() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "host-side adapter returned a malformed reply",
                ));
            }
            Ok::<Value, std::io::Error>(value)
        };

        match tokio::time::timeout(self.timeout, exchange).await {
            Ok(Ok(value)) => value,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::InvalidData => {
                json!({"error": "host-side adapter returned a malformed reply"})
            }
            Ok(Err(_)) | Err(_) => json!({"error": "host-side adapter is unavailable"}),
        }
    }

    #[cfg(not(unix))]
    pub async fn request(&self, _operation: &str, _arguments: Value) -> Value {
        json!({"error": "host-side adapter is unavailable"})
    }
}

#[cfg(all(test, unix))]
mod tests {
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    use super::AgentClient;

    #[tokio::test]
    async fn sends_legacy_request_and_decodes_agent_response() {
        let path =
            std::env::temp_dir().join(format!("panel-agent-client-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["operation"], "settings");
            assert_eq!(request["include_secrets"], false);
            reader
                .get_mut()
                .write_all(br#"{"interface":"awg0"}"#)
                .await
                .unwrap();
        });
        let client = AgentClient::new(&path, 2);
        let response = client
            .request("settings", json!({"include_secrets": false}))
            .await;
        assert_eq!(response["interface"], "awg0");
        server.await.unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn unavailable_socket_uses_legacy_error_shape() {
        let path =
            std::env::temp_dir().join(format!("panel-agent-missing-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let response = AgentClient::new(path, 1).request("status", json!({})).await;
        assert_eq!(response["error"], "host-side adapter is unavailable");
    }
}
