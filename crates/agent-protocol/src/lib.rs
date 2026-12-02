//! JSON wire contract shared by the unprivileged panel and privileged host-agent.
//!
//! This crate deliberately does not execute host commands or implement operations.
//! It establishes a tested serialization boundary before any privileged behavior is
//! moved from the Python agent.

use std::io::{BufRead, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

/// The Python adapter currently reads one request with `recv(4096)`.
pub const MAX_REQUEST_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRequest {
    /// Kept as JSON rather than `String` to preserve the legacy behavior for
    /// missing or non-string operation values (they are reported as unsupported).
    #[serde(default)]
    pub operation: Value,
    #[serde(flatten)]
    pub arguments: Map<String, Value>,
}

impl AgentRequest {
    pub fn operation_name(&self) -> Option<&str> {
        self.operation.as_str()
    }
}

pub type AgentResponse = Map<String, Value>;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("request exceeds {MAX_REQUEST_BYTES} bytes")]
    RequestTooLarge,
    #[error("empty request")]
    EmptyRequest,
    #[error("invalid JSON request: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("socket I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Decode one legacy JSON request, accepting the newline sent by the Python panel.
pub fn decode_request(bytes: &[u8]) -> Result<AgentRequest, ProtocolError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolError::RequestTooLarge);
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(ProtocolError::EmptyRequest);
    }
    Ok(serde_json::from_slice(bytes)?)
}

/// Read a single newline-delimited request without allowing unbounded allocation.
pub fn read_request<R: BufRead>(reader: &mut R) -> Result<AgentRequest, ProtocolError> {
    let mut bytes = Vec::with_capacity(512);
    let mut limited = reader.take((MAX_REQUEST_BYTES + 1) as u64);
    limited.read_until(b'\n', &mut bytes)?;
    decode_request(&bytes)
}

/// Encode the legacy response shape: a JSON object followed by one newline.
pub fn write_response<W: Write>(
    writer: &mut W,
    response: &AgentResponse,
) -> Result<(), ProtocolError> {
    serde_json::to_writer(&mut *writer, response)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

pub fn error_response(message: impl Into<String>) -> AgentResponse {
    let mut response = Map::new();
    response.insert("error".to_owned(), Value::String(message.into()));
    response
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};

    use serde_json::{Map, Value, json};

    use super::{
        AgentRequest, MAX_REQUEST_BYTES, ProtocolError, decode_request, error_response,
        read_request, write_response,
    };

    #[test]
    fn decodes_operation_and_preserves_arbitrary_payload_fields() {
        let request = decode_request(br#"{"operation":"hy2_kick","names":["alpha"]}"#).unwrap();
        assert_eq!(request.operation_name(), Some("hy2_kick"));
        assert_eq!(request.arguments["names"], json!(["alpha"]));
    }

    #[test]
    fn missing_or_non_string_operation_is_not_rewritten() {
        let missing = decode_request(br#"{"name":"client"}"#).unwrap();
        assert_eq!(missing.operation, Value::Null);
        let non_string = decode_request(br#"{"operation":7}"#).unwrap();
        assert_eq!(non_string.operation, json!(7));
        assert_eq!(non_string.operation_name(), None);
    }

    #[test]
    fn accepts_newline_delimited_request() {
        let mut reader = BufReader::new(Cursor::new(b"{\"operation\":\"status\"}\n"));
        let request = read_request(&mut reader).unwrap();
        assert_eq!(request.operation_name(), Some("status"));
    }

    #[test]
    fn rejects_oversized_request() {
        let bytes = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert!(matches!(
            decode_request(&bytes),
            Err(ProtocolError::RequestTooLarge)
        ));
    }

    #[test]
    fn rejects_empty_and_malformed_requests() {
        assert!(matches!(
            decode_request(b" \n"),
            Err(ProtocolError::EmptyRequest)
        ));
        assert!(matches!(
            decode_request(b"{"),
            Err(ProtocolError::InvalidJson(_))
        ));
    }

    #[test]
    fn response_is_json_object_terminated_by_newline() {
        let response = error_response("unsupported operation");
        let mut output = Vec::new();
        write_response(&mut output, &response).unwrap();
        assert_eq!(output.last(), Some(&b'\n'));
        let parsed: Map<String, Value> = serde_json::from_slice(&output).unwrap();
        assert_eq!(parsed["error"], "unsupported operation");
    }

    #[test]
    fn request_type_round_trips() {
        let request = AgentRequest {
            operation: json!("status"),
            arguments: Map::new(),
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(decode_request(&encoded).unwrap(), request);
    }
}
