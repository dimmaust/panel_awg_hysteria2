use std::io::{BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use agent_protocol::{MAX_REQUEST_BYTES, decode_request, error_response, write_response};
use nix::unistd::{Gid, Uid, chown};

use crate::agent::Agent;
use crate::config::AgentConfig;
use crate::runner::CommandRunner;

pub fn serve<R: CommandRunner>(agent: Agent<R>, config: &AgentConfig) -> std::io::Result<()> {
    if let Some(parent) = config.socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if config.socket_path.exists() {
        std::fs::remove_file(&config.socket_path)?;
    }
    let listener = UnixListener::bind(&config.socket_path)?;
    if config.socket_group >= 0 {
        if let Err(error) = chown(
            &config.socket_path,
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(config.socket_group as u32)),
        ) {
            let _ = std::fs::remove_file(&config.socket_path);
            return Err(std::io::Error::other(format!(
                "failed to set group {} on agent socket {}: {error}",
                config.socket_group,
                config.socket_path.display()
            )));
        }
    }
    if let Err(error) =
        std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o660))
    {
        let _ = std::fs::remove_file(&config.socket_path);
        return Err(error);
    }

    for incoming in listener.incoming() {
        let mut stream = incoming?;
        handle_connection(&agent, &mut stream, config.command_timeout);
    }
    Ok(())
}

fn handle_connection<R: CommandRunner>(agent: &Agent<R>, stream: &mut UnixStream, timeout: u64) {
    let timeout = Duration::from_secs(timeout);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut reader = BufReader::new(stream);
    let mut bytes = Vec::with_capacity(512);
    let read_result = reader
        .by_ref()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_until_newline(&mut bytes);
    let response = match read_result {
        Ok(_) => match decode_request(&bytes) {
            Ok(request) => agent.handle(request),
            Err(_) => error_response("malformed request"),
        },
        Err(_) => error_response("malformed request"),
    };
    let _ = write_response(reader.get_mut(), &response);
}

trait ReadUntilNewline: Read {
    fn read_until_newline(&mut self, output: &mut Vec<u8>) -> std::io::Result<usize> {
        let mut byte = [0_u8; 1];
        while output.len() <= MAX_REQUEST_BYTES {
            match self.read(&mut byte)? {
                0 => break,
                _ => {
                    output.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
            }
        }
        Ok(output.len())
    }
}

impl<T: Read + ?Sized> ReadUntilNewline for T {}
