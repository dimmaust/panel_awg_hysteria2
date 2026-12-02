use std::process::ExitCode;

use host_agent::{Agent, AgentConfig, ProcessRunner};
use serde_json::json;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", json!({ "error": error }));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let config = AgentConfig::load_default().map_err(|error| error.to_string())?;
    let runner = ProcessRunner::new(config.command_timeout);
    let agent = Agent::new(config.clone(), runner);
    if arguments.iter().any(|argument| argument == "--serve") {
        #[cfg(unix)]
        {
            host_agent::server::serve(agent, &config).map_err(|error| error.to_string())?;
            return Ok(());
        }
        #[cfg(not(unix))]
        return Err("the host-agent Unix socket server is only available on Unix".to_owned());
    }
    if arguments.iter().any(|argument| argument == "--migrate") {
        let response = agent.migrate()?;
        println!("{response}");
        return Ok(());
    }
    if arguments.iter().any(|argument| argument == "--apply") {
        let response = agent.apply_all()?;
        println!("{response}");
        return Ok(());
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--backup")
    {
        if arguments.len() != 1 {
            return Err("usage: host-agent --backup".to_owned());
        }
        let report = host_agent::backup::create(&config)?;
        println!("{report}");
        return Ok(());
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--restore")
    {
        if arguments.len() != 2 || arguments[1].starts_with('-') {
            return Err("usage: host-agent --restore <archive.tar.gz.enc>".to_owned());
        }
        let report = host_agent::backup::restore(&config, std::path::Path::new(&arguments[1]))?;
        println!("{report}");
        return Ok(());
    }
    let response =
        agent.handle(agent_protocol::decode_request(br#"{"operation":"status"}"#).unwrap());
    println!("{}", serde_json::Value::Object(response));
    Ok(())
}
