//! Rust web-panel foundation. HTTP routing is intentionally added only after
//! configuration, persistence and password compatibility are covered.

pub mod agent_client;
pub mod audit;
pub mod auth;
pub mod config;
pub mod db;
pub mod presence;
pub mod security;
pub mod server;
pub mod session;
pub mod templates;
