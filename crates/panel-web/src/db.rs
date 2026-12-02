use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS administrator (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    login TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    must_change INTEGER NOT NULL DEFAULT 1 CHECK (must_change IN (0, 1))
);
CREATE TABLE IF NOT EXISTS login_attempt (
    id INTEGER PRIMARY KEY,
    source_ip TEXT NOT NULL,
    attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    successful INTEGER NOT NULL CHECK (successful IN (0, 1))
);
CREATE TABLE IF NOT EXISTS vpn_user (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    public_key TEXT,
    address TEXT
);
CREATE TABLE IF NOT EXISTS hysteria_user (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TEXT
);
CREATE TABLE IF NOT EXISTS hy2_traffic_state (
    name TEXT PRIMARY KEY,
    tx INTEGER NOT NULL DEFAULT 0,
    rx INTEGER NOT NULL DEFAULT 0,
    sampled_at TEXT NOT NULL,
    server_started_at TEXT
);
CREATE TABLE IF NOT EXISTS hy2_traffic_daily (
    day TEXT NOT NULL,
    name TEXT NOT NULL,
    tx INTEGER NOT NULL DEFAULT 0,
    rx INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, name)
);
"#;

const INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS login_attempt_ip_time
    ON login_attempt(source_ip, attempted_at);
CREATE UNIQUE INDEX IF NOT EXISTS vpn_user_public_key
    ON vpn_user(public_key) WHERE public_key IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS hysteria_user_password
    ON hysteria_user(password);
CREATE INDEX IF NOT EXISTS hy2_traffic_daily_name_day
    ON hy2_traffic_daily(name, day);
"#;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("administrator account is missing")]
    MissingAdministrator,
}

pub fn connect(path: &Path) -> Result<Connection, DbError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    if !path.exists() {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let connection = Connection::open(path)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    Ok(connection)
}

pub fn initialize(path: &Path, login: &str, password_hash: Option<&str>) -> Result<(), DbError> {
    let connection = connect(path)?;
    connection.execute_batch(SCHEMA)?;

    let traffic_columns = table_columns(&connection, "hy2_traffic_state")?;
    if !traffic_columns
        .iter()
        .any(|column| column == "server_started_at")
    {
        connection.execute(
            "ALTER TABLE hy2_traffic_state ADD COLUMN server_started_at TEXT",
            [],
        )?;
    }
    let vpn_columns = table_columns(&connection, "vpn_user")?;
    for column in ["public_key", "address"] {
        if !vpn_columns.iter().any(|existing| existing == column) {
            connection.execute(
                &format!("ALTER TABLE vpn_user ADD COLUMN {column} TEXT"),
                [],
            )?;
        }
    }
    let admin_columns = table_columns(&connection, "administrator")?;
    if !admin_columns.iter().any(|column| column == "must_change") {
        connection.execute(
            "ALTER TABLE administrator ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    // Create indexes only after the compatibility ALTER TABLE steps. This also
    // supports older vpn_user tables that predate public_key entirely.
    connection.execute_batch(INDEXES)?;
    let existing = connection
        .query_row("SELECT 1 FROM administrator WHERE id = 1", [], |_| Ok(()))
        .optional()?
        .is_some();
    if existing {
        return Ok(());
    }
    let Some(password_hash) = password_hash else {
        return Err(DbError::MissingAdministrator);
    };
    connection.execute(
        "INSERT INTO administrator (id, login, password_hash, must_change) VALUES (1, ?1, ?2, 1)",
        params![login, password_hash],
    )?;
    Ok(())
}

fn table_columns(connection: &Connection, table: &str) -> Result<Vec<String>, rusqlite::Error> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get(1))?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{connect, initialize};

    fn temp_db(label: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("panel-web-db-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root.join("panel.sqlite3")
    }

    #[test]
    fn fresh_database_matches_python_schema_and_creates_forced_change_admin() {
        let path = temp_db("fresh");
        initialize(&path, "operator", Some("scrypt$fixture")).unwrap();
        let connection = connect(&path).unwrap();
        let row: (String, String, i64) = connection
            .query_row(
                "SELECT login, password_hash, must_change FROM administrator WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(row, ("operator".to_owned(), "scrypt$fixture".to_owned(), 1));
        let tables: i64 = connection
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('administrator','login_attempt','vpn_user','hysteria_user','hy2_traffic_state','hy2_traffic_daily')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 6);
        let indexes: i64 = connection
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('login_attempt_ip_time','vpn_user_public_key','hysteria_user_password','hy2_traffic_daily_name_day')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 4);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn upgrades_pre_migration_schema_without_forcing_existing_admin_to_change_password() {
        let path = temp_db("upgrade");
        let connection = ConnectionFixture::create(&path);
        drop(connection);
        initialize(&path, "ignored", Some("unused")).unwrap();
        let connection = connect(&path).unwrap();
        let admin: (String, i64) = connection
            .query_row(
                "SELECT password_hash, must_change FROM administrator WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(admin, ("existing-hash".to_owned(), 0));
        let columns = super::table_columns(&connection, "vpn_user").unwrap();
        assert!(columns.iter().any(|column| column == "public_key"));
        assert!(columns.iter().any(|column| column == "address"));
        let traffic_columns = super::table_columns(&connection, "hy2_traffic_state").unwrap();
        assert!(
            traffic_columns
                .iter()
                .any(|column| column == "server_started_at")
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn missing_admin_without_initial_password_is_an_error() {
        let path = temp_db("missing-admin");
        assert!(initialize(&path, "operator", None).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    struct ConnectionFixture;

    impl ConnectionFixture {
        fn create(path: &std::path::Path) -> rusqlite::Connection {
            let connection = Connection::open(path).unwrap();
            connection.execute_batch(
                "CREATE TABLE administrator (id INTEGER PRIMARY KEY CHECK (id=1), login TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);\
                 INSERT INTO administrator (id,login,password_hash) VALUES (1,'operator','existing-hash');\
                 CREATE TABLE vpn_user (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, status TEXT NOT NULL, expires_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);\
                 CREATE TABLE hy2_traffic_state (name TEXT PRIMARY KEY, tx INTEGER NOT NULL DEFAULT 0, rx INTEGER NOT NULL DEFAULT 0, sampled_at TEXT NOT NULL);",
            ).unwrap();
            connection
        }
    }

    use rusqlite::Connection;
}
