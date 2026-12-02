use std::path::Path;

use rusqlite::{OptionalExtension, params};
use thiserror::Error;

use crate::db::{self, DbError};
use crate::security::{PasswordError, hash_password, verify_password};

const MAX_FAILED_LOGINS: i64 = 5;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error(transparent)]
    Database(#[from] DbError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Password(#[from] PasswordError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginResult {
    pub authenticated: bool,
    pub force_password_change: bool,
    pub failed_attempts_in_window: i64,
    pub rate_limited: bool,
}

/// Records every login attempt and applies the Python panel's per-source-IP
/// limit: the sixth attempt is blocked while five failures remain in 15 minutes.
pub fn login(
    database_path: &Path,
    login: &str,
    password: &str,
    source_ip: &str,
) -> Result<LoginResult, AuthError> {
    let connection = db::connect(database_path)?;
    let failures: i64 = connection.query_row(
        "SELECT count(*) FROM login_attempt WHERE source_ip=?1 AND successful=0 AND attempted_at > datetime('now', '-15 minutes')",
        [source_ip],
        |row| row.get(0),
    )?;
    let admin: Option<(i64, String, String)> = connection
        .query_row(
            "SELECT id, login, password_hash FROM administrator WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let valid = failures < MAX_FAILED_LOGINS
        && admin
            .as_ref()
            .is_some_and(|(_, stored_login, stored_hash)| {
                login == stored_login && verify_password(password, stored_hash)
            });
    connection.execute(
        "INSERT INTO login_attempt (source_ip, successful) VALUES (?1, ?2)",
        params![source_ip, if valid { 1_i64 } else { 0_i64 }],
    )?;
    let force_password_change = if valid {
        connection.query_row(
            "SELECT must_change FROM administrator WHERE id=1",
            [],
            |row| row.get::<_, i64>(0),
        )? != 0
    } else {
        false
    };
    Ok(LoginResult {
        authenticated: valid,
        force_password_change,
        failed_attempts_in_window: failures + if valid { 0_i64 } else { 1_i64 },
        rate_limited: failures >= MAX_FAILED_LOGINS,
    })
}

/// Returns a user-facing validation message, or `None` after a successful update.
pub fn change_password(
    database_path: &Path,
    current_password: &str,
    new_password: &str,
) -> Result<Option<&'static str>, AuthError> {
    if new_password.chars().count() < 12 {
        return Ok(Some("Новый пароль короче 12 символов."));
    }
    let connection = db::connect(database_path)?;
    let stored_hash: Option<String> = connection
        .query_row(
            "SELECT password_hash FROM administrator WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(stored_hash) = stored_hash else {
        return Ok(Some("Текущий пароль неверен."));
    };
    if !verify_password(current_password, &stored_hash) {
        return Ok(Some("Текущий пароль неверен."));
    }
    if new_password == current_password {
        return Ok(Some(
            "Новый пароль совпадает с текущим — придумайте другой.",
        ));
    }
    let new_hash = hash_password(new_password)?;
    connection.execute(
        "UPDATE administrator SET password_hash=?1, must_change=0 WHERE id=1",
        [new_hash],
    )?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{change_password, login};
    use crate::db::{connect, initialize};
    use crate::security::verify_password;

    const PYTHON_HASH: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";

    fn database(label: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("panel-web-auth-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("panel.sqlite3");
        initialize(&path, "operator", Some(PYTHON_HASH)).unwrap();
        path
    }

    #[test]
    fn login_uses_python_password_hash_and_enforces_five_failures_per_ip() {
        let path = database("login-limit");
        for attempt in 1..=5 {
            let result = login(&path, "operator", "wrong password", "198.51.100.8").unwrap();
            assert!(!result.authenticated);
            assert_eq!(result.failed_attempts_in_window, attempt);
        }
        let blocked = login(
            &path,
            "operator",
            "correct horse battery staple",
            "198.51.100.8",
        )
        .unwrap();
        assert!(!blocked.authenticated);
        assert_eq!(blocked.failed_attempts_in_window, 6);
        assert!(blocked.rate_limited);

        let other_ip = login(
            &path,
            "operator",
            "correct horse battery staple",
            "198.51.100.9",
        )
        .unwrap();
        assert!(other_ip.authenticated);
        assert!(other_ip.force_password_change);
        assert!(!other_ip.rate_limited);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn password_change_matches_python_validation_and_clears_must_change() {
        let path = database("change-password");
        assert_eq!(
            change_password(&path, "wrong", "a sufficiently long password").unwrap(),
            Some("Текущий пароль неверен.")
        );
        assert_eq!(
            change_password(&path, "correct horse battery staple", "short").unwrap(),
            Some("Новый пароль короче 12 символов.")
        );
        assert_eq!(
            change_password(
                &path,
                "correct horse battery staple",
                "correct horse battery staple"
            )
            .unwrap(),
            Some("Новый пароль совпадает с текущим — придумайте другой.")
        );
        assert_eq!(
            change_password(
                &path,
                "correct horse battery staple",
                "a sufficiently long password"
            )
            .unwrap(),
            None
        );
        let connection = connect(&path).unwrap();
        let (hash, must_change): (String, i64) = connection
            .query_row(
                "SELECT password_hash, must_change FROM administrator WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(verify_password("a sufficiently long password", &hash));
        assert_eq!(must_change, 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
