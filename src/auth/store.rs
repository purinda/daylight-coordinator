//! Accounts and sessions on disk, and the in-memory index the directory
//! checks on every request. The database holds only pseudonymous account
//! keys, owner numbers, token digests and times: never an Apple subject,
//! email address, name or token.
use super::unix_now;
use crate::discovery::{Credentials, Device};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Params, TransactionBehavior, params};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io,
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

/// Seconds a session lasts from sign-in, however often it is used.
pub const LIFETIME: u64 = 30 * 24 * 60 * 60;
/// Sessions kept per account. Signing in beyond this ends the oldest.
pub const PER_ACCOUNT: usize = 64;
/// How long startup waits for another process to release the database.
const LOCK_WAIT: Duration = Duration::from_secs(2);

const SCHEMA_V1: &str = "
    CREATE TABLE accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        subject BLOB NOT NULL UNIQUE CHECK (length(subject) = 32),
        created_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE sessions (
        owner INTEGER PRIMARY KEY AUTOINCREMENT,
        account INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        token BLOB NOT NULL UNIQUE CHECK (length(token) = 32),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX sessions_by_account ON sessions (account, owner);
    CREATE INDEX sessions_by_expiry ON sessions (expires_at);
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub device: Device,
    /// Unix seconds.
    pub expires_at: u64,
}

/// The sessions that can authenticate, keyed by token digest.
#[derive(Default)]
pub struct Sessions {
    index: RwLock<HashMap<[u8; 32], Session>>,
}

impl Sessions {
    pub fn new(rows: Vec<([u8; 32], Session)>) -> Self {
        Self {
            index: RwLock::new(rows.into_iter().collect()),
        }
    }

    /// The session for this token digest, unless it has expired.
    pub fn get(&self, digest: &[u8; 32], now: u64) -> Option<Session> {
        let session = *self.index.read().unwrap().get(digest)?;
        (session.expires_at > now).then_some(session)
    }

    pub fn insert(&self, digest: [u8; 32], session: Session) {
        self.index.write().unwrap().insert(digest, session);
    }

    pub fn remove(&self, digest: &[u8; 32]) {
        self.index.write().unwrap().remove(digest);
    }

    pub fn len(&self) -> usize {
        self.index.read().unwrap().len()
    }

    pub fn purge(&self, now: u64) {
        self.index
            .write()
            .unwrap()
            .retain(|_, session| session.expires_at > now);
    }
}

impl Credentials for Sessions {
    fn device(&self, digest: &[u8; 32]) -> Option<Device> {
        Some(self.get(digest, unix_now())?.device)
    }
}

/// A completed sign-in, and the sessions it ended to stay within
/// [`PER_ACCOUNT`].
pub struct Login {
    pub session: Session,
    pub ended: Ended,
}

/// Sessions that ended, by token digest and owner.
pub type Ended = Vec<([u8; 32], usize)>;

/// The session database. Each call runs on Tokio's blocking pool, one at a
/// time. The process holds an exclusive lock on the file while it runs, so
/// a second coordinator cannot share it and diverge.
#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

fn failure(_: rusqlite::Error) -> io::Error {
    io::Error::other("session database error")
}

fn sql_time(seconds: u64) -> i64 {
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

/// Rows are numbered from 1, so a number SQLite can't hold matches none.
fn sql_id(id: usize) -> i64 {
    i64::try_from(id).unwrap_or(0)
}

impl Store {
    /// Opens the database, creating it readable by this user only, and
    /// applies the schema. Blocking.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_waiting(path, LOCK_WAIT)
    }

    fn open_waiting(path: &Path, wait: Duration) -> io::Result<Self> {
        create_private(path)?;
        if !fs::metadata(path)?.is_file() {
            return Err(io::Error::other(
                "the session database must be a regular file",
            ));
        }
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| io::Error::other("could not open the session database"))?;
        connection.busy_timeout(wait).map_err(failure)?;
        for (pragma, value) in [
            ("foreign_keys", "ON"),
            ("secure_delete", "ON"),
            ("trusted_schema", "OFF"),
            ("locking_mode", "EXCLUSIVE"),
        ] {
            connection
                .pragma_update(None, pragma, value)
                .map_err(failure)?;
        }
        // Takes the exclusive lock, which the locking mode keeps.
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(|_| io::Error::other("the session database is in use or unreadable"))?;
        let version: i64 = transaction
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(failure)?;
        match version {
            0 => {
                transaction.execute_batch(SCHEMA_V1).map_err(failure)?;
                transaction
                    .pragma_update(None, "user_version", 1)
                    .map_err(failure)?;
            }
            1 => {}
            _ => {
                return Err(io::Error::other(
                    "the session database has an unsupported schema version",
                ));
            }
        }
        transaction.commit().map_err(failure)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Deletes expired sessions and returns the rest. Blocking.
    pub fn load(&self, now: u64) -> io::Result<Vec<([u8; 32], Session)>> {
        let mut connection = self.connection.lock().unwrap();
        purge(&mut connection, now).map_err(failure)?;
        let mut statement = connection
            .prepare("SELECT token, owner, account, expires_at FROM sessions")
            .map_err(failure)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(failure)?;
        let mut sessions = Vec::new();
        for row in rows {
            let (token, owner, account, expires_at) = row.map_err(failure)?;
            let corrupt = || io::Error::other("the session database holds an invalid row");
            let digest = token.try_into().map_err(|_| corrupt())?;
            let device = Device {
                account: usize::try_from(account).map_err(|_| corrupt())?,
                owner: usize::try_from(owner).map_err(|_| corrupt())?,
            };
            let expires_at = u64::try_from(expires_at).map_err(|_| corrupt())?;
            sessions.push((digest, Session { device, expires_at }));
        }
        Ok(sessions)
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let connection = self.connection.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = connection
                .lock()
                .map_err(|_| io::Error::other("session database unavailable"))?;
            work(&mut connection).map_err(failure)
        })
        .await
        .map_err(|_| io::Error::other("session database task failed"))?
    }

    /// Starts a session for the account with this pseudonymous key,
    /// creating the account on first sign-in.
    pub async fn login(&self, subject: [u8; 32], token: [u8; 32], now: u64) -> io::Result<Login> {
        self.run(move |connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let at = sql_time(now);
            transaction.execute(
                "INSERT INTO accounts (subject, created_at) VALUES (?1, ?2)
                 ON CONFLICT (subject) DO NOTHING",
                params![&subject[..], at],
            )?;
            let account: i64 = transaction.query_row(
                "SELECT id FROM accounts WHERE subject = ?1",
                [&subject[..]],
                |row| row.get(0),
            )?;
            // Expired sessions, and the oldest beyond the allowance, make way.
            let keep = i64::try_from(PER_ACCOUNT - 1).unwrap_or(i64::MAX);
            let ended = end(
                &transaction,
                "DELETE FROM sessions WHERE account = ?1 AND (expires_at <= ?2 OR owner NOT IN (
                     SELECT owner FROM sessions WHERE account = ?1 AND expires_at > ?2
                     ORDER BY owner DESC LIMIT ?3))
                 RETURNING token, owner",
                params![account, at, keep],
            )?;
            let expires_at = now.saturating_add(LIFETIME);
            transaction.execute(
                "INSERT INTO sessions (account, token, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![account, &token[..], at, sql_time(expires_at)],
            )?;
            let owner = transaction.last_insert_rowid();
            transaction.commit()?;
            let device = Device {
                account: usize::try_from(account).map_err(|_| rusqlite::Error::InvalidQuery)?,
                owner: usize::try_from(owner).map_err(|_| rusqlite::Error::InvalidQuery)?,
            };
            Ok(Login {
                session: Session { device, expires_at },
                ended,
            })
        })
        .await
    }

    /// Ends the session with this token digest, returning its owner if it
    /// existed. An account left without sessions is deleted.
    pub async fn logout(&self, token: [u8; 32]) -> io::Result<Option<usize>> {
        self.run(move |connection| {
            let transaction = connection.transaction()?;
            let ended: Option<(i64, i64)> = transaction
                .query_row(
                    "DELETE FROM sessions WHERE token = ?1 RETURNING owner, account",
                    [&token[..]],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((_, account)) = ended {
                transaction.execute(
                    "DELETE FROM accounts WHERE id = ?1
                     AND NOT EXISTS (SELECT 1 FROM sessions WHERE account = ?1)",
                    [account],
                )?;
            }
            transaction.commit()?;
            Ok(ended.and_then(|(owner, _)| usize::try_from(owner).ok()))
        })
        .await
    }

    /// The pseudonymous key of the account with this number, if it exists.
    pub async fn subject(&self, account: usize) -> io::Result<Option<[u8; 32]>> {
        self.run(move |connection| {
            connection
                .query_row(
                    "SELECT subject FROM accounts WHERE id = ?1",
                    [sql_id(account)],
                    |row| row.get(0),
                )
                .optional()
        })
        .await
    }

    /// Deletes the account and every session on it, returning those.
    pub async fn delete(&self, account: usize) -> io::Result<Ended> {
        self.run(move |connection| {
            let transaction = connection.transaction()?;
            let ended = end(
                &transaction,
                "DELETE FROM sessions WHERE account = ?1 RETURNING token, owner",
                params![sql_id(account)],
            )?;
            transaction.execute("DELETE FROM accounts WHERE id = ?1", [sql_id(account)])?;
            transaction.commit()?;
            Ok(ended)
        })
        .await
    }

    /// Deletes expired sessions and accounts left without any.
    pub async fn purge(&self, now: u64) -> io::Result<()> {
        self.run(move |connection| purge(connection, now)).await
    }
}

/// Runs a statement that deletes sessions, returning each one's token
/// digest and owner.
fn end(connection: &Connection, sql: &str, params: impl Params) -> rusqlite::Result<Ended> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map(params, |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut ended = Vec::new();
    for row in rows {
        let (token, owner) = row?;
        if let (Ok(digest), Ok(owner)) = (token.try_into(), usize::try_from(owner)) {
            ended.push((digest, owner));
        }
    }
    Ok(ended)
}

fn purge(connection: &mut Connection, now: u64) -> rusqlite::Result<()> {
    let transaction = connection.transaction()?;
    transaction.execute(
        "DELETE FROM sessions WHERE expires_at <= ?1",
        [sql_time(now)],
    )?;
    transaction.execute(
        "DELETE FROM accounts
         WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE sessions.account = accounts.id)",
        [],
    )?;
    transaction.commit()
}

/// Creates the file readable and writable by this user only, unless it
/// already exists.
fn create_private(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(io::Error::other("could not create the session database")),
    }
}

#[cfg(test)]
pub(super) mod tests;
