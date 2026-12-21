use super::*;
use std::path::PathBuf;

/// A private directory removed after the test.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Self {
        let mut unique = [0; 16];
        getrandom::fill(&mut unique).unwrap();
        let path = std::env::temp_dir().join(format!(
            "daylight-auth-{:032x}",
            u128::from_be_bytes(unique)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const NOW: u64 = 1_800_000_000;

fn subject(n: u8) -> [u8; 32] {
    [n; 32]
}

fn token(n: u8) -> [u8; 32] {
    let mut token = [0xa5; 32];
    token[0] = n;
    token
}

fn count(store: &Store, table: &str) -> i64 {
    store
        .connection
        .lock()
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[tokio::test]
async fn sessions_survive_a_restart_until_they_expire_or_end() {
    let scratch = Scratch::new();
    let path = scratch.path("sessions.sqlite3");
    let store = Store::open(&path).unwrap();
    let first = store.login(subject(1), token(1), NOW).await.unwrap();
    let second = store.login(subject(1), token(2), NOW + 1).await.unwrap();
    let other = store.login(subject(2), token(3), NOW + 2).await.unwrap();
    assert_eq!(first.session.expires_at, NOW + LIFETIME);
    assert!(first.ended.is_empty());
    // One account per subject, and one owner per session.
    assert_eq!(first.session.device.account, second.session.device.account);
    assert_ne!(first.session.device.owner, second.session.device.owner);
    assert_ne!(first.session.device.account, other.session.device.account);
    drop(store);

    let store = Store::open(&path).unwrap();
    let mut loaded = store.load(NOW + 10).unwrap();
    loaded.sort_by_key(|(_, session)| session.device.owner);
    assert_eq!(
        loaded,
        [
            (token(1), first.session),
            (token(2), second.session),
            (token(3), other.session)
        ]
    );
    let owner = first.session.device.owner;
    assert_eq!(store.logout(token(1)).await.unwrap(), Some(owner));
    assert_eq!(store.logout(token(1)).await.unwrap(), None);
    drop(store);

    let store = Store::open(&path).unwrap();
    assert_eq!(store.load(NOW + 10).unwrap().len(), 2);
    // Expired sessions, and accounts left without any, are deleted.
    assert!(store.load(NOW + 2 + LIFETIME).unwrap().is_empty());
    assert_eq!(count(&store, "accounts"), 0);
}

#[tokio::test]
async fn owners_are_never_reused_and_an_account_keeps_its_newest_sessions() {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.path("sessions.sqlite3")).unwrap();
    let first = store.login(subject(1), token(0), NOW).await.unwrap();
    store.logout(token(0)).await.unwrap();
    assert_eq!(count(&store, "accounts"), 0);
    // Signing in again starts a new account and owner, never an old one.
    let again = store.login(subject(1), token(1), NOW).await.unwrap();
    assert!(again.session.device.owner > first.session.device.owner);
    assert!(again.session.device.account > first.session.device.account);

    let mut owners = vec![again.session.device.owner];
    for n in 2..=PER_ACCOUNT as u8 {
        let login = store.login(subject(1), token(n), NOW).await.unwrap();
        assert!(login.ended.is_empty());
        owners.push(login.session.device.owner);
    }
    let elsewhere = store.login(subject(2), token(100), NOW).await.unwrap();
    // A full allowance ends the oldest session for each new one.
    let next = store.login(subject(1), token(200), NOW).await.unwrap();
    assert_eq!(next.ended, [(token(1), owners[0])]);
    let after = store.login(subject(1), token(201), NOW).await.unwrap();
    assert_eq!(after.ended, [(token(2), owners[1])]);
    let sessions = store.load(NOW).unwrap();
    assert_eq!(sessions.len(), PER_ACCOUNT + 1);
    assert!(sessions.contains(&(token(100), elsewhere.session)));

    // Expired sessions make way on the account's next sign-in.
    let lapsed = store.login(subject(3), token(150), NOW).await.unwrap();
    let renewed = store
        .login(subject(3), token(151), NOW + LIFETIME)
        .await
        .unwrap();
    assert_eq!(renewed.ended, [(token(150), lapsed.session.device.owner)]);
}

#[tokio::test]
async fn deleting_an_account_removes_all_its_sessions_and_nothing_else() {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.path("sessions.sqlite3")).unwrap();
    let first = store.login(subject(1), token(1), NOW).await.unwrap();
    let second = store.login(subject(1), token(2), NOW).await.unwrap();
    let other = store.login(subject(2), token(3), NOW).await.unwrap();
    let account = first.session.device.account;
    assert_eq!(store.subject(account).await.unwrap(), Some(subject(1)));

    let mut ended = store.delete(account).await.unwrap();
    ended.sort_by_key(|(_, owner)| *owner);
    assert_eq!(
        ended,
        [
            (token(1), first.session.device.owner),
            (token(2), second.session.device.owner)
        ]
    );
    assert_eq!(store.subject(account).await.unwrap(), None);
    assert_eq!(store.load(NOW).unwrap(), [(token(3), other.session)]);
    assert_eq!(count(&store, "accounts"), 1);
    // Again, or for an account that never was.
    for account in [account, 0, usize::MAX] {
        assert!(store.delete(account).await.unwrap().is_empty());
        assert_eq!(store.subject(account).await.unwrap(), None);
    }

    // The same person starts again on a new account.
    let again = store.login(subject(1), token(4), NOW).await.unwrap();
    assert!(again.session.device.account > other.session.device.account);
}

#[test]
fn a_second_process_cannot_share_the_database() {
    let scratch = Scratch::new();
    let path = scratch.path("sessions.sqlite3");
    let held = Store::open(&path).unwrap();
    assert!(Store::open_waiting(&path, Duration::from_millis(50)).is_err());
    drop(held);
    Store::open(&path).unwrap();
}

#[test]
fn the_database_is_private_and_refuses_what_it_does_not_recognise() {
    let scratch = Scratch::new();
    let path = scratch.path("sessions.sqlite3");
    drop(Store::open(&path).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let connection = Connection::open(&path).unwrap();
    connection.pragma_update(None, "user_version", 2).unwrap();
    drop(connection);
    assert!(Store::open(&path).is_err());

    let other = scratch.path("other");
    fs::write(&other, b"not a database").unwrap();
    assert!(Store::open(&other).is_err());
    assert!(Store::open(&scratch.0).is_err());
    assert!(Store::open(&scratch.path("missing/sessions.sqlite3")).is_err());
}

#[test]
fn the_index_refuses_expired_and_unknown_sessions() {
    let session = Session {
        device: Device {
            account: 1,
            owner: 2,
        },
        expires_at: NOW,
    };
    let sessions = Sessions::new(vec![([1; 32], session)]);
    assert_eq!(sessions.get(&[1; 32], NOW - 1), Some(session));
    assert_eq!(sessions.get(&[1; 32], NOW), None);
    assert_eq!(sessions.get(&[2; 32], 0), None);
    sessions.purge(NOW - 1);
    assert_eq!(sessions.len(), 1);
    sessions.purge(NOW);
    assert_eq!(sessions.len(), 0);
}
