//! Direct-only rendezvous for Daylight peers.
mod admin;
mod discovery;
mod rendezvous;
mod wire;

use discovery::Discovery;
use rendezvous::Coordinator;
use std::{
    env,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, watch},
    task::JoinSet,
    time::{self, MissedTickBehavior},
};

#[derive(Clone, Copy)]
struct Clock {
    ms: u64,
    unix: u64,
}

impl Clock {
    fn now(start: Instant) -> Self {
        Self {
            ms: start.elapsed().as_millis() as u64,
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }
}

struct Config {
    bind: SocketAddrV4,
    admin: SocketAddrV4,
    discovery: SocketAddrV4,
    accounts: Option<PathBuf>,
}

impl Config {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Self>, &'static str> {
        let (mut bind, mut admin, mut discovery, mut accounts) = (None, None, None, None);
        while let Some(flag) = args.next() {
            let target = match flag.as_str() {
                "--bind" if bind.is_none() => &mut bind,
                "--admin" if admin.is_none() => &mut admin,
                "--discovery" if discovery.is_none() => &mut discovery,
                "--accounts" if accounts.is_none() => {
                    accounts = Some(PathBuf::from(args.next().ok_or("missing accounts path")?));
                    continue;
                }
                "--help" | "-h" => return Ok(None),
                _ => return Err("unknown or duplicate option"),
            };
            let value = args.next().ok_or("missing IPv4:port")?;
            *target = Some(
                value
                    .parse::<SocketAddrV4>()
                    .map_err(|_| "expected IPv4:port")?,
            );
        }
        let local = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let config = Self {
            bind: bind.unwrap_or_else(|| local(47990)),
            admin: admin.unwrap_or_else(|| local(47991)),
            discovery: discovery.unwrap_or_else(|| local(47992)),
            accounts,
        };
        if !config.admin.ip().is_loopback() || !config.discovery.ip().is_loopback() {
            return Err("admin and discovery require loopback IPv4 addresses");
        }
        Ok(Some(config))
    }
}

fn admin_token() -> io::Result<Option<String>> {
    match env::var("DAYLIGHT_ADMIN_TOKEN") {
        Err(env::VarError::NotPresent) => Ok(None),
        Ok(s) if s.is_empty() => Ok(None),
        Ok(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(Some(s)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DAYLIGHT_ADMIN_TOKEN must be 64 hexadecimal characters",
        )),
    }
}

async fn http(
    servers: &mut JoinSet<io::Result<()>>,
    mut done: watch::Receiver<()>,
    address: SocketAddrV4,
    router: axum::Router,
) -> io::Result<SocketAddr> {
    let tcp = TcpListener::bind(address).await?;
    let local = tcp.local_addr()?;
    servers.spawn(async move {
        axum::serve(tcp, router)
            .with_graceful_shutdown(async move {
                let _ = done.changed().await;
            })
            .await
    });
    Ok(local)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let Some(config) = Config::parse(env::args().skip(1))
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?
    else {
        println!(
            "daylight-coordinator [--bind 127.0.0.1:47990] [--admin 127.0.0.1:47991] [--accounts PATH] [--discovery 127.0.0.1:47992]"
        );
        return Ok(());
    };
    let token = admin_token()?;
    let discovery = config
        .accounts
        .as_ref()
        .map(|file| Discovery::load(file, token.as_deref()))
        .transpose()?;
    let udp = UdpSocket::bind(config.bind).await?;
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|_| io::Error::other("could not initialise cookies"))?;
    let mut coordinator = Coordinator::new(&secret);
    let start = Instant::now();
    let (queries, mut inbox) = mpsc::channel(16);
    let (shutdown, _) = watch::channel(());
    let mut servers = JoinSet::new();
    let admin_address = if let Some(token) = token {
        http(
            &mut servers,
            shutdown.subscribe(),
            config.admin,
            admin::router(queries, token),
        )
        .await?
        .to_string()
    } else {
        "disabled".to_owned()
    };
    let discovery_address = if let Some(api) = &discovery {
        Some(
            http(
                &mut servers,
                shutdown.subscribe(),
                config.discovery,
                api.router(),
            )
            .await?,
        )
    } else {
        None
    };
    let mut tick = time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let signal = stop_signal()?;
    tokio::pin!(signal);

    println!("udp={} admin={admin_address}", udp.local_addr()?);
    if let Some(address) = discovery_address {
        println!("discovery={address}");
    }
    io::stdout().flush()?;

    // One byte extra so truncated datagrams cannot masquerade as frames.
    let mut buffer = [0; wire::SIZE + 1];
    loop {
        tokio::select! {
            result = &mut signal => {
                result?;
                break;
            }
            Some(result) = servers.join_next(), if !servers.is_empty() => return result?,
            _ = tick.tick() => {
                coordinator.expire(Clock::now(start));
                if let Some(api) = &discovery { api.expire(); }
            }
            Some(query) = inbox.recv() => {
                let _ = query.send(coordinator.stats(Clock::now(start)));
            }
            received = udp.recv_from(&mut buffer) => {
                match received {
                    Ok((size, SocketAddr::V4(sender))) => {
                        if let Some(response) = coordinator.receive(&buffer[..size], sender, Clock::now(start)) {
                            // A blocked peer cannot interrupt any other match.
                            let _ = udp.try_send_to(&response, sender.into());
                        }
                    }
                    Ok((_, SocketAddr::V6(_))) => {}
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    drop(udp);
    drop(inbox);
    let _ = shutdown.send(());
    let drain = async {
        while let Some(result) = servers.join_next().await {
            result??;
        }
        Ok(())
    };
    time::timeout(Duration::from_secs(2), drain)
        .await
        .unwrap_or(Ok(()))
}

// Install Unix handlers before announcing readiness to process supervisors.
fn stop_signal() -> io::Result<impl Future<Output = io::Result<()>>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        Ok(async move {
            tokio::select! {
                _ = term.recv() => Ok(()),
                _ = interrupt.recv() => Ok(()),
            }
        })
    }
    #[cfg(not(unix))]
    Ok(tokio::signal::ctrl_c())
}
