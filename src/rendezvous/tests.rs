use super::*;
use crate::wire::SIZE;

const HOST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4001);
const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4002);
const NOW: Clock = Clock {
    ms: 1_000,
    unix: 1_800_000_000,
};

/// No attempts in the directory.
const NONE: Activity = Activity {
    requests: 0,
    answered: 0,
};

fn after(seconds: u64) -> Clock {
    Clock {
        ms: NOW.ms + seconds * 1000,
        unix: NOW.unix + seconds,
    }
}

fn probe(role: u8, pair: u8) -> Frame {
    let mut packet = [0; SIZE];
    packet[..4].copy_from_slice(b"DLR1");
    packet[4] = 1;
    packet[5] = role;
    packet[8..24].fill(31);
    packet[24..56].fill(pair);
    packet
}

fn register(
    server: &mut Coordinator,
    source: SocketAddrV4,
    role: u8,
    pair: u8,
    now: Clock,
) -> Frame {
    let mut request = server.receive(&probe(role, pair), source, now).unwrap();
    assert_eq!(request[4], 2);
    assert_eq!(&request[88..92], &source.ip().octets());
    assert_eq!(&request[92..94], &source.port().to_be_bytes());
    assert!(request[94..].iter().all(|b| *b == 0));
    request[4] = 3;
    request[8..24].fill(32);
    request[96..104].copy_from_slice(&now.unix.to_be_bytes());
    request[104..120].fill(role);
    request[120..152].fill(101);
    request[152..].fill(17);
    request
}

#[test]
fn matching_requires_a_registered_opposite_role_in_the_same_pair() {
    let mut server = Coordinator::new(&[11; 32]);
    let host = register(&mut server, HOST, 1, 11, NOW);
    let client = register(&mut server, CLIENT, 2, 12, NOW);
    assert_eq!(server.stats(NONE, NOW).active_registrations, 0);
    let waiting = server.receive(&host, HOST, NOW).unwrap();
    assert_eq!(waiting[4], 5);
    assert_eq!(waiting[5..56], host[5..56]);
    assert!(waiting[56..].iter().all(|b| *b == 0));
    assert_eq!(server.receive(&client, CLIENT, NOW).unwrap()[4], 5);

    let client = register(&mut server, CLIENT, 2, 11, NOW);
    for repeated in 1..=5 {
        let result = server.receive(&client, CLIENT, NOW).unwrap();
        assert_eq!(result[4], 4);
        assert_eq!(result[5..56], client[5..56]);
        assert_eq!(result[56..88], [0; 32]);
        assert_eq!(result[88..], host[88..]);
        let mut poll = host;
        poll[8] = repeated;
        let result = server.receive(&poll, HOST, NOW).unwrap();
        assert_eq!(result[8], repeated);
        assert_eq!(result[88..], client[88..]);
    }
    let stats = server.stats(NONE, NOW);
    assert_eq!(stats.active_registrations, 3);
    assert_eq!(stats.active_pairs, 1);
    assert_eq!(stats.matches_last_hour[59], 1);
    assert_eq!(stats.matches_last_day[23], 1);
    assert_eq!(stats.rejected_packets, 0);

    let mut retry = client;
    retry[104] = 203;
    server.receive(&retry, CLIENT, NOW).unwrap();
    assert_eq!(server.stats(NONE, NOW).matches_last_hour[59], 2);
    server.receive(&client, CLIENT, NOW).unwrap();
    assert_eq!(server.stats(NONE, NOW).matches_last_hour[59], 2);
    assert_eq!(server.stats(NONE, after(60)).matches_last_hour[58], 2);
    assert_eq!(server.stats(NONE, after(3600)).matches_last_day[22], 2);
    assert_eq!(
        server.stats(NONE, after(3600)).matches_last_hour,
        vec![0; 60]
    );
    assert_eq!(
        server.stats(NONE, after(86400)).matches_last_day,
        vec![0; 24]
    );
}

#[test]
fn malformed_and_response_packets_are_silently_dropped() {
    let mut server = Coordinator::new(&[7; 32]);
    let valid = probe(1, 1);
    let mut oversized = valid.to_vec();
    oversized.push(0);
    assert!(server.receive(&oversized, HOST, NOW).is_none());
    assert!(server.receive(&valid[..407], HOST, NOW).is_none());
    for (index, byte) in [
        (0, 0),
        (4, 0),
        (4, 2),
        (4, 4),
        (4, 5),
        (5, 0),
        (5, 3),
        (6, 1),
        (7, 1),
        (56, 1),
        (407, 1),
    ] {
        let mut invalid = valid;
        invalid[index] = byte;
        assert!(server.receive(&invalid, HOST, NOW).is_none());
    }
    for range in [8..24, 24..56] {
        let mut invalid = valid;
        invalid[range].fill(0);
        assert!(server.receive(&invalid, HOST, NOW).is_none());
    }
    assert_eq!(server.stats(NONE, NOW).rejected_packets, 15);
    assert!(server.peers.is_empty());
}

#[test]
fn cookie_binds_ip_port_pair_role_key_and_monotonic_deadline() {
    let mut server = Coordinator::new(&[0; 32]);
    let request = register(&mut server, HOST, 1, 3, NOW);
    let mut other_server = Coordinator::new(&[1; 32]);
    assert!(other_server.receive(&request, HOST, NOW).is_none());
    for other_source in [
        CLIENT,
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), HOST.port()),
    ] {
        let mut rebound = request;
        rebound[88..92].copy_from_slice(&other_source.ip().octets());
        rebound[92..94].copy_from_slice(&other_source.port().to_be_bytes());
        assert!(server.receive(&rebound, other_source, NOW).is_none());
    }
    for index in [5, 24, 55, 63, 64, 87, 88, 93, 94] {
        let mut tampered = request;
        tampered[index] ^= 3;
        assert!(server.receive(&tampered, HOST, NOW).is_none());
    }
    assert!(
        server
            .receive(&request, HOST, Clock { ms: 999, ..NOW })
            .is_none()
    );
    assert!(server.receive(&request, HOST, after(30)).is_none());
    assert!(server.receive(&request, HOST, after(29)).is_some());
    assert_eq!(server.stats(NONE, after(29)).active_registrations, 1);
    // A valid cookie cannot extend an expired signed claim.
    assert_eq!(server.stats(NONE, after(31)).active_registrations, 0);
}

#[test]
fn stale_future_and_empty_claims_cannot_overwrite_a_live_peer() {
    let mut server = Coordinator::new(&[7; 32]);
    let host = register(&mut server, HOST, 1, 4, NOW);
    server.receive(&host, HOST, NOW).unwrap();
    for range in [104..120, 120..152, 152..408] {
        let mut invalid = host;
        invalid[range].fill(0);
        assert!(server.receive(&invalid, HOST, NOW).is_none());
    }
    for unix in [NOW.unix - 31, NOW.unix + 31, NOW.unix - 1, u64::MAX] {
        let mut invalid = host;
        invalid[96..104].copy_from_slice(&unix.to_be_bytes());
        assert!(server.receive(&invalid, HOST, NOW).is_none());
    }
    let client = register(&mut server, CLIENT, 2, 4, NOW);
    assert_eq!(
        server.receive(&client, CLIENT, NOW).unwrap()[88..],
        host[88..]
    );
    server.expire(after(30));
    assert!(server.peers.is_empty());
    assert!(server.recent.is_empty());
    assert_eq!(server.stats(NONE, after(30)).active_pairs, 0);
    assert_eq!(server.stats(NONE, after(30)).matches_last_hour[59], 1);
}

#[test]
fn limiters_recover_and_do_not_allocate_per_incoming_ip() {
    let mut server = Coordinator::new(&[1; 32]);
    let request = probe(1, 3);
    for _ in 0..Limits::PER_IP * 2 {
        assert!(server.receive(&request, HOST, NOW).is_some());
    }
    assert!(server.receive(&request, CLIENT, NOW).is_none());
    assert_eq!(server.stats(NONE, NOW).rejected_packets, 1);
    assert!(server.receive(&request, HOST, after(1)).is_some());
    assert_eq!(server.limits.sources.len(), SOURCE_BUCKETS);
    assert!(server.peers.is_empty());
    let mut global = Budget::new(Limits::GLOBAL);
    for _ in 0..Limits::GLOBAL * 2 {
        assert!(global.allow(0, Limits::GLOBAL));
    }
    assert!(!global.allow(0, Limits::GLOBAL));
    assert!(global.allow(1000, Limits::GLOBAL));
}

#[test]
fn registration_capacity_fails_closed_but_refreshes_existing_slots() {
    let mut server = Coordinator::new(&[1; 32]);
    let request = register(&mut server, HOST, 1, 3, NOW);
    let claim = server
        .cookies
        .parse(&request, HOST, NOW)
        .unwrap()
        .claim
        .unwrap();
    for i in 0..MAX_REGISTRATIONS {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        server.peers.insert((id, 0), Lease { claim, since: 0 });
    }
    assert!(server.receive(&request, HOST, NOW).is_none());
    server.peers.remove(&([0; 32], 0));
    assert!(server.receive(&request, HOST, NOW).is_some());
    assert!(server.receive(&request, HOST, NOW).is_some());
    assert_eq!(server.peers.len(), MAX_REGISTRATIONS);
}

#[test]
fn attempts_through_the_directory_count_like_those_over_udp() {
    let mut server = Coordinator::new(&[7; 32]);
    register_pair(&mut server);
    server.count_matches(3, after(60));
    server.count_matches(0, after(60));
    // Two requests wait there, and a third was answered.
    let directory = Activity {
        requests: 3,
        answered: 1,
    };
    let stats = server.stats(directory, after(60));
    assert_eq!(stats.active_registrations, 4);
    assert_eq!(stats.active_pairs, 1);
    assert_eq!(stats.matches_last_hour[58..], [1, 3]);
    assert_eq!(stats.matches_last_day.iter().sum::<u64>(), 4);
    let stats = server.stats(directory, NOW);
    assert_eq!((stats.active_registrations, stats.active_pairs), (6, 2));
}

fn register_pair(server: &mut Coordinator) {
    for (source, role) in [(HOST, 1), (CLIENT, 2)] {
        let claim = register(server, source, role, 9, NOW);
        server.receive(&claim, source, NOW).unwrap();
    }
}
