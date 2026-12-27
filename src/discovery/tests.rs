use super::*;

const OWNER: Device = Device {
    account: 1,
    owner: 1,
};
const PEER: Device = Device {
    account: 1,
    owner: 2,
};
const OTHER: Device = Device {
    account: 2,
    owner: 3,
};

#[test]
fn account_file_rejects_unknown_or_reused_credentials() {
    let key = "a".repeat(64);
    let row = serde_json::json!({"token": key, "account": "alice"});
    let encoded = serde_json::to_vec(&[&row]).unwrap();
    assert!(Discovery::parse(&encoded, Some(&key)).is_none());
    assert!(Discovery::parse(&encoded, Some(&key.to_uppercase())).is_none());
    assert!(Discovery::parse(&encoded, None).is_some());
    for invalid in [
        serde_json::json!([]),
        serde_json::json!([row, row]),
        serde_json::json!([row,{"token":key,"account":"bob"}]),
        serde_json::json!([{"token":key,"account":""}]),
        serde_json::json!([{"token":key,"account":"bad account"}]),
        serde_json::json!([{"token":key,"account":"alice","owner":true}]),
        serde_json::json!([{"token":key.to_uppercase(),"account":"alice"}]),
        serde_json::json!([{"token":"short","account":"alice"}]),
    ] {
        assert!(Discovery::parse(&serde_json::to_vec(&invalid).unwrap(), None).is_none());
    }
    let too_many = serde_json::to_vec(&vec![&row; MAX_DEVICES + 1]).unwrap();
    assert!(Discovery::parse(&too_many, None).is_none());
    assert!(Discovery::parse(&vec![0; MAX_FILE + 1], None).is_none());
}

#[test]
fn expiry_refresh_and_unpublishing_are_scoped_to_a_single_account() {
    let mut directory = Directory::default();
    let now = Instant::now();
    let id = Uuid::from_u128(1);
    directory.publish(OWNER, id, "My Mac".into(), now).unwrap();
    assert!(directory.list(OTHER, now).hosts.is_empty());
    directory
        .publish(OTHER, id, "Other Mac".into(), now)
        .unwrap();
    let later = now + Duration::from_secs(29);
    assert_eq!(
        directory.publish(PEER, id, "Another".into(), later),
        Err(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        directory.remove(PEER, id, later),
        Err(StatusCode::FORBIDDEN)
    );
    assert_eq!(directory.list(PEER, later).hosts[0].name, "My Mac");
    directory
        .publish(OWNER, id, "New name".into(), later)
        .unwrap();
    assert!(directory.list(OTHER, now + LEASE).hosts.is_empty());
    assert_eq!(directory.list(PEER, now + LEASE).hosts[0].name, "New name");
    assert!(directory.list(OWNER, later + LEASE).hosts.is_empty());
    directory
        .publish(PEER, id, "After expiry".into(), later + LEASE)
        .unwrap();
    assert_eq!(
        directory.remove(OWNER, id, later + LEASE),
        Err(StatusCode::FORBIDDEN)
    );
}

#[test]
fn host_limits_do_not_prevent_existing_devices_refreshing_or_removing() {
    let mut directory = Directory::default();
    let now = Instant::now();
    for n in 1..=PER_ACCOUNT as u128 {
        directory
            .publish(OWNER, Uuid::from_u128(n), "Mac".into(), now)
            .unwrap();
    }
    let full = Uuid::from_u128(PER_ACCOUNT as u128 + 1);
    assert_eq!(
        directory.publish(PEER, full, "Limit".into(), now),
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
    directory.publish(OTHER, full, "Other".into(), now).unwrap();
    directory
        .publish(OWNER, Uuid::from_u128(1), "Updated".into(), now)
        .unwrap();
    directory.remove(OWNER, Uuid::from_u128(2), now).unwrap();
    directory
        .publish(PEER, full, "Restored".into(), now)
        .unwrap();
    assert_eq!(directory.list(PEER, now).hosts.len(), PER_ACCOUNT);
    directory.expire(now + LEASE);
    assert!(directory.listings.is_empty());
}

fn payload(byte: u8) -> Box<[u8]> {
    vec![byte; 64].into()
}

fn batch(collected: Result<Collected, Refusal>) -> Batch {
    match collected.unwrap() {
        Collected::Batch(batch) => batch,
        Collected::Wait(_) => panic!("expected a batch"),
    }
}

fn waiter(collected: Result<Collected, Refusal>) -> oneshot::Receiver<Wake> {
    match collected.unwrap() {
        Collected::Wait(waiter) => waiter,
        Collected::Batch(_) => panic!("expected a wait"),
    }
}

fn delivered(batch: &Batch) -> Vec<&str> {
    batch.requests.iter().map(|r| r.id.as_str()).collect()
}

#[test]
fn requests_stay_on_their_account_and_only_the_publisher_collects_them() {
    let mut directory = Directory::default();
    let now = Instant::now();
    let host = Uuid::from_u128(1);
    directory
        .publish(OWNER, host, "Studio".into(), now)
        .unwrap();
    let id = Uuid::from_u128(10);
    let missing = Err(Refusal::from(StatusCode::NOT_FOUND));
    assert_eq!(
        directory.submit(OTHER, host, payload(1), id, now, "unknown"),
        missing
    );
    let unlisted = Uuid::from_u128(2);
    assert_eq!(
        directory.submit(PEER, unlisted, payload(1), id, now, "unknown"),
        missing
    );
    let receipt = directory
        .submit(PEER, host, payload(1), id, now, "unknown")
        .unwrap();
    assert_eq!(receipt.id, id.to_string());
    assert_eq!(receipt.expires_in, 30);

    for (caller, listing, status) in [
        (OTHER, host, StatusCode::NOT_FOUND),
        (PEER, host, StatusCode::FORBIDDEN),
        (OWNER, unlisted, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            directory.collect(caller, listing, None, now, true).err(),
            Some(status.into())
        );
    }
    let collected = batch(directory.collect(OWNER, host, None, now, true));
    assert_eq!(delivered(&collected), [id.to_string()]);

    // Neither another account nor the publisher can withdraw the sender's request.
    directory.cancel(OTHER, host, id, now);
    directory.cancel(OWNER, host, id, now);
    assert_eq!(
        batch(directory.collect(OWNER, host, None, now, true)),
        collected
    );
    // Once the sender withdraws it, a poll has nothing to return and waits.
    directory.cancel(PEER, host, id, now);
    waiter(directory.collect(OWNER, host, None, now, true));
}

#[test]
fn a_refresh_keeps_a_leases_requests_and_a_new_lease_starts_empty() {
    let mut directory = Directory::default();
    let now = Instant::now();
    let host = Uuid::from_u128(1);
    directory
        .publish(OWNER, host, "Studio".into(), now)
        .unwrap();
    let first = Uuid::from_u128(10);
    directory
        .submit(PEER, host, payload(1), first, now, "unknown")
        .unwrap();
    let later = now + Duration::from_secs(20);
    directory
        .publish(OWNER, host, "Studio Office".into(), later)
        .unwrap();
    let old = batch(directory.collect(OWNER, host, None, later, false));
    assert_eq!(delivered(&old), [first.to_string()]);

    // Stopping hosting drops queued requests and ends a waiting poll.
    let mut poll = waiter(directory.collect(
        OWNER,
        host,
        Some(Cursor::parse(&old.cursor).unwrap()),
        later,
        true,
    ));
    directory.remove(OWNER, host, later).unwrap();
    assert!(matches!(
        poll.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    directory
        .publish(OWNER, host, "Studio".into(), later)
        .unwrap();
    assert!(
        batch(directory.collect(OWNER, host, None, later, false))
            .requests
            .is_empty()
    );

    // The same payload in a new lease is a new request, and a cursor
    // from the earlier lease acknowledges nothing here.
    let second = Uuid::from_u128(11);
    let receipt = directory
        .submit(PEER, host, payload(1), second, later, "unknown")
        .unwrap();
    assert_eq!(receipt.id, second.to_string());
    let fresh = batch(directory.collect(
        OWNER,
        host,
        Some(Cursor::parse(&old.cursor).unwrap()),
        later,
        true,
    ));
    assert_eq!(delivered(&fresh), [second.to_string()]);
    assert_ne!(fresh.cursor[..16], old.cursor[..16]);

    // Another device that takes over an expired ID sees none of it.
    let expired = later + LEASE;
    directory
        .publish(PEER, host, "MacBook".into(), expired)
        .unwrap();
    assert!(
        batch(directory.collect(PEER, host, None, expired, false))
            .requests
            .is_empty()
    );
}

#[test]
fn a_waiting_poll_hears_of_arrivals_and_retries_skip_every_limit() {
    let mut directory = Directory::default();
    let now = Instant::now();
    let host = Uuid::from_u128(1);
    directory
        .publish(OWNER, host, "Studio".into(), now)
        .unwrap();
    let mut poll = waiter(directory.collect(OWNER, host, None, now, true));
    let first = Uuid::from_u128(100);
    directory
        .submit(PEER, host, payload(0), first, now, "unknown")
        .unwrap();
    assert_eq!(poll.try_recv(), Ok(Wake::Arrived));
    // Something pending is returned at once, without waiting.
    assert_eq!(
        batch(directory.collect(OWNER, host, None, now, true))
            .requests
            .len(),
        1
    );

    for n in 1..8 {
        directory
            .submit(
                PEER,
                host,
                payload(n),
                Uuid::from_u128(100 + u128::from(n)),
                now,
                "unknown",
            )
            .unwrap();
    }
    let later = now + Duration::from_secs(5);
    assert_eq!(
        directory.submit(
            PEER,
            host,
            payload(9),
            Uuid::from_u128(200),
            later,
            "unknown"
        ),
        Err(Refusal::busy(Duration::from_secs(25)))
    );
    let retried = directory
        .submit(
            PEER,
            host,
            payload(0),
            Uuid::from_u128(201),
            later,
            "unknown",
        )
        .unwrap();
    assert_eq!(retried.id, first.to_string());
    assert_eq!(retried.expires_in, 25);
}

#[test]
fn revoking_a_device_withdraws_its_listings_and_requests_and_refuses_new_ones() {
    let mut directory = Directory::default();
    let now = Instant::now();
    let (own, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
    directory.publish(OWNER, own, "Studio".into(), now).unwrap();
    directory
        .publish(PEER, other, "MacBook".into(), now)
        .unwrap();
    directory
        .publish(OTHER, own, "Elsewhere".into(), now)
        .unwrap();
    // The owner sent a request to its peer's listing, and the peer to the
    // owner's. A poll waits on the owner's listing.
    let sent = Uuid::from_u128(10);
    directory
        .submit(OWNER, other, payload(1), sent, now, "unknown")
        .unwrap();
    let received = Uuid::from_u128(11);
    directory
        .submit(PEER, own, payload(2), received, now, "unknown")
        .unwrap();
    let kept = Uuid::from_u128(12);
    let third = Device {
        account: 1,
        owner: 4,
    };
    directory
        .submit(third, other, payload(3), kept, now, "unknown")
        .unwrap();
    let batch_before = batch(directory.collect(OWNER, own, None, now, false));
    assert_eq!(delivered(&batch_before), [received.to_string()]);
    let mut poll = waiter(directory.collect(
        OWNER,
        own,
        Some(Cursor::parse(&batch_before.cursor).unwrap()),
        now,
        true,
    ));

    directory.revoke(OWNER.owner, now);
    // Its listing, the requests queued for it and its waiting poll are gone.
    assert!(matches!(
        poll.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    let hosts = directory.list(PEER, now).hosts;
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].id, other.to_string());
    // Its request to the peer is never delivered; other senders' stay.
    let remaining = batch(directory.collect(PEER, other, None, now, false));
    assert_eq!(delivered(&remaining), [kept.to_string()]);
    // Another account is untouched.
    assert_eq!(directory.list(OTHER, now).hosts[0].name, "Elsewhere");

    // A request that authenticated just before revocation changes nothing.
    let unauthorized = Err(StatusCode::UNAUTHORIZED);
    assert_eq!(
        directory.publish(OWNER, own, "Studio".into(), now),
        unauthorized
    );
    assert_eq!(
        directory.submit(
            OWNER,
            other,
            payload(4),
            Uuid::from_u128(13),
            now,
            "unknown"
        ),
        Err(Refusal::from(StatusCode::UNAUTHORIZED))
    );
    assert_eq!(directory.list(PEER, now).hosts.len(), 1);
    // The refusal is bounded in time. Owner numbers are never reused.
    directory.expire(now + REVOKED);
    assert!(directory.revoked.is_empty());
}

#[test]
fn process_limits_bound_held_requests_and_waiting_polls() {
    let mut directory = Directory::default();
    let now = Instant::now();
    let device = |n: usize| Device {
        account: n / PER_ACCOUNT,
        owner: n,
    };
    let host = |n: usize| Uuid::from_u128(n as u128 + 1);
    for n in 0..=MAX_WAITING {
        directory
            .publish(device(n), host(n), "Mac".into(), now)
            .unwrap();
    }
    let mut polls: Vec<_> = (0..MAX_WAITING)
        .map(|n| waiter(directory.collect(device(n), host(n), None, now, true)))
        .collect();
    let last = MAX_WAITING;
    assert_eq!(
        directory
            .collect(device(last), host(last), None, now, true)
            .err(),
        Some(Refusal::busy(WAITING_RETRY))
    );
    // Polls that do not wait need no place, and a newer poll for a listing
    // takes its predecessor's place.
    batch(directory.collect(device(last), host(last), None, now, false));
    let replacement = waiter(directory.collect(device(0), host(0), None, now, true));
    assert_eq!(polls[0].try_recv(), Ok(Wake::Replaced));
    // A poll that ends frees its place.
    drop(replacement);
    let _waiting = waiter(directory.collect(device(last), host(last), None, now, true));

    // Take every place for requests but one, all on another listing.
    let crowded = directory
        .listings
        .get_mut(&(device(0).account, host(0)))
        .unwrap();
    for n in 1..MAX_REQUESTS as u128 {
        crowded
            .inbox
            .push(Uuid::from_u128(10_000 + n), 0, payload(1), now);
    }
    let sender = Device {
        account: device(last).account,
        owner: 5000,
    };
    let request = |n: u128| Uuid::from_u128(50_000 + n);
    let accepted = directory
        .submit(sender, host(last), payload(1), request(1), now, "unknown")
        .unwrap();
    // A fixed hint, whoever holds the places.
    assert_eq!(
        directory.submit(sender, host(last), payload(2), request(2), now, "unknown"),
        Err(Refusal::busy(inbox::LIFETIME))
    );
    assert_eq!(
        directory.submit(sender, host(last), payload(1), request(3), now, "unknown"),
        Ok(accepted)
    );
}

fn heard(heard: Result<Heard, Refusal>) -> Option<String> {
    match heard.unwrap() {
        Heard::Answer(reply) => Some(reply.answer),
        Heard::Nothing => None,
        Heard::Wait(_) => panic!("expected an answer or nothing"),
    }
}

/// A directory where OWNER published host 1 and collected PEER's request 7.
fn asked(now: Instant) -> (Directory, Uuid, Uuid) {
    let (host, request) = (Uuid::from_u128(1), Uuid::from_u128(7));
    let mut directory = Directory::default();
    directory.publish(OWNER, host, "Mac".into(), now).unwrap();
    directory
        .submit(PEER, host, payload(1), request, now, "unknown")
        .unwrap();
    batch(directory.collect(OWNER, host, None, now, false));
    (directory, host, request)
}

#[test]
fn only_the_publisher_answers_and_only_the_sender_hears() {
    let now = Instant::now();
    let (mut directory, host, request) = asked(now);
    for (caller, status) in [
        (PEER, StatusCode::FORBIDDEN),
        (OTHER, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            directory.answer(caller, host, request, payload(9), now),
            Err(status)
        );
    }
    assert_eq!(heard(directory.hear(PEER, host, request, now, false)), None);
    let Heard::Wait(mut poll) = directory.hear(PEER, host, request, now, true).unwrap() else {
        panic!("expected to wait");
    };
    let answered = |directory: &mut Directory, byte| {
        directory.answer(OWNER, host, request, payload(byte), now)
    };
    assert_eq!(answered(&mut directory, 9), Ok(()));
    assert_eq!(poll.try_recv(), Ok(Wake::Arrived));
    assert_eq!(answered(&mut directory, 9), Ok(()));
    assert_eq!(answered(&mut directory, 8), Err(StatusCode::CONFLICT));
    assert_eq!(directory.answered, 1);

    let expected = Some(STANDARD.encode(payload(9)));
    assert_eq!(
        heard(directory.hear(PEER, host, request, now, true)),
        expected
    );
    // The publisher, and a device on another account, learn nothing.
    for caller in [OWNER, OTHER] {
        let refused = directory.hear(caller, host, request, now, true).err();
        assert_eq!(refused, Some(StatusCode::NOT_FOUND.into()));
    }
    let activity = directory.activity();
    assert_eq!((activity.requests, activity.answered), (1, 1));
}

#[test]
fn a_poll_for_an_answer_ends_with_its_request() {
    let now = Instant::now();
    let ended = |end: fn(&mut Directory, Uuid, Uuid, Instant)| {
        let (mut directory, host, request) = asked(now);
        let Heard::Wait(mut poll) = directory.hear(PEER, host, request, now, true).unwrap() else {
            panic!("expected to wait");
        };
        end(&mut directory, host, request, now);
        assert_eq!(
            poll.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        let later = directory.hear(PEER, host, request, now, true).err();
        assert_eq!(later, Some(StatusCode::NOT_FOUND.into()));
    };
    ended(|directory, host, request, now| directory.cancel(PEER, host, request, now));
    ended(|directory, host, _, now| directory.remove(OWNER, host, now).unwrap());
    ended(|directory, _, _, now| directory.expire(now + LEASE));
    ended(|directory, _, _, now| directory.revoke(OWNER.owner, now));
    ended(|directory, _, _, now| directory.revoke(PEER.owner, now));
}

#[test]
fn a_revoked_publisher_cannot_answer() {
    let now = Instant::now();
    let (mut directory, host, request) = asked(now);
    directory.revoke(OWNER.owner, now);
    assert_eq!(
        directory.answer(OWNER, host, request, payload(9), now),
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[test]
fn polls_for_answers_are_limited_apart_from_polls_for_requests() {
    let now = Instant::now();
    let host = Uuid::from_u128(1);
    let mut directory = Directory::default();
    let mut polls = Vec::new();
    let mut next = 0;
    let mut hear = |directory: &mut Directory, account: usize, owner: usize| {
        next += 1;
        let (caller, id) = (Device { account, owner }, Uuid::from_u128(100 + next));
        let sent = next.to_be_bytes().into();
        directory
            .submit(caller, host, sent, id, now, "unknown")
            .unwrap();
        (id, directory.hear(caller, host, id, now, true))
    };
    let publisher = |account| Device {
        account,
        owner: 10_000 + account,
    };
    for account in 0..MAX_LISTENING / 16 {
        let mac = publisher(account);
        directory.publish(mac, host, "Mac".into(), now).unwrap();
        for owner in 0..4 {
            for _ in 0..LISTENING_PER_DEVICE {
                let (id, heard) = hear(&mut directory, account, 4 * account + owner);
                let Ok(Heard::Wait(poll)) = heard else {
                    panic!("expected to wait");
                };
                polls.push((account, 4 * account + owner, id, poll));
            }
        }
    }
    assert_eq!(polls.len(), MAX_LISTENING);
    let busy = Some(Refusal::busy(WAITING_RETRY));
    directory
        .publish(publisher(900), host, "Mac".into(), now)
        .unwrap();
    assert_eq!(hear(&mut directory, 900, 900).1.err(), busy);
    // A newer poll for the same answer takes the older one's place.
    let (account, owner, id, _) = polls.pop().unwrap();
    let caller = Device { account, owner };
    let again = directory.hear(caller, host, id, now, true);
    assert!(matches!(again, Ok(Heard::Wait(_))));
    // Hosts still wait for requests.
    let collected = directory.collect(publisher(901), host, None, now, true);
    assert_eq!(collected.err(), Some(StatusCode::NOT_FOUND.into()));
    directory
        .publish(publisher(901), host, "Mac".into(), now)
        .unwrap();
    waiter(directory.collect(publisher(901), host, None, now, true));

    // One device has a few places, whatever room is left.
    polls.truncate(LISTENING_PER_DEVICE);
    let (account, owner, ..) = polls[0];
    assert_eq!(hear(&mut directory, account, owner).1.err(), busy);
    polls.pop();
    assert!(matches!(
        hear(&mut directory, account, owner).1,
        Ok(Heard::Wait(_))
    ));
}
