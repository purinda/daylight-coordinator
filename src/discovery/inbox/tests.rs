use super::*;
use tokio::sync::oneshot::error::TryRecvError;

const EPOCH: u64 = 0x00a1;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn payload(byte: u8) -> Box<[u8]> {
    vec![byte; 64].into()
}

fn ids(batch: &Batch) -> Vec<String> {
    batch.requests.iter().map(|r| r.id.clone()).collect()
}

fn cursor(batch: &Batch) -> Cursor {
    Cursor::parse(&batch.cursor).unwrap()
}

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn cursors_are_exactly_32_lowercase_hex_digits() {
    let cursor = Cursor::parse("00000000000000a1000000000000002a").unwrap();
    assert_eq!(
        cursor,
        Cursor {
            epoch: 0xa1,
            position: 0x2a
        }
    );
    assert_eq!(cursor.to_string(), "00000000000000a1000000000000002a");
    let widest = Cursor {
        epoch: u64::MAX,
        position: 1,
    };
    assert_eq!(Cursor::parse(&widest.to_string()), Some(widest));
    for value in [
        "",
        &"0".repeat(31),
        &"0".repeat(33),
        &"A".repeat(32),
        &"g".repeat(32),
        &format!("+{}", "0".repeat(31)),
        &format!(" {}", "0".repeat(31)),
        // 32 bytes, with a character across the split between the halves.
        &format!("{0}é{0}", "0".repeat(15)),
    ] {
        assert_eq!(Cursor::parse(value), None, "{value:?}");
    }
}

#[test]
fn a_batch_repeats_until_a_poll_passes_back_its_cursor() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    inbox.push(id(1), 1, payload(1), now);
    inbox.push(id(2), 2, vec![0xfb, 0xff].into(), now);
    let first = inbox.batch();
    assert_eq!(ids(&first), [id(1).to_string(), id(2).to_string()]);
    assert_eq!(first.requests[1].request, "+/8=");
    assert_eq!(
        cursor(&first),
        Cursor {
            epoch: EPOCH,
            position: 2
        }
    );
    // Unacknowledged requests repeat, as for a host that restarted its loop.
    assert_eq!(inbox.batch(), first);

    inbox.push(id(3), 1, payload(3), now);
    assert_eq!(inbox.batch().requests.len(), 3);
    inbox.acknowledge(cursor(&first));
    let second = inbox.batch();
    assert_eq!(ids(&second), [id(3).to_string()]);
    inbox.acknowledge(cursor(&second));
    assert!(!inbox.pending());
    let empty = inbox.batch();
    assert!(empty.requests.is_empty());
    assert_eq!(cursor(&empty), cursor(&second));
}

#[test]
fn acknowledgment_needs_this_inbox_and_a_delivered_request() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    inbox.push(id(1), 1, payload(1), now);
    let ahead = Cursor {
        epoch: EPOCH,
        position: u64::MAX,
    };
    // Not yet in any batch, so not even a cursor beyond it settles it.
    inbox.acknowledge(ahead);
    assert!(inbox.pending());
    let batch = inbox.batch();
    for other in [
        Cursor {
            epoch: EPOCH + 1,
            position: 1,
        },
        Cursor {
            epoch: EPOCH,
            position: 0,
        },
    ] {
        inbox.acknowledge(other);
        assert_eq!(inbox.batch(), batch);
    }
    inbox.acknowledge(cursor(&batch));
    assert!(!inbox.pending());
}

#[test]
fn batches_hold_the_sixteen_oldest_and_their_cursor_covers_only_those() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    for n in 1..=20 {
        inbox.push(id(n), n as usize % 3, payload(n as u8), now);
    }
    let first = inbox.batch();
    let expected: Vec<_> = (1..=16).map(|n| id(n).to_string()).collect();
    assert_eq!(ids(&first), expected);
    assert_eq!(cursor(&first).position, 16);
    inbox.acknowledge(cursor(&first));
    let rest = inbox.batch();
    let expected: Vec<_> = (17..=20).map(|n| id(n).to_string()).collect();
    assert_eq!(ids(&rest), expected);
    assert_eq!(cursor(&rest).position, 20);
}

#[test]
fn a_retry_gets_the_original_receipt_until_the_request_expires() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    let first = inbox.push(id(1), 1, payload(1), now);
    assert_eq!(
        first,
        Receipt {
            id: id(1).to_string(),
            expires_in: 30
        }
    );
    let later = now + Duration::from_millis(10_500);
    assert_eq!(
        inbox.receipt(1, &payload(1), later),
        Some(Receipt {
            id: id(1).to_string(),
            expires_in: 20
        })
    );
    assert_eq!(inbox.receipt(2, &payload(1), later), None);
    assert_eq!(inbox.receipt(1, &payload(2), later), None);

    // Collected and acknowledged: a retry still names it, and nothing repeats.
    let batch = inbox.batch();
    inbox.acknowledge(cursor(&batch));
    assert_eq!(inbox.receipt(1, &payload(1), later).unwrap().id, first.id);
    assert!(inbox.batch().requests.is_empty());

    // Withdrawn before collection: the same holds.
    inbox.push(id(2), 1, payload(2), now);
    inbox.withdraw(1, id(2));
    assert_eq!(
        inbox.receipt(1, &payload(2), later).unwrap().id,
        id(2).to_string()
    );
    assert!(!inbox.pending());

    inbox.expire(now + LIFETIME - Duration::from_millis(1));
    assert_eq!(inbox.held(), 2);
    inbox.expire(now + LIFETIME);
    assert_eq!(inbox.held(), 0);
    assert_eq!(inbox.receipt(1, &payload(1), now + LIFETIME), None);
}

#[test]
fn only_the_sender_withdraws_and_withdrawal_stops_redelivery() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    inbox.push(id(1), 1, payload(1), now);
    inbox.push(id(2), 2, payload(2), now);
    let delivered = inbox.batch();
    inbox.withdraw(2, id(1));
    inbox.withdraw(1, id(3));
    assert_eq!(inbox.batch(), delivered);

    inbox.withdraw(1, id(1));
    inbox.withdraw(1, id(1));
    assert_eq!(ids(&inbox.batch()), [id(2).to_string()]);
    assert_eq!(inbox.held(), 2);
}

#[test]
fn each_sender_and_each_listing_has_a_limit() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    for n in 0..PER_SENDER as u64 {
        assert_eq!(inbox.admit(1, now + seconds(n)), Ok(()));
        inbox.push(id(n.into()), 1, payload(n as u8), now + seconds(n));
    }
    // The sender's oldest request frees a place when it expires.
    assert_eq!(inbox.admit(1, now + seconds(10)), Err(seconds(20)));
    assert_eq!(inbox.admit(2, now + seconds(10)), Ok(()));
    // Withdrawn and collected requests still count until they expire.
    inbox.withdraw(1, id(0));
    assert_eq!(inbox.admit(1, now + seconds(10)), Err(seconds(20)));
    inbox.expire(now + LIFETIME);
    assert_eq!(inbox.admit(1, now + LIFETIME), Ok(()));

    let mut next = 100;
    for sender in 2.. {
        if inbox.held() == PER_LISTING {
            break;
        }
        for _ in 0..PER_SENDER.min(PER_LISTING - inbox.held()) {
            next += 1;
            inbox.push(id(next), sender, payload(next as u8), now + LIFETIME);
        }
    }
    // A full listing never reveals when other devices' requests expire.
    assert_eq!(inbox.admit(99, now + LIFETIME), Err(LIFETIME));
}

#[test]
fn a_newer_poll_replaces_a_waiting_one_and_an_arrival_wakes_it() {
    let now = Instant::now();
    let mut inbox = Inbox::new(EPOCH);
    assert!(!inbox.waiting());
    let mut first = inbox.wait();
    assert!(inbox.waiting());
    let mut second = inbox.wait();
    assert_eq!(first.try_recv(), Ok(Wake::Replaced));
    assert!(inbox.waiting());
    inbox.push(id(1), 1, payload(1), now);
    assert_eq!(second.try_recv(), Ok(Wake::Arrived));
    assert!(!inbox.waiting());

    // A poll that ended or disconnected stops counting at once.
    drop(inbox.wait());
    assert!(!inbox.waiting());
    let mut third = inbox.wait();
    assert_eq!(third.try_recv(), Err(TryRecvError::Empty));
    // Dropping the listing ends its waiting poll.
    drop(inbox);
    assert_eq!(third.try_recv(), Err(TryRecvError::Closed));
}

#[test]
fn whole_seconds_round_up_to_at_least_one() {
    for (duration, expected) in [
        (Duration::ZERO, 1),
        (Duration::from_nanos(1), 1),
        (seconds(1), 1),
        (seconds(1) + Duration::from_nanos(1), 2),
        (Duration::from_millis(29_500), 30),
        (LIFETIME, 30),
    ] {
        assert_eq!(whole_seconds(duration), expected, "{duration:?}");
    }
}

/// An inbox whose host collected request 1 from sender 1.
fn collected(now: Instant) -> Inbox {
    let mut inbox = Inbox::new(EPOCH);
    inbox.push(id(1), 1, payload(1), now);
    let batch = inbox.batch();
    inbox.acknowledge(cursor(&batch));
    inbox
}

#[test]
fn the_first_answer_stands_until_its_request_expires() {
    let now = Instant::now();
    let mut inbox = collected(now);
    assert_eq!(inbox.heard(1, id(1)), Some(None));
    assert_eq!(inbox.answer(id(1), payload(7)), Answered::First);
    assert_eq!(inbox.answer(id(1), payload(7)), Answered::Repeated);
    assert_eq!(inbox.answer(id(1), payload(8)), Answered::Conflicting);
    // A sender whose poll was cut off reads the same answer again.
    for _ in 0..2 {
        assert_eq!(inbox.heard(1, id(1)), Some(Some(&*payload(7))));
    }
    inbox.expire(now + LIFETIME);
    assert_eq!(inbox.heard(1, id(1)), None);
    assert_eq!(inbox.answer(id(1), payload(7)), Answered::Unknown);
}

#[test]
fn only_a_collected_request_that_its_sender_still_wants_can_be_answered() {
    let now = Instant::now();
    let mut inbox = collected(now);
    inbox.push(id(2), 1, payload(2), now);
    // The host has not been given request 2, nor any request 3.
    assert_eq!(inbox.answer(id(2), payload(7)), Answered::Unknown);
    assert_eq!(inbox.answer(id(3), payload(7)), Answered::Unknown);

    let mut poll = inbox.listen(1, id(1)).unwrap();
    // Another device can neither withdraw it nor end its poll.
    inbox.withdraw(2, id(1));
    assert_eq!(poll.try_recv(), Err(TryRecvError::Empty));
    inbox.withdraw(1, id(1));
    assert_eq!(poll.try_recv(), Err(TryRecvError::Closed));
    assert_eq!(inbox.answer(id(1), payload(7)), Answered::Unknown);
    assert_eq!(inbox.heard(1, id(1)), None);
    assert!(inbox.listen(1, id(1)).is_none());

    // Withdrawing after the answer forgets that too.
    let mut inbox = collected(now);
    assert_eq!(inbox.answer(id(1), payload(7)), Answered::First);
    inbox.withdraw(1, id(1));
    assert_eq!(inbox.heard(1, id(1)), None);
}

#[test]
fn an_answer_wakes_only_its_senders_newest_poll() {
    let now = Instant::now();
    let mut inbox = collected(now);
    assert!(inbox.listen(2, id(1)).is_none());
    assert_eq!(inbox.heard(2, id(1)), None);
    let mut first = inbox.listen(1, id(1)).unwrap();
    let mut second = inbox.listen(1, id(1)).unwrap();
    assert_eq!(first.try_recv(), Ok(Wake::Replaced));
    assert_eq!(inbox.listeners().collect::<Vec<_>>(), [(id(1), 1)]);
    inbox.answer(id(1), payload(7));
    assert_eq!(second.try_recv(), Ok(Wake::Arrived));
    assert_eq!(inbox.listeners().count(), 0);

    // A poll that ended or disconnected stops counting at once, and one
    // whose sender is forgotten ends.
    let mut inbox = collected(now);
    drop(inbox.listen(1, id(1)));
    assert_eq!(inbox.listeners().count(), 0);
    let mut last = inbox.listen(1, id(1)).unwrap();
    inbox.forget(1);
    assert_eq!(last.try_recv(), Err(TryRecvError::Closed));
}

#[test]
fn activity_counts_requests_their_senders_still_want() {
    let now = Instant::now();
    let mut inbox = collected(now);
    inbox.push(id(2), 1, payload(2), now);
    inbox.push(id(3), 2, payload(3), now);
    inbox.answer(id(1), payload(7));
    inbox.withdraw(2, id(3));
    let expected = Activity {
        requests: 2,
        answered: 1,
    };
    assert_eq!(inbox.activity(), expected);
    inbox.expire(now + LIFETIME);
    assert_eq!(inbox.activity(), Activity::default());
}
