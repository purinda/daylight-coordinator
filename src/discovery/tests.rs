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
