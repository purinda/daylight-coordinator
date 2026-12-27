//! Only newly accepted internet connection requests count. The owner sees
//! aggregate totals. No addresses, credentials or individual events are stored.
use axum::http::HeaderMap;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    hash::{BuildHasher, RandomState},
};

const DAY: u64 = 86_400;
const DAYS: usize = 7;

// ISO 3166-1 alpha-2 from the public-domain tzdb iso3166.tab (2025-07-01).
// A fixed vocabulary prevents arbitrary header values entering the results.
const CODES: &str = "
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ
BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM
DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS
GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN
KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM
PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV
SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI
VN VU WF WS YE YT ZA ZM ZW
";

/// The loopback listener's proxy overwrites this field. Never interpret
/// address headers or unverified geolocation headers from the internet.
pub fn country(headers: &HeaderMap) -> &'static str {
    let mut values = headers.get_all("x-daylight-country").iter();
    let Some(value) = values.next() else {
        return "unknown";
    };
    if value.as_bytes().len() != 2 || values.next().is_some() {
        return "unknown";
    }
    CODES
        .split_ascii_whitespace()
        .find(|code| code.as_bytes() == value.as_bytes())
        .unwrap_or("unknown")
}

/// Linear counting uses a fixed 128 KiB even if accounts churn. An account
/// sets one bit in today's bitmap. No account number or individual hash is
/// retained. The random mapping and the bitmap expire together at midnight UTC.
struct Accounts {
    mapping: RandomState,
    bits: Vec<u64>,
    occupied: usize,
}

impl Accounts {
    const SLOTS: usize = 1 << 20;

    fn new() -> Self {
        Self {
            mapping: RandomState::new(),
            bits: vec![0; Self::SLOTS / 64],
            occupied: 0,
        }
    }

    fn add(&mut self, account: usize) {
        let bit = self.mapping.hash_one(account) as usize % Self::SLOTS;
        let word = &mut self.bits[bit / 64];
        let mask = 1u64 << (bit % 64);
        if *word & mask == 0 {
            *word |= mask;
            self.occupied += 1;
        }
    }

    fn estimate(&self) -> Option<u64> {
        // Expected empty fraction after n distinct inputs is (1 - 1/m)^n.
        // A completely full bitmap has no usable cardinality estimate.
        let m = Self::SLOTS as f64;
        (self.occupied < Self::SLOTS)
            .then(|| ((-(self.occupied as f64) / m).ln_1p() / (-1.0 / m).ln_1p()).round() as u64)
    }
}

#[derive(Clone, Serialize)]
pub struct Day {
    day_start: u64,
    estimated_accounts: Option<u64>,
    connection_requests: u64,
    requests_by_country: BTreeMap<&'static str, u64>,
}

impl Day {
    fn empty(day_start: u64) -> Self {
        Self {
            day_start,
            estimated_accounts: Some(0),
            connection_requests: 0,
            requests_by_country: BTreeMap::new(),
        }
    }
}

pub struct Usage {
    accounts: Accounts,
    days: VecDeque<Day>,
}

impl Usage {
    pub fn new(unix: u64) -> Self {
        Self {
            accounts: Accounts::new(),
            days: VecDeque::from([Day::empty(unix / DAY * DAY)]),
        }
    }

    /// Drop the old account bitmap even on a day with no traffic. Bound
    /// work after large clock jumps and start fresh if the UTC day regresses.
    pub fn advance(&mut self, unix: u64) {
        let today = unix / DAY * DAY;
        let last = self.days.back().unwrap().day_start;
        if today == last {
            return;
        }
        self.accounts = Accounts::new();
        if today < last {
            self.days.clear();
            self.days.push_back(Day::empty(today));
            return;
        }
        let elapsed = ((today - last) / DAY).min(DAYS as u64) as usize;
        self.days
            .drain(..self.days.len().saturating_sub(DAYS - elapsed));
        for age in (0..elapsed).rev() {
            self.days.push_back(Day::empty(today - age as u64 * DAY));
        }
    }

    pub fn record(&mut self, unix: u64, account: usize, country: &'static str) {
        self.advance(unix);
        self.accounts.add(account);
        let day = self.days.back_mut().unwrap();
        day.connection_requests = day.connection_requests.saturating_add(1);
        day.estimated_accounts = self
            .accounts
            .estimate()
            .map(|n| n.min(day.connection_requests));
        let count = day.requests_by_country.entry(country).or_default();
        *count = count.saturating_add(1);
    }

    pub fn snapshot(&mut self, unix: u64) -> Vec<Day> {
        self.advance(unix);
        self.days.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_known_country_code_is_accepted() {
        let mut headers = HeaderMap::new();
        assert_eq!(country(&headers), "unknown");
        for code in ["T1", "XX", "ZZ", "us", "US, GB", "USA", "0", ""] {
            headers.insert("x-daylight-country", code.parse().unwrap());
            assert_eq!(country(&headers), "unknown");
        }
        headers.insert("x-daylight-country", "US".parse().unwrap());
        assert_eq!(country(&headers), "US");
        headers.append("x-daylight-country", "US".parse().unwrap());
        assert_eq!(country(&headers), "unknown");
    }

    #[test]
    fn per_day_account_deduplication_and_history_expiry() {
        let mut usage = Usage::new(DAY - 1);
        usage.record(DAY - 1, 42, "AU");
        usage.record(DAY - 1, 42, "US");
        usage.record(DAY, 42, "AU");
        let days = usage.snapshot(DAY);
        assert_eq!(days.len(), 2);
        assert_eq!(days[0].estimated_accounts, Some(1));
        assert_eq!(days[0].connection_requests, 2);
        assert_eq!(days[1].estimated_accounts, Some(1));
        assert_eq!(days[1].connection_requests, 1);
        assert_eq!(days[1].requests_by_country.len(), 1);
        let week = usage.snapshot(DAY * 7);
        assert_eq!(week.len(), 7);
        assert_eq!(week[0].day_start, DAY);
        assert_eq!(week[0].estimated_accounts, Some(1));
        assert_eq!(week[6].estimated_accounts, Some(0));
        assert_eq!(usage.accounts.occupied, 0);
        let after_gap = usage.snapshot(DAY * 200);
        assert_eq!(after_gap.len(), DAYS);
        assert!(after_gap.iter().all(|day| day.connection_requests == 0));
        usage.record(DAY * 200, 6, "US");
        let earlier = usage.snapshot(DAY * 199);
        assert_eq!(earlier.len(), 1);
        assert_eq!(earlier[0].connection_requests, 0);
    }

    #[test]
    fn cardinality_accounts_for_collisions_and_saturation() {
        let mut accounts = Accounts::new();
        assert_eq!(accounts.estimate(), Some(0));
        accounts.add(1);
        accounts.add(1);
        assert_eq!(accounts.estimate(), Some(1));
        accounts.occupied = Accounts::SLOTS / 2;
        assert_eq!(accounts.estimate(), Some(726817));
        accounts.occupied = Accounts::SLOTS;
        assert_eq!(accounts.estimate(), None);
    }
}
