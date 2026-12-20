use proxy_wasm::traits::*;
use proxy_wasm::types::*;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::rc::Rc;
use std::time::Duration;
use std::time::UNIX_EPOCH;

use crate::config::{Config, LAPIConfig};
use crate::http::CrowdSecHttpContext;
use crate::network::*;

#[derive(Deserialize)]
struct DecisionsResponse {
    #[serde(default)]
    new: Option<DecisionBatch<true>>,
    #[serde(default)]
    deleted: Option<DecisionBatch<false>>,
}

#[derive(Deserialize)]
enum Origin {
    #[serde(rename = "lists")]
    Lists,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct Decision {
    #[serde(default)]
    id: i64,
    origin: Option<Origin>,
    #[serde(rename = "type")]
    decision_type: String,
    scope: String,
    value: String,
    scenario: String,
    // Every decision carries its own lifetime ("3h59m57s", negative once elapsed).
    // Honouring it is what keeps a missed `deleted` notification from banning an
    // address permanently.
    #[serde(default)]
    duration: String,
}

#[derive(Debug, PartialEq)]
enum Target {
    IP(IpAddr),
    Range(bool, Vec<u8>),
    ScopeMismatch,
    Invalid,
    Unsupported,
}

impl Decision {
    fn classify(&self) -> Target {
        let ip_scope = self.scope.eq_ignore_ascii_case("ip");
        if !ip_scope && !self.scope.eq_ignore_ascii_case("range") {
            return Target::Unsupported;
        }

        let (address, prefix) = match self.value.split_once('/') {
            Some((address, prefix)) => {
                if !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return Target::Invalid;
                }
                let Ok(bits) = prefix.parse::<u8>() else {
                    return Target::Invalid;
                };
                (address, Some(bits))
            }
            None => (self.value.as_str(), None),
        };
        let Ok(ip) = address.parse::<IpAddr>() else {
            return Target::Invalid;
        };
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let bits = prefix.unwrap_or(width);
        if bits == width {
            return Target::IP(ip.to_canonical());
        }
        if bits > width {
            return Target::Invalid;
        }
        // Only blocklists are known to ship whole networks under the Ip scope
        if ip_scope && !matches!(self.origin, Some(Origin::Lists)) {
            return Target::ScopeMismatch;
        }
        match encode_range(&self.value) {
            Some((v6, cidr)) => Target::Range(v6, cidr),
            None => Target::Invalid,
        }
    }

    // LAPI IDs are positive. Keep distinct forms independent on streams without IDs
    fn host_id(&self) -> i64 {
        if self.id > 0 {
            self.id
        } else if self.scope.eq_ignore_ascii_case("range") {
            -2
        } else if self.value.contains('/') {
            -1
        } else {
            0
        }
    }
}

#[derive(Default)]
struct DecisionCounts {
    ip4: usize,
    ip6: usize,
    range4: usize,
    range6: usize,
    expired: usize,
    invalid: usize,
    default_ttl: usize,
    unsupported: usize,
    corrected: usize,
    skipped: usize,
}

impl DecisionCounts {
    fn classify(&mut self, decision: &Decision) -> Target {
        let target = decision.classify();
        match target {
            Target::IP(IpAddr::V4(_)) => self.ip4 += 1,
            Target::IP(IpAddr::V6(_)) => self.ip6 += 1,
            Target::Range(v6, _) => {
                if v6 {
                    self.range6 += 1;
                } else {
                    self.range4 += 1;
                }
                if decision.scope.eq_ignore_ascii_case("ip") {
                    self.corrected += 1;
                }
            }
            Target::ScopeMismatch => self.skipped += 1,
            Target::Invalid => self.invalid += 1,
            Target::Unsupported => self.unsupported += 1,
        }
        target
    }
}

struct IPUpdate {
    ip: IpAddr,
    id: i64,
    ttl_ms: Option<u64>,
    scenario: String,
}

// Stage each entry directly in the writer's buffers. No shared-data calls are
// made until serde has validated both arrays and the end of the JSON document
#[derive(Default)]
struct DecisionBatch<const ADD: bool> {
    ips: Vec<IPUpdate>,
    v4: Vec<Vec<u8>>,
    v6: Vec<Vec<u8>>,
    counts: DecisionCounts,
}

impl<'de, const ADD: bool> Deserialize<'de> for DecisionBatch<ADD> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(Self::default())
    }
}

impl<'de, const ADD: bool> Visitor<'de> for DecisionBatch<ADD> {
    type Value = Self;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("an array of LAPI decisions")
    }

    fn visit_seq<S: SeqAccess<'de>>(mut self, mut seq: S) -> Result<Self, S::Error> {
        loop {
            match seq.next_element::<Decision>() {
                Ok(Some(decision)) => self.stage(decision),
                Ok(None) => return Ok(self),
                Err(e) => return Err(e),
            }
        }
    }
}

impl<const ADD: bool> DecisionBatch<ADD> {
    fn stage(&mut self, d: Decision) {
        if !d.decision_type.eq_ignore_ascii_case("ban") {
            self.counts.unsupported += 1;
            if ADD {
                log::info!(
                    "Ignoring unsupported decision type {} for {}",
                    d.decision_type,
                    d.value
                );
            }
            return;
        }
        let ttl_ms = if ADD {
            match parse_go_duration_ms(&d.duration) {
                Some(ms) if ms <= 0 => {
                    self.counts.expired += 1;
                    log::debug!("Decision for {} has already elapsed, skipping", d.value);
                    return;
                }
                Some(ms) => Some(ms as u64),
                None => {
                    self.counts.default_ttl += 1;
                    log::warn!(
                        "Decision for {} has an unparseable duration {:?}, applying default TTL",
                        d.value,
                        d.duration
                    );
                    Some(DEFAULT_DECISION_TTL_MS as u64)
                }
            }
        } else {
            None
        };
        match self.counts.classify(&d) {
            Target::IP(ip) => self.ips.push(IPUpdate {
                ip,
                id: d.host_id(),
                ttl_ms,
                scenario: if ADD { d.scenario } else { String::new() },
            }),
            Target::Range(is_v6, cidr) => {
                // Additions reserve their expiry field with a relative TTL until parsing finishes
                let record = match ttl_ms {
                    Some(ms) => with_expiry(ms, &cidr),
                    None => cidr,
                };
                if is_v6 {
                    self.v6.push(record);
                } else {
                    self.v4.push(record);
                }
            }
            Target::Invalid if ADD => {
                log::warn!("Skipping invalid IP or range decision: {}", d.value)
            }
            Target::Unsupported if ADD => log::info!(
                "Ignoring decision with unsupported scope {} for {}",
                d.scope,
                d.value
            ),
            _ => {}
        }
    }
}

impl DecisionBatch<true> {
    fn set_range_expiry(&mut self, now: u64) {
        for record in self.v4.iter_mut().chain(&mut self.v6) {
            let ttl = u64::from_be_bytes(record[..EXPIRY_LEN].try_into().unwrap());
            record[..EXPIRY_LEN].copy_from_slice(&now.saturating_add(ttl).to_be_bytes());
        }
    }
}

// Updates for this address are sorted by ID. Copy unaffected records once,
// even when a blocklist refreshes multiple bans for the same host
fn merge_ip_bans(existing: &[u8], updates: &[IPUpdate], now: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(existing.len() + 20 + updates[0].scenario.len());
    for (until, id, scenario) in ip_bans(existing) {
        if until > now && updates.binary_search_by_key(&id, |op| op.id).is_err() {
            append_ip_ban(&mut out, until, id, scenario);
        }
    }
    for changes in updates.chunk_by(|a, b| a.id == b.id) {
        let update = &changes[changes.len() - 1];
        if let Some(ttl) = update.ttl_ms {
            append_ip_ban(
                &mut out,
                now.saturating_add(ttl),
                update.id,
                update.scenario.as_bytes(),
            );
        }
    }
    out
}

/// Hard cap on the LAPI decisions-stream response body read per sync tick.
/// Bounds memory against a slow/compromised/misrouted LAPI claiming a huge
/// body_size; deployments with larger blocklists can raise the configured cap.
const MAX_LAPI_RESPONSE_BODY_SIZE: usize = 32 * 1024 * 1024;

/// Default bound on shared-data copies and the worker index size per address family
const MAX_RANGE_DECISIONS: usize = 4096;

/// Shared-data flag marking the full `startup=true` pull as done.
///
/// It lives in shared data rather than a struct field because every worker thread runs
/// its own WASM VM with its own copy of those fields: a per-instance flag means each VM
/// independently believes it is the first and pulls the entire decision set, so an
/// 8-worker proxy does eight full syncs on every start. Only set once the sync actually
/// succeeds, so a failed pull is retried instead of leaving the bouncer empty.
const STARTUP_DONE_KEY: &str = "crowdsec_startup_done_ip3";

// Exact-IP keys are otherwise not enumerable through the Proxy-Wasm ABI. Keeping
// an index lets a recovery snapshot remove bans whose deletion delta was lost.
const IP_INDEX_KEY: &str = "crowdsec_ip_index_v2";

/// Applied when a decision's duration is missing or unparseable. Dropping the decision
/// would fail open, and treating it as permanent is the bug this replaces, so bound it.
const DEFAULT_DECISION_TTL_MS: i64 = 3_600_000;

fn lapi_request_headers(config: &LAPIConfig, startup: bool) -> Vec<(&str, &str)> {
    let path = if startup {
        "/v1/decisions/stream?startup=true"
    } else {
        "/v1/decisions/stream"
    };

    vec![
        (":method", "GET"),
        (":path", path),
        (":authority", config.host.as_str()),
        ("X-Api-Key", config.key.as_str()),
        (
            "user-agent",
            concat!("crowdsec-wasm-bouncer/v", env!("CARGO_PKG_VERSION")),
        ),
    ]
}

/// Parse a Go duration into milliseconds, as sent in a decision's `duration` field
/// ("3h59m57s", "29m57s", "1m30.5s", or negative like "-52m11s" once elapsed).
fn parse_go_duration_ms(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let (negative, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    if body.is_empty() {
        return None;
    }
    if body == "0" {
        return Some(0);
    }

    let bytes = body.as_bytes();
    let mut total_ms = 0f64;
    let mut i = 0;
    while i < bytes.len() {
        let number_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == number_start {
            return None;
        }
        let amount: f64 = body[number_start..i].parse().ok()?;

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        total_ms += match &body[unit_start..i] {
            "ns" => amount / 1_000_000.0,
            "us" | "\u{b5}s" | "\u{3bc}s" => amount / 1_000.0,
            "ms" => amount,
            "s" => amount * 1_000.0,
            "m" => amount * 60_000.0,
            "h" => amount * 3_600_000.0,
            _ => return None,
        };
    }

    let total = total_ms as i64;
    Some(if negative { -total } else { total })
}

/// How long a held sync lock may go unreleased before another worker steals it.
/// The lock is released in on_http_call_response, so it only outlives its holder when
/// that callback never arrives (VM recycled, worker torn down mid-flight). Without a
/// steal path the lock would persist in shared data forever and decision syncing would
/// stop permanently: bans go stale and `deleted` entries are never removed. Twice the
/// 60s LAPI dispatch timeout, so a genuinely in-flight sync is never interrupted.
const SYNC_LOCK_STALE_MS: u64 = 120_000;

/// Read the epoch-millis timestamp out of a sync lock value. Returns None for anything
/// that is not one (including the old fixed `b"locked"` value), which is treated as
/// stale so an upgrade cannot inherit a permanently wedged lock.
fn parse_lock_timestamp(data: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = data.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

const LAST_SUCCESS_KEY: &str = "crowdsec_lapi_last_success_ms";

#[derive(Default)]
struct SyncStats {
    bytes: usize,
    status: u32,
    new: DecisionCounts,
    deleted: DecisionCounts,
    applied: usize,
    capped: usize,
    write_errors: usize,
    cas_conflicts: usize,
}

impl SyncStats {
    fn partial(&self) -> bool {
        self.new.invalid
            + self.deleted.invalid
            + self.new.skipped
            + self.deleted.skipped
            + self.capped
            + self.write_errors
            + self.cas_conflicts
            > 0
    }

    fn record_write(&mut self, result: Result<(), Status>) -> bool {
        match result {
            Ok(()) => return true,
            Err(Status::CasMismatch) => self.cas_conflicts += 1,
            Err(_) => self.write_errors += 1,
        }
        false
    }
}

pub struct CrowdSecPlugin {
    pending_stats: SyncStats,
    config: Option<Config>,
    /// Whether the sync currently in flight from this VM is the startup pull
    pending_startup: bool,
    context_id: u32,
    network: bool,
    registry: Registry,
    ranges: SharedRanges,
    generation: u64,
    pending_token: Option<u32>,
    pending_since: u64,
}

impl CrowdSecPlugin {
    pub fn new(context_id: u32) -> Self {
        Self {
            pending_stats: SyncStats::default(),
            config: None,
            pending_startup: false,
            context_id,
            network: false,
            registry: Rc::new(RefCell::new(HashMap::new())),
            ranges: Rc::default(),
            generation: 0,
            pending_token: None,
            pending_since: 0,
        }
    }

    fn response_limit(&self) -> usize {
        self.config
            .as_ref()
            .map(|c| (c.crowdsec.lapi.max_body_size_kb as usize).saturating_mul(1024))
            .unwrap_or(MAX_LAPI_RESPONSE_BODY_SIZE)
    }

    fn report_sync(&self, mut stats: SyncStats, failure: Option<&str>) {
        let now = now_millis(self);
        let (previous, cas) = self.get_shared_data(LAST_SUCCESS_KEY);
        let mut last = previous
            .as_deref()
            .and_then(parse_lock_timestamp)
            .unwrap_or(0);
        if failure.is_none() && !stats.partial() && now > last {
            if stats.record_write(self.set_shared_data(
                LAST_SUCCESS_KEY,
                Some(&now.to_be_bytes()),
                cas,
            )) {
                last = now;
            } else {
                last = self
                    .get_shared_data(LAST_SUCCESS_KEY)
                    .0
                    .as_deref()
                    .and_then(parse_lock_timestamp)
                    .unwrap_or(last);
            }
        }
        let (outcome, level) = if failure.is_some() {
            ("failed", log::Level::Error)
        } else if stats.partial() {
            ("partial", log::Level::Warn)
        } else {
            ("success", log::Level::Info)
        };
        let mode = if self.pending_startup {
            "full"
        } else {
            "incremental"
        };
        log::log!(level,
            "LAPI sync mode={} outcome={} error={} status={} bytes={} limit_bytes={} duration_ms={} \
             new_ip4={} new_ip6={} new_range4={} new_range6={} \
             deleted_ip4={} deleted_ip6={} deleted_range4={} deleted_range6={} \
             applied={} expired={} invalid={} default_ttl={} unsupported={} capped={} \
             corrected={} scope_skipped={} write_errors={} cas_conflicts={} last_success_ms={}",
            mode, outcome, failure.unwrap_or("none"), stats.status, stats.bytes, self.response_limit(),
            now.saturating_sub(self.pending_since),
            stats.new.ip4, stats.new.ip6, stats.new.range4, stats.new.range6,
            stats.deleted.ip4, stats.deleted.ip6, stats.deleted.range4, stats.deleted.range6,
            stats.applied, stats.new.expired, stats.new.invalid + stats.deleted.invalid, stats.new.default_ttl,
            stats.new.unsupported + stats.deleted.unsupported,
            stats.capped, stats.new.corrected + stats.deleted.corrected, stats.new.skipped + stats.deleted.skipped,
            stats.write_errors, stats.cas_conflicts, last
        );
    }

    fn sync_decisions(&mut self) {
        let config = match &self.config {
            Some(c) => c.clone(),
            None => return,
        };

        if !config.crowdsec.lapi.enabled {
            return;
        }

        let now = now_millis(self);
        if self.pending_token.is_some() {
            if now.saturating_sub(self.pending_since) < 60_000 {
                return;
            }
            self.finish_sync(Err("timeout"));
        }
        let frequency = self.config.as_ref().unwrap().crowdsec.lapi.sync_freq as u64 * 1000;
        if !self.sync_due(now, frequency) {
            return;
        }

        // Use SharedData CAS to prevent multiple threads syncing simultaneously
        let sync_lock_key = "crowdsec_sync_lock";

        // Try to acquire lock atomically
        let (lock_data, cas) = self.get_shared_data(sync_lock_key);
        let now = self
            .get_current_time()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Some(data) = lock_data {
            if !data.is_empty() {
                match parse_lock_timestamp(&data) {
                    Some(held_since) if now.saturating_sub(held_since) < SYNC_LOCK_STALE_MS => {
                        log::debug!("Sync already in progress, skipping");
                        return;
                    }
                    Some(held_since) => log::warn!(
                        "Sync lock held for {}ms with no release, stealing it",
                        now.saturating_sub(held_since)
                    ),
                    None => log::warn!("Sync lock value is not a timestamp, stealing it"),
                }
            }
        }

        // Try to set lock with CAS - only one thread will succeed. The CAS also settles
        // the race when several workers spot the same stale lock at once.
        if self
            .set_shared_data(sync_lock_key, Some(&now.to_be_bytes()), cas)
            .is_err()
        {
            log::debug!("Failed to acquire sync lock, another thread won");
            return;
        }

        if !self.sync_due(now, frequency) {
            let _ = self.set_shared_data(sync_lock_key, None, None);
            return;
        }
        self.pending_stats.record_write(self.set_shared_data(
            "crowdsec_last_sync_attempt_v1",
            Some(&now.to_be_bytes()),
            None,
        ));
        self.pending_since = now;

        // Decided here, under the lock, from shared state rather than a per-VM field, so
        // only one worker's VM performs the full pull
        let (startup_flag, _) = self.get_shared_data(STARTUP_DONE_KEY);
        let startup = !matches!(startup_flag, Some(ref v) if !v.is_empty());
        self.pending_startup = startup;

        log::info!("Lock acquired, starting sync (startup={})", startup);

        let headers = lapi_request_headers(&config.crowdsec.lapi, startup);

        match self.dispatch_http_call(
            &config.crowdsec.lapi.cluster,
            headers,
            None,
            vec![],
            Duration::from_secs(60),
        ) {
            Ok(token) => self.pending_token = Some(token),
            Err(e) => {
                log::error!("failed to dispatch LAPI call: {:?}", e);
                self.finish_sync(Err("dispatch"));
            }
        }
    }

    fn sync_due(&self, now: u64, frequency: u64) -> bool {
        let (last, _) = self.get_shared_data("crowdsec_last_sync_attempt_v1");
        last.as_deref()
            .and_then(parse_lock_timestamp)
            .is_none_or(|last| now.saturating_sub(last) >= frequency)
    }

    fn owns_sync_lock(&self) -> bool {
        let (lease, _) = self.get_shared_data("crowdsec_sync_lock");
        lease.as_deref().and_then(parse_lock_timestamp) == Some(self.pending_since)
    }

    fn finish_sync(&mut self, response: Result<(usize, usize), &'static str>) {
        self.pending_token = None;
        let mut stats = std::mem::take(&mut self.pending_stats);
        let mut failure = match response {
            Ok((headers, bytes)) => {
                stats.bytes = bytes;
                if !self.owns_sync_lock() {
                    self.report_sync(stats, Some("lease"));
                    return;
                }
                self.apply_sync_response(headers, &mut stats).err()
            }
            Err(reason) => Some(reason),
        };

        // A late callback must not release another worker's stolen lease
        if !self.owns_sync_lock() {
            self.report_sync(stats, Some("lease"));
            return;
        }
        let success = failure.is_none();
        if !success {
            // Recover missed incremental changes with a full snapshot
            stats.record_write(self.set_shared_data(STARTUP_DONE_KEY, None, None));
        }
        if !stats.record_write(self.set_shared_data(HEALTH_KEY, Some(&[u8::from(success)]), None)) {
            failure.get_or_insert("health");
        }
        if success {
            let (value, cas) = self.get_shared_data(GENERATION_KEY);
            let next = value
                .as_deref()
                .and_then(parse_lock_timestamp)
                .unwrap_or(0)
                .wrapping_add(1);
            if !stats.record_write(self.set_shared_data(
                GENERATION_KEY,
                Some(&next.to_be_bytes()),
                cas,
            )) {
                stats.record_write(self.set_shared_data(HEALTH_KEY, Some(&[0]), None));
                failure.get_or_insert("generation");
            }
        }
        stats.record_write(self.set_shared_data("crowdsec_sync_lock", None, None));
        self.report_sync(stats, failure);
    }

    fn recheck_connections(&mut self) {
        if !self
            .config
            .as_ref()
            .is_some_and(|config| config.crowdsec.lapi.enabled)
        {
            return;
        }
        let (value, _) = self.get_shared_data(GENERATION_KEY);
        let generation = value.as_deref().and_then(parse_lock_timestamp).unwrap_or(0);
        if generation == self.generation {
            return;
        }
        self.generation = generation;
        // Closing can destroy contexts; never keep the registry borrowed across a host call
        let contexts: Vec<_> = self
            .registry
            .borrow()
            .iter()
            .map(|(&id, entry)| (id, entry.clone()))
            .collect();
        for (id, entry) in contexts {
            if cached_ban(self, &entry.ip, &self.ranges).is_none() {
                continue;
            }
            if proxy_wasm::hostcalls::set_effective_context(id).is_ok() {
                log::warn!(
                    "Closing newly banned {:?} context {} from {}",
                    entry.kind,
                    id,
                    entry.ip
                );
                let result = match entry.kind {
                    ContextKind::Network => proxy_wasm::hostcalls::close_downstream(),
                    ContextKind::Http => proxy_wasm::hostcalls::reset_http_request(),
                };
                if let Err(error) = result {
                    log::error!("failed to close banned context {}: {:?}", id, error);
                }
            }
            let _ = proxy_wasm::hostcalls::set_effective_context(self.context_id);
            self.registry.borrow_mut().remove(&id);
        }
    }

    /// Apply additions and removals to a packed range blob in shared data.
    ///
    /// Records are fixed-width, so add/remove is a byte-slice comparison with no parsing.
    /// Identity is the CIDR part only, not the whole record: the same range re-sent with
    /// a refreshed lifetime must replace the existing entry rather than accumulate beside
    /// it. Expired records are dropped while the blob is being rewritten anyway - this
    /// runs under the sync lock, so it is the one place with a single writer.
    fn update_range_blob(
        &self,
        key: &str,
        record_size: usize,
        add: &[Vec<u8>],
        remove: &[Vec<u8>],
        now: u64,
        stats: &mut SyncStats,
    ) -> bool {
        let reset = self.pending_startup;
        if !reset && add.is_empty() && remove.is_empty() {
            return true;
        }
        let limit = self
            .config
            .as_ref()
            .map(|config| config.crowdsec.lapi.max_range_decisions as usize)
            .unwrap_or(MAX_RANGE_DECISIONS);
        let (existing, cas) = self.get_shared_data(key);
        let existing = if reset {
            Vec::new()
        } else {
            existing.unwrap_or_default()
        };
        let update = merge_range_records(&existing, record_size, add, remove, now, limit);
        if update.capped != 0 {
            stats.capped += update.capped;
            log::error!(
                "Range decision cap ({}) reached for {}; sync failed, keeping cached ranges \
                 and applying lapi.fail_open. Raise lapi.max_range_decisions or set it to 0 \
                 for unlimited ranges",
                limit,
                key
            );
            return false;
        }
        if !stats.record_write(self.set_shared_data(key, Some(&update.blob), cas)) {
            log::error!("failed to update range blob {}", key);
            false
        } else {
            stats.applied += add.len();
            log::info!(
                "Range blob {} now holds {} entries ({} expired or removed)",
                key,
                update.count,
                update.dropped
            );
            true
        }
    }
}

struct RangeUpdate {
    blob: Vec<u8>,
    count: usize,
    dropped: usize,
    capped: usize,
}

// Keep the original order in the vector. The indexes borrow normalized CIDRs
// from the input buffers, so refreshing a lifetime never changes the key
fn merge_range_records(
    existing: &[u8],
    record_size: usize,
    add: &[Vec<u8>],
    remove: &[Vec<u8>],
    now: u64,
    limit: usize,
) -> RangeUpdate {
    let removals: HashSet<_> = remove.iter().map(Vec::as_slice).collect();
    let mut records = Vec::with_capacity(existing.len() / record_size);
    for record in existing.chunks_exact(record_size) {
        if let Some((expiry, cidr)) = split_expiry(record) {
            if expiry > now && !removals.contains(cidr) {
                records.push(record);
            }
        }
    }
    drop(removals);
    let dropped = existing.len() / record_size - records.len();
    let mut capped = 0;
    if !add.is_empty() {
        let capacity = if limit == 0 {
            records.len() + add.len()
        } else {
            (records.len() + add.len()).min(limit)
        };
        let mut positions = HashMap::with_capacity(capacity);
        for (index, record) in records.iter().enumerate() {
            if let Some((_, cidr)) = split_expiry(record) {
                positions.entry(cidr).or_insert(index);
            }
        }
        for record in add {
            let Some((_, cidr)) = split_expiry(record) else {
                continue;
            };
            if let Some(&index) = positions.get(cidr) {
                records[index] = record.as_slice();
            } else if limit != 0 && records.len() >= limit {
                // A later record may still refresh an existing ban at capacity
                capped += 1;
            } else {
                positions.insert(cidr, records.len());
                records.push(record.as_slice());
            }
        }
    }
    RangeUpdate {
        count: records.len(),
        blob: records.concat(),
        dropped,
        capped,
    }
}

impl CrowdSecPlugin {
    fn save_ip_index(&self, ips: &BTreeSet<IpAddr>) -> Result<(), Status> {
        use std::fmt::Write;

        let mut index = String::new();
        for ip in ips {
            let _ = writeln!(index, "{ip}");
        }
        self.set_shared_data(IP_INDEX_KEY, Some(index.as_bytes()), None)
    }

    fn apply_ip_updates(&self, updates: &mut [IPUpdate], now: u64, stats: &mut SyncStats) -> bool {
        if !self.pending_startup && updates.is_empty() {
            return true;
        }

        // Stable grouping preserves deletion-before-addition and the last refresh for each ID
        updates.sort_by_key(|op| (op.ip, op.id));
        let (data, _) = self.get_shared_data(IP_INDEX_KEY);
        let mut ips: BTreeSet<IpAddr> =
            String::from_utf8_lossy(data.as_deref().unwrap_or_default())
                .lines()
                .filter_map(|line| line.parse().ok())
                .collect();
        let initial_count = ips.len();
        drop(data);
        for update in updates.iter() {
            if update.ttl_ms.is_some() {
                ips.insert(update.ip);
            }
        }
        // Index new keys first so a partial write can be reconciled on the next full pull
        if ips.len() != initial_count && !stats.record_write(self.save_ip_index(&ips)) {
            return false;
        }
        let indexed_count = ips.len();
        for group in updates.chunk_by(|a, b| a.ip == b.ip) {
            let ip = group[0].ip;
            let key = ip_key(ip);
            // A full snapshot replaces every ID, even when the host is still present
            let (existing, cas) = if self.pending_startup {
                (None, None)
            } else {
                self.get_shared_data(&key)
            };
            let bans = merge_ip_bans(existing.as_deref().unwrap_or_default(), group, now);
            if bans.is_empty() {
                ips.remove(&ip);
                if existing.is_none() {
                    continue;
                }
            }
            let value = (!bans.is_empty()).then_some(bans.as_slice());
            if !stats.record_write(self.set_shared_data(&key, value, cas)) {
                log::error!("failed to update IP decision for {}", ip);
                return false;
            }
            stats.applied += group
                .iter()
                .filter(|update| update.ttl_ms.is_some())
                .count();
        }
        if self.pending_startup && initial_count > 0 {
            let mut failed = false;
            ips.retain(|ip| {
                if updates.binary_search_by_key(ip, |op| op.ip).is_ok() {
                    return true;
                }
                if !stats.record_write(self.set_shared_data(&ip_key(ip), None, None)) {
                    failed = true;
                }
                false
            });
            if failed {
                return false;
            }
        }
        ips.len() == indexed_count || stats.record_write(self.save_ip_index(&ips))
    }

    fn apply_sync_response(
        &self,
        num_headers: usize,
        stats: &mut SyncStats,
    ) -> Result<(), &'static str> {
        let body_size = stats.bytes;
        if num_headers == 0 {
            log::error!("LAPI call failed without response headers; keeping cached decisions");
            return Err("headers");
        }
        let status = self
            .get_http_call_response_header(":status")
            .unwrap_or_else(|| "503".to_string())
            .parse::<u32>()
            .unwrap_or(503);

        stats.status = status;
        if status != 200 {
            log::error!(
                "LAPI decision endpoint returned unexpected status: {}",
                status
            );
            return Err("http");
        }

        let max_body = self.response_limit();
        if body_size > max_body {
            // The startup flag is only set on success, so this is retried on the next
            // tick rather than leaving the bouncer permanently without decisions
            log::error!(
                "LAPI decisions response body too large ({} bytes, max {}); no decisions \
                 applied; keeping cached decisions and applying lapi.fail_open. Raise \
                 lapi.max_body_size_kb if the VM has headroom, or reduce the blocklist",
                body_size,
                max_body
            );
            return Err("oversize");
        }

        let body = if body_size > 0 {
            self.get_http_call_response_body(0, body_size)
        } else {
            None
        };

        let body = match body {
            Some(b) => b,
            None => {
                log::error!("failed to get LAPI decisions response body");
                return Err("body");
            }
        };

        let resp: DecisionsResponse = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                log::error!("failed to parse LAPI decisions response: {:?}", e);
                return Err("json");
            }
        };

        drop(body);
        let mut new = resp.new.unwrap_or_default();
        let deleted = resp.deleted.unwrap_or_default();
        let corrected = new.counts.corrected + deleted.counts.corrected;
        let skipped = new.counts.skipped + deleted.counts.skipped;
        if corrected + skipped > 0 {
            log::warn!(
                "Ip-scoped subnets in sync: treated {} from lists as ranges, skipped {} from other or missing origins",
                corrected, skipped
            );
        }

        let now = now_millis(self);
        new.set_range_expiry(now);
        stats.new = new.counts;
        stats.deleted = deleted.counts;
        for (key, width, add, remove) in [
            (RANGES_V4_KEY, RANGE_V4_RECORD, new.v4, deleted.v4),
            (RANGES_V6_KEY, RANGE_V6_RECORD, new.v6, deleted.v6),
        ] {
            if !self.update_range_blob(key, width, &add, &remove, now, stats) {
                return Err(if stats.capped > 0 {
                    "cap"
                } else {
                    "range_write"
                });
            }
        }

        // Stable sorting applies the last operation per ID. Skip deletions on
        // full snapshots because the exact-IP index reconciles absent hosts
        let mut ip_updates = if self.pending_startup || deleted.ips.is_empty() {
            new.ips
        } else {
            let mut updates = deleted.ips;
            updates.extend(new.ips);
            updates
        };
        if !self.apply_ip_updates(&mut ip_updates, now, stats) {
            return Err("ip_write");
        }
        if self.pending_startup {
            if !stats.record_write(self.set_shared_data(STARTUP_DONE_KEY, Some(&[1u8]), None)) {
                return Err("startup");
            }
            log::info!("Startup decision pull complete; other workers will sync incrementally");
        }
        Ok(())
    }
}

impl Context for CrowdSecPlugin {
    fn on_http_call_response(&mut self, token: u32, headers: usize, body: usize, _trailers: usize) {
        if self.pending_token != Some(token) {
            return;
        }
        self.finish_sync(Ok((headers, body)));
        self.recheck_connections();
    }
}

impl RootContext for CrowdSecPlugin {
    fn on_configure(&mut self, _configuration_size: usize) -> bool {
        self.network = self
            .get_property(vec!["plugin_root_id"])
            .is_some_and(|id| id == NETWORK_ROOT_ID.as_bytes());
        match self.get_plugin_configuration() {
            Some(config_bytes) => {
                match serde_json::from_slice::<Config>(&config_bytes) {
                    Ok(mut config) => {
                        config.apply_environment(|name| std::env::var(name).ok());

                        // Drop unusable trusted_ips entries rather than carrying them
                        // into the trust check: an empty or unparseable entry can match
                        // an odd source address and hand X-Forwarded-For control to an
                        // untrusted peer. Dropping one only means XFF stops being
                        // honoured for that proxy, which fails closed.
                        config.crowdsec.trusted_ips.retain(|entry| {
                            let valid = encode_range(entry).is_some();
                            if !valid {
                                log::error!("Ignoring invalid trusted_ips entry: {:?}", entry);
                            }
                            valid
                        });

                        // Refuse to load on a configuration that cannot work. Left to run,
                        // an enabled feature with no cluster or key fails every dispatch,
                        // which means either a total outage (fail_open: false) or a
                        // silently disabled WAF (fail_open: true) - both discovered in
                        // production rather than at deploy time.
                        if config.crowdsec.lapi.enabled {
                            if config.crowdsec.lapi.cluster.is_empty() {
                                log::error!("lapi.enabled is true but lapi.cluster is empty");
                                return false;
                            }
                            if config.crowdsec.lapi.key.is_empty() {
                                log::error!(
                                    "lapi.enabled is true but no API key was given in config or CROWDSEC_LAPI_KEY"
                                );
                                return false;
                            }
                            if config.crowdsec.lapi.sync_freq == 0 {
                                // set_tick_period(0) disables the tick outright, so the
                                // plugin would load, log success and never sync a decision
                                log::error!("lapi.sync_freq must be greater than 0");
                                return false;
                            }
                        }
                        if !self.network && config.crowdsec.appsec.enabled {
                            if config.crowdsec.appsec.cluster.is_empty() {
                                log::error!("appsec.enabled is true but appsec.cluster is empty");
                                return false;
                            }
                            if config.crowdsec.appsec.key.is_empty() {
                                log::error!(
                                    "appsec.enabled is true but no API key was given in config or CROWDSEC_APPSEC_KEY"
                                );
                                return false;
                            }
                            if config.crowdsec.appsec.forward_body
                                && config.crowdsec.appsec.max_body_size_kb == 0
                            {
                                // Would dispatch immediately with an empty body, i.e.
                                // forward_body silently does nothing
                                log::error!(
                                    "appsec.forward_body is true but appsec.max_body_size_kb is 0"
                                );
                                return false;
                            }
                        }

                        log::warn!(
                            "CrowdSec Plugin loading:\n\
                            \tNetwork filter: {}\n\
                            \tLAPI cluster: {}\n\
                            \tLAPI enabled: {}\n\
                            \tLAPI FailOpen: {}\n\
                            \tLAPI sync_freq: {}\n\
                            \tAppSec cluster: {}\n\
                            \tAppsec enabled: {}\n\
                            \tAppsec FailOpen: {}\n\
                            \tAppsec ForwardBody: {}\n\
                            \tAppsec MaxBodySizeKB: {}\n\
                            \tTrustedIPs: {}\n",
                            self.network,
                            config.crowdsec.lapi.cluster,
                            config.crowdsec.lapi.enabled,
                            config.crowdsec.lapi.fail_open,
                            config.crowdsec.lapi.sync_freq,
                            config.crowdsec.appsec.cluster,
                            !self.network && config.crowdsec.appsec.enabled,
                            config.crowdsec.appsec.fail_open,
                            config.crowdsec.appsec.forward_body,
                            config.crowdsec.appsec.max_body_size_kb,
                            config.crowdsec.trusted_ips.join(", "),
                        );

                        // Schedule periodic sync
                        self.set_tick_period(Duration::from_secs(1));

                        self.config = Some(config);
                        true
                    }
                    Err(e) => {
                        log::error!("failed to parse config: {:?}", e);
                        false
                    }
                }
            }
            None => {
                log::error!("failed to get config");
                false
            }
        }
    }

    fn on_tick(&mut self) {
        self.recheck_connections();
        self.sync_decisions();
    }

    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(CrowdSecHttpContext::new(
            self.config.as_ref()?.clone(),
            context_id,
            self.registry.clone(),
            Rc::clone(&self.ranges),
        )))
    }

    fn create_stream_context(&self, context_id: u32) -> Option<Box<dyn StreamContext>> {
        Some(Box::new(CrowdSecNetworkContext::new(
            self.config.as_ref()?.crowdsec.lapi.clone(),
            context_id,
            self.registry.clone(),
            Rc::clone(&self.ranges),
        )))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(if self.network {
            ContextType::StreamContext
        } else {
            ContextType::HttpContext
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    fn ban(scope: &str, value: &str) -> Decision {
        Decision {
            id: 0,
            origin: None,
            scope: scope.to_string(),
            value: value.to_string(),
            scenario: "test".to_string(),
            decision_type: "ban".to_string(),
            duration: "1h".to_string(),
        }
    }

    #[test]
    fn host_prefixes_share_the_canonical_exact_key() {
        for (host, cidr) in [
            ("192.0.2.99", "192.0.2.99/32"),
            ("192.0.2.99", "::ffff:192.0.2.99/128"),
            ("2001:db8::1", "2001:0DB8:0:0:0:0:0:1/128"),
        ] {
            for scope in ["iP", "Range"] {
                let Target::IP(ip) = ban(scope, cidr).classify() else {
                    panic!("expected an exact match for {cidr}");
                };
                assert_eq!(ip_key(ip), format!("ip3:{host}"));
                assert_eq!(ban("Ip", host).classify(), Target::IP(ip));
            }
        }
    }

    #[test]
    fn only_list_origins_can_supply_subnets_under_ip() {
        let mut warnings = DecisionCounts::default();
        for (alias, network) in [
            ("192.0.2.99/24", "192.0.2.0/24"),
            ("2001:db8::1/32", "2001:db8::/32"),
            ("10.0.0.1/0", "0.0.0.0/0"),
            ("::1/0", "::/0"),
        ] {
            let expected = warnings.classify(&ban("Range", network));
            assert!(matches!(expected, Target::Range(..)));
            let mut decision = ban("iP", alias);
            assert_eq!(warnings.classify(&decision), Target::ScopeMismatch);
            decision.origin = Some(Origin::Other);
            assert_eq!(warnings.classify(&decision), Target::ScopeMismatch);
            decision.origin = Some(Origin::Lists);
            assert_eq!(warnings.classify(&decision), expected);
        }
        assert_eq!(warnings.corrected, 4);
        assert_eq!(warnings.skipped, 8);
    }

    #[test]
    fn invalid_cidrs_never_become_host_bans() {
        for value in [
            "192.0.2.1/33",
            "::/129",
            "bad/24",
            "192.0.2.1/",
            "::/+0",
            "::1/2/3",
            "1.2.3.4::/0",
            "bad",
            "192.0.2.1/+32",
            "::/256",
        ] {
            let mut decision = ban("ip", value);
            decision.origin = Some(Origin::Lists);
            assert_eq!(decision.classify(), Target::Invalid, "{value}");
        }
        assert_eq!(ban("Country", "10.0.0.0/8").classify(), Target::Unsupported);
    }

    fn host_update(ip: IpAddr, decision: &Decision, ttl_ms: Option<u64>) -> IPUpdate {
        IPUpdate {
            ip,
            id: decision.host_id(),
            ttl_ms,
            scenario: decision.scenario.clone(),
        }
    }

    #[test]
    fn host_aliases_without_ids_can_be_deleted_independently() {
        let bare = ban("Ip", "192.0.2.1");
        let host = ban("Ip", "192.0.2.1/32");
        let range = ban("Range", "192.0.2.1/32");
        let ip = bare.value.parse().unwrap();
        let data = merge_ip_bans(
            &[],
            &[
                host_update(ip, &range, Some(30)),
                host_update(ip, &host, Some(20)),
                host_update(ip, &bare, Some(10)),
            ],
            0,
        );
        let data = merge_ip_bans(&data, &[host_update(ip, &host, None)], 1);
        assert_eq!(
            ip_bans(&data).map(|ban| ban.0).collect::<Vec<_>>(),
            [30, 10]
        );
        assert!(merge_ip_bans(&data, &[host_update(ip, &range, None)], 10).is_empty());
    }

    #[test]
    fn exact_bans_refresh_and_expire_by_decision_id() {
        let mut first = ban("Ip", "2001:db8::1/128");
        first.id = 1;
        let mut second = ban("Ip", "2001:db8::1/128");
        second.id = 2;
        let ip = "2001:db8::1".parse().unwrap();
        let data = merge_ip_bans(
            &[],
            &[
                host_update(ip, &first, Some(10)),
                host_update(ip, &second, Some(20)),
            ],
            0,
        );
        let data = merge_ip_bans(
            &data,
            &[
                host_update(ip, &first, None),
                host_update(ip, &first, Some(29)),
            ],
            1,
        );
        assert_eq!(ip_bans(&data).count(), 2);
        let data = merge_ip_bans(&data, &[host_update(ip, &second, None)], 2);
        assert_eq!(ip_bans(&data).collect::<Vec<_>>(), [(30, 1, &b"test"[..])]);
        for len in 0..data.len() {
            assert!(ip_bans(&data[..len]).next().is_none());
        }
    }

    #[test]
    fn stage_mixed_decisions_without_losing_order_or_ttl() {
        let response = serde_json::from_slice::<DecisionsResponse>(
            br#"{
            "deleted":[
                {"type":"captcha","scope":"ip","value":"1.2.3.4","scenario":""},
                {"type":"ban","scope":"Range","value":"10.0.0.1/8","scenario":""}
            ],
            "new":[
                {"type":"Ban","scope":"Ip","value":"1.2.3.4/32","id":23,"scenario":"a\u002fb","duration":"2s"},
                {"type":"ban","scope":"Ip","origin":"lists","value":"2001:db8::1/32","scenario":""},
                {"type":"ban","scope":"Ip","value":"1.2.3.4","scenario":"","duration":"0"},
                {"type":"captcha","scope":"Ip","value":"1.2.3.4","scenario":""}
            ]
        }"#,
        )
        .unwrap();
        let mut new = response.new.unwrap();
        assert_eq!((new.counts.ip4, new.counts.range6), (1, 1));
        assert_eq!((new.counts.expired, new.counts.unsupported), (1, 1));
        assert_eq!(new.ips.len(), 1);
        assert_eq!(new.ips[0].ip.to_string(), "1.2.3.4");
        assert_eq!(new.ips[0].id, 23);
        assert_eq!(new.ips[0].scenario, "a/b");
        assert_eq!(new.ips[0].ttl_ms, Some(2000));
        assert_eq!(new.counts.corrected, 1);
        new.set_range_expiry(1000);
        assert_eq!(
            new.v6,
            [with_expiry(
                3_601_000,
                &encode_range("2001:db8::/32").unwrap().1
            )]
        );
        let deleted = response.deleted.unwrap();
        assert_eq!((deleted.counts.range4, deleted.counts.unsupported), (1, 1));
        assert!(deleted.ips.is_empty());
        assert_eq!(deleted.v4, [encode_range("10.0.0.0/8").unwrap().1]);
    }

    #[test]
    fn stage_requires_a_complete_response() {
        let empty = serde_json::from_slice::<DecisionsResponse>(br#"{"new":null}"#).unwrap();
        assert!(empty.new.is_none() && empty.deleted.is_none());
        for body in [
            br#"{"new":[{"type":"ban","scope":"Ip","value":"1.2.3.4","scenario":"x"}],"deleted":["#
                .as_slice(),
            br#"{"deleted":[{"type":"ban","scope":"Ip","value":"1.2.3.4"}]}"#,
            br#"{"new":[]} trailing"#,
        ] {
            assert!(serde_json::from_slice::<DecisionsResponse>(body).is_err());
        }
    }

    fn subnet_record(width: usize, id: usize, expiry: u64) -> Vec<u8> {
        let text = if width == RANGE_V4_RECORD {
            format!("10.{}.{}.1/24", id / 256, id % 256)
        } else {
            format!("2001:db8:{id:x}::1/48")
        };
        with_expiry(expiry, &encode_range(&text).unwrap().1)
    }

    // Retain the pre-index algorithm as an independent oracle for behavior and timing
    fn linear_merge(
        existing: &[u8],
        width: usize,
        add: &[Vec<u8>],
        remove: &[Vec<u8>],
        now: u64,
        limit: usize,
    ) -> RangeUpdate {
        let mut records: Vec<_> = existing.chunks_exact(width).collect();
        let before = records.len();
        records.retain(|record| {
            let (expires, cidr) = split_expiry(record).unwrap();
            expires > now && !remove.iter().any(|key| key == cidr)
        });
        let dropped = before - records.len();
        let mut capped = 0;
        for record in add {
            let Some((_, key)) = split_expiry(record) else {
                continue;
            };
            if let Some(pos) = records
                .iter()
                .position(|row| split_expiry(row).unwrap().1 == key)
            {
                records[pos] = record;
            } else if limit != 0 && records.len() >= limit {
                capped += 1;
            } else {
                records.push(record);
            }
        }
        RangeUpdate {
            count: records.len(),
            blob: records.concat(),
            dropped,
            capped,
        }
    }

    #[test]
    fn indexed_merge_preserves_order_expiry_and_normalized_identity() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            let row = |id, expiry| subnet_record(width, id, expiry);
            let mut existing = [row(0, 10), row(1, 11), row(2, 20), row(3, 30)].concat();
            existing.push(0);
            let alias = if width == RANGE_V4_RECORD {
                "10.0.1.254/24"
            } else {
                "2001:db8:1::ff/48"
            };
            let remove = vec![encode_range(alias).unwrap().1];
            let add = vec![row(1, 50), row(2, 60), row(4, 70), row(2, 80), vec![0]];
            let update =
                merge_range_records(&existing, width, &add, &remove, 10, MAX_RANGE_DECISIONS);
            assert_eq!(
                update.blob,
                [row(2, 80), row(3, 30), row(1, 50), row(4, 70)].concat()
            );
            assert_eq!(update.dropped, 2);
            assert_eq!(update.capped, 0);
            for adds in [&add[..], &[]] {
                for deletes in [&remove[..], &[]] {
                    for limit in [0, 2, 3, MAX_RANGE_DECISIONS] {
                        let expected = linear_merge(&existing, width, adds, deletes, 10, limit);
                        let actual =
                            merge_range_records(&existing, width, adds, deletes, 10, limit);
                        assert_eq!(actual.blob, expected.blob);
                        assert_eq!(actual.count, expected.count);
                        assert_eq!(actual.dropped, expected.dropped);
                        assert_eq!(actual.capped, expected.capped);
                    }
                }
            }
        }
    }

    #[test]
    fn indexed_merge_refreshes_after_overflow_and_reuses_freed_slots() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            let mut rows: Vec<_> = (0..MAX_RANGE_DECISIONS)
                .map(|i| subnet_record(width, i, 20))
                .collect();
            let existing = rows.concat();
            let add = [
                subnet_record(width, 0, 30),
                subnet_record(width, MAX_RANGE_DECISIONS, 40),
                subnet_record(width, 1, 50),
            ];
            rows[0] = add[0].clone();
            rows[1] = add[2].clone();
            let update = merge_range_records(&existing, width, &add, &[], 10, MAX_RANGE_DECISIONS);
            assert_eq!(update.capped, 1);
            assert_eq!(update.blob, rows.concat());
            let remove = [split_expiry(&rows[2]).unwrap().1.to_vec()];
            let update =
                merge_range_records(&existing, width, &add, &remove, 10, MAX_RANGE_DECISIONS);
            rows.remove(2);
            rows.push(add[1].clone());
            assert_eq!(update.capped, 0);
            assert_eq!(update.blob, rows.concat());
        }
    }

    #[test]
    #[ignore = "run with cargo test --release bench_range_merge -- --ignored --nocapture"]
    fn bench_range_merge() {
        for width in [RANGE_V4_RECORD, RANGE_V6_RECORD] {
            for n in [16, 256, 1024, 4096] {
                let rows: Vec<_> = (0..n).map(|i| subnet_record(width, i, 20)).collect();
                let blob = rows.concat();
                let refresh: Vec<_> = (0..n).rev().map(|i| subnet_record(width, i, 40)).collect();
                let remove: Vec<_> = rows
                    .iter()
                    .map(|r| split_expiry(r).unwrap().1.to_vec())
                    .collect();
                for (name, old, add, del) in [
                    ("insert", &[][..], &rows[..], &[][..]),
                    ("refresh", &blob[..], &refresh[..], &[][..]),
                    ("remove", &blob[..], &[][..], &remove[..]),
                    ("mixed", &blob[..], &refresh[..], &remove[..n / 2]),
                ] {
                    let original = linear_merge(old, width, add, del, 10, MAX_RANGE_DECISIONS);
                    let indexed =
                        merge_range_records(old, width, add, del, 10, MAX_RANGE_DECISIONS);
                    assert_eq!(original.blob, indexed.blob);
                    assert_eq!(original.dropped, indexed.dropped);
                    assert_eq!(original.capped, indexed.capped);
                    let mut times = Vec::new();
                    for merge in [linear_merge, merge_range_records] {
                        let mut samples = [0; 7];
                        let repeats = 4096 / n;
                        for sample in &mut samples {
                            let start = Instant::now();
                            for _ in 0..repeats {
                                black_box(merge(
                                    black_box(old),
                                    width,
                                    add,
                                    del,
                                    10,
                                    MAX_RANGE_DECISIONS,
                                ));
                            }
                            *sample = start.elapsed().as_nanos() / repeats as u128;
                        }
                        samples.sort_unstable();
                        times.push(samples[3]);
                    }
                    println!("merge {width} {n} {name} {} {} ns", times[0], times[1]);
                }
            }
        }
    }

    fn range_record(ipv6: bool, index: u32, expires_at: u64) -> Vec<u8> {
        let cidr = if ipv6 {
            format!("2001:db8::{index:x}/128")
        } else {
            format!(
                "10.{}.{}.{}/32",
                index >> 16,
                (index >> 8) & 255,
                index & 255
            )
        };
        let (_, encoded) = encode_range(&cidr).unwrap();
        with_expiry(expires_at, &encoded)
    }

    #[test]
    fn default_raised_and_unlimited_range_limits_cover_both_address_families() {
        for ipv6 in [false, true] {
            let width = if ipv6 {
                RANGE_V6_RECORD
            } else {
                RANGE_V4_RECORD
            };
            let add: Vec<_> = (0..4097).map(|i| range_record(ipv6, i, 100)).collect();
            for (limit, count, capped) in [
                (MAX_RANGE_DECISIONS, 4096, 1),
                (8192, 4097, 0),
                (0, 4097, 0),
            ] {
                let update = merge_range_records(&[], width, &add, &[], 1, limit);
                assert_eq!(update.count, count);
                assert_eq!(update.capped, capped);
                assert_eq!(update.blob, add[..count].concat());
            }
        }
    }

    #[test]
    fn range_limit_is_independent_for_each_family() {
        for ipv6 in [false, true] {
            let width = if ipv6 {
                RANGE_V6_RECORD
            } else {
                RANGE_V4_RECORD
            };
            let add: Vec<_> = (0..3).map(|i| range_record(ipv6, i, 100)).collect();
            let update = merge_range_records(&[], width, &add, &[], 1, 2);
            assert_eq!(update.count, 2);
            assert_eq!(update.capped, 1);
            assert_eq!(update.blob, add[..2].concat());
        }
    }

    #[test]
    fn expiry_and_deletion_free_space_before_enforcing_the_range_cap() {
        for ipv6 in [false, true] {
            let width = if ipv6 {
                RANGE_V6_RECORD
            } else {
                RANGE_V4_RECORD
            };
            let existing: Vec<_> = (0..3)
                .map(|i| range_record(ipv6, i, if i == 0 { 10 } else { 100 }))
                .collect();
            let remove = vec![split_expiry(&existing[1]).unwrap().1.to_vec()];
            let add = vec![range_record(ipv6, 3, 100)];
            let update = merge_range_records(&existing.concat(), width, &add, &remove, 10, 2);
            assert_eq!(update.dropped, 2);
            assert_eq!(update.capped, 0);
            assert_eq!(update.blob, [existing[2].clone(), add[0].clone()].concat());
        }
    }

    #[test]
    fn refresh_at_capacity_is_not_lost_after_an_overflowing_addition() {
        for ipv6 in [false, true] {
            let width = if ipv6 {
                RANGE_V6_RECORD
            } else {
                RANGE_V4_RECORD
            };
            let existing = [range_record(ipv6, 0, 100), range_record(ipv6, 1, 100)];
            let add = vec![range_record(ipv6, 2, 200), range_record(ipv6, 0, 300)];
            let update = merge_range_records(&existing.concat(), width, &add, &[], 1, 2);
            assert_eq!(update.capped, 1);
            assert_eq!(update.count, 2);
            assert_eq!(update.blob, [add[1].clone(), existing[1].clone()].concat());
        }
    }

    #[test]
    fn lowering_the_range_limit_preserves_existing_valid_bans() {
        for ipv6 in [false, true] {
            let width = if ipv6 {
                RANGE_V6_RECORD
            } else {
                RANGE_V4_RECORD
            };
            let existing: Vec<_> = (0..3).map(|i| range_record(ipv6, i, 100)).collect();
            let add = vec![range_record(ipv6, 3, 100)];
            let update = merge_range_records(&existing.concat(), width, &add, &[], 1, 1);
            assert_eq!(update.capped, 1);
            assert_eq!(update.count, 3);
            assert_eq!(update.blob, existing.concat());
        }
    }

    #[test]
    fn test_lapi_request_authority() {
        let mut config: LAPIConfig =
            serde_json::from_slice(br#"{"cluster":"lapi","key":"test-key"}"#).unwrap();
        for host in ["", "lapi.example.com", "lapi.example.com:8443"] {
            config.host = host.to_string();
            for startup in [true, false] {
                let headers = lapi_request_headers(&config, startup);
                assert!(headers.contains(&(":authority", host)));
                assert!(headers.contains(&("X-Api-Key", "test-key")));
                assert!(headers.contains(&(
                    ":path",
                    if startup {
                        "/v1/decisions/stream?startup=true"
                    } else {
                        "/v1/decisions/stream"
                    }
                )));
            }
        }
    }

    #[test]
    fn root_context_selects_http_or_network_without_a_mode_field() {
        let mut root = CrowdSecPlugin::new(1);
        assert_eq!(root.get_type(), Some(ContextType::HttpContext));
        root.network = true;
        assert_eq!(root.get_type(), Some(ContextType::StreamContext));
    }

    #[test]
    fn partial_sync_excludes_expected_skips_but_includes_write_failures() {
        let mut stats = SyncStats {
            new: DecisionCounts {
                unsupported: 1,
                expired: 1,
                default_ttl: 1,
                ..DecisionCounts::default()
            },
            ..SyncStats::default()
        };
        assert!(stats.record_write(Ok(())));
        assert!(!stats.partial());
        assert!(!stats.record_write(Err(Status::CasMismatch)));
        assert!(stats.partial());
        assert!(!stats.record_write(Err(Status::InternalFailure)));
        assert_eq!((stats.cas_conflicts, stats.write_errors), (1, 1));
        assert!(SyncStats {
            deleted: DecisionCounts {
                invalid: 1,
                ..DecisionCounts::default()
            },
            ..SyncStats::default()
        }
        .partial());
        assert!(SyncStats {
            capped: 1,
            ..SyncStats::default()
        }
        .partial());
    }

    #[test]
    fn test_parse_go_duration_typical_lapi_values() {
        assert_eq!(parse_go_duration_ms("3h59m57s"), Some(14_397_000));
        assert_eq!(parse_go_duration_ms("29m57s"), Some(1_797_000));
        assert_eq!(parse_go_duration_ms("4h"), Some(14_400_000));
        assert_eq!(parse_go_duration_ms("30m"), Some(1_800_000));
        assert_eq!(parse_go_duration_ms("90s"), Some(90_000));
    }

    #[test]
    fn test_parse_go_duration_negative_means_elapsed() {
        // LAPI reports already-expired decisions with a negative duration
        assert_eq!(parse_go_duration_ms("-52m11s"), Some(-3_131_000));
        assert!(parse_go_duration_ms("-1s").unwrap() < 0);
    }

    #[test]
    fn test_parse_go_duration_fractional_and_small_units() {
        assert_eq!(parse_go_duration_ms("1m30.5s"), Some(90_500));
        assert_eq!(parse_go_duration_ms("1.5s"), Some(1_500));
        assert_eq!(parse_go_duration_ms("250ms"), Some(250));
        assert_eq!(parse_go_duration_ms("3h59m58.123456789s"), Some(14_398_123));
        assert_eq!(parse_go_duration_ms("500us"), Some(0));
        assert_eq!(parse_go_duration_ms("500\u{b5}s"), Some(0));
        assert_eq!(parse_go_duration_ms("1000000ns"), Some(1));
    }

    #[test]
    fn test_parse_go_duration_zero() {
        assert_eq!(parse_go_duration_ms("0"), Some(0));
        assert_eq!(parse_go_duration_ms("0s"), Some(0));
    }

    #[test]
    fn test_parse_go_duration_rejects_garbage() {
        // Unparseable durations fall back to a bounded default rather than being
        // treated as permanent, so they must be reported as None not silently zero
        assert!(parse_go_duration_ms("").is_none());
        assert!(parse_go_duration_ms("forever").is_none());
        assert!(parse_go_duration_ms("12").is_none());
        assert!(parse_go_duration_ms("3d").is_none());
        assert!(parse_go_duration_ms("h").is_none());
    }
}
