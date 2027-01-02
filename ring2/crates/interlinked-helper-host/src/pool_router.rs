//! Multi-helper pool router with least-loaded scheduling, per-kind concurrency
//! caps, automatic crash quarantine via [`HelperBlocklist`], and health snapshots.

use std::collections::{BTreeMap, HashMap};

use crate::protocol::{HelperError, HelperKind};
use crate::supervisor::{CrashRecord, HelperBlocklist, MAX_CONSECUTIVE_CRASHES};

/// Operational state of a registered helper pool slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperSlotState {
    Ready,
    Busy,
    Quarantined,
}

/// Concurrency configuration for [`HelperPoolRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperPoolConfig {
    pub max_concurrent_per_kind: usize,
}

impl Default for HelperPoolConfig {
    fn default() -> Self {
        Self {
            max_concurrent_per_kind: 4,
        }
    }
}

/// Point-in-time health record for a single helper pool slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSlotStatus {
    pub slot_id: String,
    pub kind: HelperKind,
    pub in_flight: usize,
    pub state: HelperSlotState,
    pub consecutive_crashes: u32,
}

/// Aggregate health snapshot across all registered helper pool slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperPoolHealthSnapshot {
    pub total_slots: usize,
    pub ready_slots: usize,
    pub busy_slots: usize,
    pub quarantined_slots: usize,
    pub slots: Vec<HelperSlotStatus>,
}

#[derive(Debug, Clone)]
struct SlotEntry {
    kind: HelperKind,
    in_flight: usize,
}

/// Routes requests across registered helper slots using least-loaded selection,
/// per-kind concurrency limits, and automatic [`HelperBlocklist`] quarantine.
#[derive(Debug, Clone)]
pub struct HelperPoolRouter {
    config: HelperPoolConfig,
    slots: BTreeMap<String, SlotEntry>,
    active_by_kind: HashMap<HelperKind, usize>,
    blocklist: HelperBlocklist,
}

impl HelperPoolRouter {
    /// Creates an empty [`HelperPoolRouter`] with the supplied configuration.
    #[must_use]
    pub fn new(config: HelperPoolConfig) -> Self {
        Self {
            config,
            slots: BTreeMap::new(),
            active_by_kind: HashMap::new(),
            blocklist: HelperBlocklist::new(),
        }
    }

    /// Registers a new helper slot under `slot_id` and `kind`.
    pub fn register_slot(&mut self, slot_id: &str, kind: HelperKind) -> Result<(), HelperError> {
        if slot_id.trim().is_empty() {
            return Err(HelperError::InvalidRequest(
                "helper slot_id must not be empty".to_string(),
            ));
        }
        if self.slots.contains_key(slot_id) {
            return Err(HelperError::InvalidRequest(format!(
                "helper slot '{slot_id}' is already registered"
            )));
        }
        self.slots
            .insert(slot_id.to_string(), SlotEntry { kind, in_flight: 0 });
        self.active_by_kind.entry(kind).or_insert(0);
        Ok(())
    }

    /// Selects and reserves the least-loaded non-quarantined slot for `kind`.
    ///
    /// Fails closed when the per-kind concurrency cap is reached, no slots of
    /// `kind` exist, or all matching slots are quarantined.
    pub fn acquire_slot(&mut self, kind: HelperKind) -> Result<String, HelperError> {
        let active = self.active_by_kind.get(&kind).copied().unwrap_or(0);
        if self.config.max_concurrent_per_kind == 0 || active >= self.config.max_concurrent_per_kind
        {
            return Err(HelperError::InvalidRequest(format!(
                "helper kind '{}' reached concurrency cap ({}/{})",
                kind.as_str(),
                active,
                self.config.max_concurrent_per_kind
            )));
        }

        let selected_id = self.select_least_loaded_slot(kind)?;
        let entry = self.slots.get_mut(&selected_id).ok_or_else(|| {
            HelperError::InvalidRequest(format!("helper slot '{selected_id}' disappeared"))
        })?;
        entry.in_flight = entry.in_flight.saturating_add(1);
        *self.active_by_kind.entry(kind).or_insert(0) = active.saturating_add(1);
        Ok(selected_id)
    }

    fn select_least_loaded_slot(&self, kind: HelperKind) -> Result<String, HelperError> {
        let mut best: Option<(&str, usize)> = None;
        let mut quarantined_sample: Option<&str> = None;

        for (slot_id, entry) in &self.slots {
            if entry.kind != kind {
                continue;
            }
            if self.blocklist.is_blocklisted(slot_id) {
                quarantined_sample.get_or_insert(slot_id.as_str());
                continue;
            }
            let replace = match best {
                None => true,
                Some((_, best_load)) => entry.in_flight < best_load,
            };
            if replace {
                best = Some((slot_id.as_str(), entry.in_flight));
            }
        }

        if let Some((slot_id, _)) = best {
            return Ok(slot_id.to_string());
        }
        if let Some(helper_id) = quarantined_sample {
            return Err(HelperError::HelperBlocklisted {
                helper_id: helper_id.to_string(),
                consecutive_crashes: self
                    .blocklist
                    .consecutive_crashes(helper_id)
                    .max(MAX_CONSECUTIVE_CRASHES),
            });
        }
        Err(HelperError::InvalidRequest(format!(
            "no helper slots registered for kind '{}'",
            kind.as_str()
        )))
    }

    /// Releases an in-flight lease on `slot_id`, updating crash tracking and
    /// auto-quarantining after [`MAX_CONSECUTIVE_CRASHES`] consecutive failures.
    pub fn release_slot(&mut self, slot_id: &str, succeeded: bool) -> Result<(), HelperError> {
        let kind = {
            let entry = self.slots.get_mut(slot_id).ok_or_else(|| {
                HelperError::InvalidRequest(format!("unknown helper slot '{slot_id}'"))
            })?;
            if entry.in_flight == 0 {
                return Err(HelperError::InvalidRequest(format!(
                    "helper slot '{slot_id}' has no in-flight leases to release"
                )));
            }
            entry.in_flight -= 1;
            entry.kind
        };

        if let Some(active) = self.active_by_kind.get_mut(&kind) {
            *active = active.saturating_sub(1);
        }

        if succeeded {
            self.blocklist.record_healthy_run(slot_id);
        } else {
            self.blocklist.record_crash(
                slot_id,
                CrashRecord {
                    exit_code: -1,
                    reason: "helper slot execution failed".to_string(),
                },
            );
        }
        Ok(())
    }

    /// Explicitly clears quarantine and crash streak for a registered `slot_id`.
    pub fn operator_reset_slot(&mut self, slot_id: &str) -> Result<(), HelperError> {
        if !self.slots.contains_key(slot_id) {
            return Err(HelperError::InvalidRequest(format!(
                "unknown helper slot '{slot_id}'"
            )));
        }
        self.blocklist.reset_operator_override(slot_id);
        Ok(())
    }

    /// Returns a deterministic snapshot of all registered helper slots and counts.
    #[must_use]
    pub fn health_snapshot(&self) -> HelperPoolHealthSnapshot {
        let mut ready_slots = 0usize;
        let mut busy_slots = 0usize;
        let mut quarantined_slots = 0usize;
        let mut slots = Vec::with_capacity(self.slots.len());

        for (slot_id, entry) in &self.slots {
            let state = if self.blocklist.is_blocklisted(slot_id) {
                quarantined_slots += 1;
                HelperSlotState::Quarantined
            } else if entry.in_flight > 0 {
                busy_slots += 1;
                HelperSlotState::Busy
            } else {
                ready_slots += 1;
                HelperSlotState::Ready
            };

            slots.push(HelperSlotStatus {
                slot_id: slot_id.clone(),
                kind: entry.kind,
                in_flight: entry.in_flight,
                state,
                consecutive_crashes: self.blocklist.consecutive_crashes(slot_id),
            });
        }

        HelperPoolHealthSnapshot {
            total_slots: slots.len(),
            ready_slots,
            busy_slots,
            quarantined_slots,
            slots,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_to_least_loaded_slot_deterministically() -> Result<(), HelperError> {
        let mut router = HelperPoolRouter::new(HelperPoolConfig {
            max_concurrent_per_kind: 4,
        });
        router.register_slot("ffmpeg-b", HelperKind::CodecHwFfmpeg)?;
        router.register_slot("ffmpeg-a", HelperKind::CodecHwFfmpeg)?;

        let first = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;
        let second = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;
        let third = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;

        assert_eq!(first, "ffmpeg-a");
        assert_eq!(second, "ffmpeg-b");
        assert_eq!(third, "ffmpeg-a");

        router.release_slot(&first, true)?;
        let fourth = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;
        assert_eq!(fourth, "ffmpeg-a");
        Ok(())
    }

    #[test]
    fn enforces_per_kind_concurrency_cap() -> Result<(), HelperError> {
        let mut router = HelperPoolRouter::new(HelperPoolConfig {
            max_concurrent_per_kind: 2,
        });
        router.register_slot("ff-1", HelperKind::CodecHwFfmpeg)?;
        router.register_slot("ff-2", HelperKind::CodecHwFfmpeg)?;
        router.register_slot("dwg-1", HelperKind::DwgAcadrustMpl2)?;

        let s1 = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;
        let s2 = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;
        assert!(matches!(
            router.acquire_slot(HelperKind::CodecHwFfmpeg),
            Err(HelperError::InvalidRequest(_))
        ));

        // Unrelated kind retains its own concurrency budget.
        let dwg = router.acquire_slot(HelperKind::DwgAcadrustMpl2)?;
        assert_eq!(dwg, "dwg-1");

        router.release_slot(&s1, true)?;
        let s3 = router.acquire_slot(HelperKind::CodecHwFfmpeg)?;
        assert_eq!(s3, s1);

        router.release_slot(&s2, true)?;
        router.release_slot(&s3, true)?;
        router.release_slot(&dwg, true)?;
        Ok(())
    }

    #[test]
    fn three_crashes_quarantine_slot_and_operator_reset_restores_it() -> Result<(), HelperError> {
        let mut router = HelperPoolRouter::new(HelperPoolConfig {
            max_concurrent_per_kind: 2,
        });
        router.register_slot("ofx-1", HelperKind::OpenFxNative)?;
        router.register_slot("ofx-2", HelperKind::OpenFxNative)?;

        for _ in 0..MAX_CONSECUTIVE_CRASHES {
            let slot = router.acquire_slot(HelperKind::OpenFxNative)?;
            assert_eq!(slot, "ofx-1");
            router.release_slot(&slot, false)?;
        }

        // Quarantined slot is skipped in favor of healthy peer.
        let routed = router.acquire_slot(HelperKind::OpenFxNative)?;
        assert_eq!(routed, "ofx-2");
        router.release_slot(&routed, true)?;

        // Quarantine peer as well -> pool fails closed with HelperBlocklisted.
        for _ in 0..MAX_CONSECUTIVE_CRASHES {
            let slot = router.acquire_slot(HelperKind::OpenFxNative)?;
            assert_eq!(slot, "ofx-2");
            router.release_slot(&slot, false)?;
        }
        assert!(matches!(
            router.acquire_slot(HelperKind::OpenFxNative),
            Err(HelperError::HelperBlocklisted {
                helper_id,
                consecutive_crashes: MAX_CONSECUTIVE_CRASHES,
            }) if helper_id == "ofx-1"
        ));

        router.operator_reset_slot("ofx-1")?;
        let restored = router.acquire_slot(HelperKind::OpenFxNative)?;
        assert_eq!(restored, "ofx-1");
        router.release_slot(&restored, true)?;
        Ok(())
    }

    #[test]
    fn health_snapshot_reports_ready_busy_and_quarantined_counts() -> Result<(), HelperError> {
        let mut router = HelperPoolRouter::new(HelperPoolConfig {
            max_concurrent_per_kind: 3,
        });
        router.register_slot("s1", HelperKind::AudioSymphoniaMpl2)?;
        router.register_slot("s2", HelperKind::AudioSymphoniaMpl2)?;
        router.register_slot("s3", HelperKind::AudioSymphoniaMpl2)?;

        for _ in 0..MAX_CONSECUTIVE_CRASHES {
            let s = router.acquire_slot(HelperKind::AudioSymphoniaMpl2)?;
            assert_eq!(s, "s1");
            router.release_slot(&s, false)?;
        }

        let busy = router.acquire_slot(HelperKind::AudioSymphoniaMpl2)?;
        assert_eq!(busy, "s2");

        let snap = router.health_snapshot();
        assert_eq!(snap.total_slots, 3);
        assert_eq!(snap.quarantined_slots, 1);
        assert_eq!(snap.busy_slots, 1);
        assert_eq!(snap.ready_slots, 1);

        assert_eq!(snap.slots[0].slot_id, "s1");
        assert_eq!(snap.slots[0].state, HelperSlotState::Quarantined);
        assert_eq!(snap.slots[0].consecutive_crashes, MAX_CONSECUTIVE_CRASHES);
        assert_eq!(snap.slots[1].slot_id, "s2");
        assert_eq!(snap.slots[1].state, HelperSlotState::Busy);
        assert_eq!(snap.slots[1].in_flight, 1);
        assert_eq!(snap.slots[2].slot_id, "s3");
        assert_eq!(snap.slots[2].state, HelperSlotState::Ready);
        assert_eq!(snap.slots[2].in_flight, 0);
        Ok(())
    }

    #[test]
    fn rejects_invalid_pool_operations() -> Result<(), HelperError> {
        let mut router = HelperPoolRouter::new(HelperPoolConfig::default());
        router.register_slot("s1", HelperKind::AudioSymphoniaMpl2)?;

        assert!(
            router
                .register_slot("s1", HelperKind::AudioSymphoniaMpl2)
                .is_err()
        );
        assert!(
            router
                .register_slot(" ", HelperKind::AudioSymphoniaMpl2)
                .is_err()
        );
        assert!(router.release_slot("missing", true).is_err());
        assert!(router.release_slot("s1", true).is_err());
        assert!(router.operator_reset_slot("missing").is_err());
        assert!(
            router
                .acquire_slot(HelperKind::AudioPluginClapVst3)
                .is_err()
        );
        Ok(())
    }
}
