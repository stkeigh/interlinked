//! Bounded Turn Telemetry Ledger & Prompt-Cache / Cost / Latency Summary.
//!
//! Retains the most recent [`MAX_TELEMETRY_SAMPLES`] sanitized turn samples in a fixed-capacity
//! ring buffer while maintaining cumulative saturating counters for lifetime totals, exact
//! cache-hit permille, nearest-rank `p95` latency, failover counts, and 5-hour token projections.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

use interlinked_core::json::JsonValue;

/// Maximum number of recent [`TurnTelemetrySample`] entries retained in memory.
pub const MAX_TELEMETRY_SAMPLES: usize = 512;

/// Maximum byte length allowed for sanitized `provider` and `model` labels.
const MAX_LABEL_BYTES: usize = 64;

/// Number of seconds in a rolling 5-hour quota projection window (`5 * 3600`).
const FIVE_HOURS_SECS: u128 = 18_000;

/// Maximum number of recent turns rendered in [`BrokerTelemetryLedger::to_markdown`].
const MARKDOWN_RECENT_LIMIT: usize = 10;

/// Per-turn telemetry sample recorded by the broker after each provider call completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnTelemetrySample {
    pub turn_index: u64,
    pub provider: String,
    pub model: String,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub output_tokens: u64,
    pub cost_micro_usd: u64,
    pub latency_ms: u64,
    pub failover_triggered: bool,
}

/// Aggregated telemetry snapshot combining lifetime saturating totals with ring-buffer latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerTelemetrySummary {
    pub total_turns: u64,
    pub retained_samples: usize,
    pub cache_hit_ratio_permille: u16,
    pub total_input_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cost_micro_usd: u64,
    pub p95_latency_ms: u64,
    pub failover_count: u64,
    pub projected_5h_tokens: u64,
}

/// Bounded in-memory telemetry ring buffer paired with cumulative saturating lifetime counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrokerTelemetryLedger {
    samples: VecDeque<TurnTelemetrySample>,
    total_turns: u64,
    total_input_tokens: u64,
    total_cache_read_tokens: u64,
    total_cache_write_tokens: u64,
    total_output_tokens: u64,
    total_cost_micro_usd: u64,
    failover_count: u64,
}

impl BrokerTelemetryLedger {
    /// Creates an empty [`BrokerTelemetryLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a completed turn sample.
    ///
    /// Strips control characters and caps `provider` and `model` to 64 UTF-8 bytes, updates
    /// cumulative saturating counters, and evicts the oldest sample if the ring is at
    /// [`MAX_TELEMETRY_SAMPLES`].
    pub fn record_turn(&mut self, mut sample: TurnTelemetrySample) {
        sample.provider = sanitize_label(&sample.provider);
        sample.model = sanitize_label(&sample.model);

        self.total_turns = self.total_turns.saturating_add(1);
        self.total_input_tokens = self.total_input_tokens.saturating_add(sample.input_tokens);
        self.total_cache_read_tokens = self
            .total_cache_read_tokens
            .saturating_add(sample.cache_read_tokens);
        self.total_cache_write_tokens = self
            .total_cache_write_tokens
            .saturating_add(sample.cache_write_tokens);
        self.total_output_tokens = self
            .total_output_tokens
            .saturating_add(sample.output_tokens);
        self.total_cost_micro_usd = self
            .total_cost_micro_usd
            .saturating_add(sample.cost_micro_usd);
        if sample.failover_triggered {
            self.failover_count = self.failover_count.saturating_add(1);
        }

        while self.samples.len() >= MAX_TELEMETRY_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// Computes a [`BrokerTelemetrySummary`] over lifetime counters and retained latency samples.
    ///
    /// Extrapolates `projected_5h_tokens` from cumulative tokens over `window_secs` toward an
    /// 18,000-second window (returning cumulative tokens verbatim when `window_secs == 0`).
    #[must_use]
    pub fn summarize(&self, window_secs: u64) -> BrokerTelemetrySummary {
        let cache_hit_ratio_permille = compute_cache_hit_permille(
            self.total_input_tokens,
            self.total_cache_read_tokens,
            self.total_cache_write_tokens,
        );
        let p95_latency_ms = compute_p95_latency_ms(&self.samples);
        let projected_5h_tokens = compute_projected_5h_tokens(
            self.total_input_tokens,
            self.total_cache_read_tokens,
            self.total_cache_write_tokens,
            self.total_output_tokens,
            window_secs,
        );

        BrokerTelemetrySummary {
            total_turns: self.total_turns,
            retained_samples: self.samples.len(),
            cache_hit_ratio_permille,
            total_input_tokens: self.total_input_tokens,
            total_cache_read_tokens: self.total_cache_read_tokens,
            total_output_tokens: self.total_output_tokens,
            total_cost_micro_usd: self.total_cost_micro_usd,
            p95_latency_ms,
            failover_count: self.failover_count,
            projected_5h_tokens,
        }
    }

    /// Returns up to `limit` most recent retained samples in chronological order.
    #[must_use]
    pub fn recent_samples(&self, limit: usize) -> Vec<TurnTelemetrySample> {
        let skip = self.samples.len().saturating_sub(limit);
        self.samples.iter().skip(skip).cloned().collect()
    }

    /// Serializes the telemetry summary and retained samples into deterministic [`JsonValue`].
    #[must_use]
    pub fn to_json(&self, window_secs: u64) -> JsonValue {
        let summary = self.summarize(window_secs);
        let mut map = BTreeMap::new();
        map.insert("total_turns".to_string(), u64_to_json(summary.total_turns));
        map.insert(
            "retained_samples".to_string(),
            u64_to_json(summary.retained_samples as u64),
        );
        map.insert(
            "cache_hit_ratio_permille".to_string(),
            JsonValue::Int(i64::from(summary.cache_hit_ratio_permille)),
        );
        map.insert(
            "total_input_tokens".to_string(),
            u64_to_json(summary.total_input_tokens),
        );
        map.insert(
            "total_cache_read_tokens".to_string(),
            u64_to_json(summary.total_cache_read_tokens),
        );
        map.insert(
            "total_cache_write_tokens".to_string(),
            u64_to_json(self.total_cache_write_tokens),
        );
        map.insert(
            "total_output_tokens".to_string(),
            u64_to_json(summary.total_output_tokens),
        );
        map.insert(
            "total_cost_micro_usd".to_string(),
            u64_to_json(summary.total_cost_micro_usd),
        );
        map.insert(
            "p95_latency_ms".to_string(),
            u64_to_json(summary.p95_latency_ms),
        );
        map.insert(
            "failover_count".to_string(),
            u64_to_json(summary.failover_count),
        );
        map.insert(
            "projected_5h_tokens".to_string(),
            u64_to_json(summary.projected_5h_tokens),
        );
        map.insert("window_secs".to_string(), u64_to_json(window_secs));

        let recent: Vec<JsonValue> = self.samples.iter().map(sample_to_json).collect();
        map.insert("recent_samples".to_string(), JsonValue::Array(recent));
        JsonValue::Object(map)
    }

    /// Renders a concise deterministic Markdown report of the telemetry summary and recent turns.
    #[must_use]
    pub fn to_markdown(&self, window_secs: u64) -> String {
        let summary = self.summarize(window_secs);
        let pct_whole = summary.cache_hit_ratio_permille / 10;
        let pct_tenth = summary.cache_hit_ratio_permille % 10;
        let usd_whole = summary.total_cost_micro_usd / 1_000_000;
        let usd_frac = summary.total_cost_micro_usd % 1_000_000;

        let mut out = String::new();
        let _ = writeln!(out, "## Broker Telemetry Summary");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Metric | Value |");
        let _ = writeln!(out, "| --- | ---: |");
        let _ = writeln!(out, "| Total Turns | {} |", summary.total_turns);
        let _ = writeln!(
            out,
            "| Retained Samples | {} / {} |",
            summary.retained_samples, MAX_TELEMETRY_SAMPLES
        );
        let _ = writeln!(
            out,
            "| Cache Hit Ratio | {pct_whole}.{pct_tenth}% ({} permille) |",
            summary.cache_hit_ratio_permille
        );
        let _ = writeln!(
            out,
            "| Total Input Tokens | {} |",
            summary.total_input_tokens
        );
        let _ = writeln!(
            out,
            "| Total Cache Read Tokens | {} |",
            summary.total_cache_read_tokens
        );
        let _ = writeln!(
            out,
            "| Total Output Tokens | {} |",
            summary.total_output_tokens
        );
        let _ = writeln!(
            out,
            "| Total Cost | ${usd_whole}.{usd_frac:06} ({} micro-USD) |",
            summary.total_cost_micro_usd
        );
        let _ = writeln!(out, "| p95 Latency | {} ms |", summary.p95_latency_ms);
        let _ = writeln!(out, "| Failover Count | {} |", summary.failover_count);
        let _ = writeln!(
            out,
            "| Projected 5h Tokens (window {window_secs}s) | {} |",
            summary.projected_5h_tokens
        );

        let recent = self.recent_samples(MARKDOWN_RECENT_LIMIT);
        if !recent.is_empty() {
            append_recent_table(&mut out, &recent);
        }
        out
    }
}

fn append_recent_table(out: &mut String, recent: &[TurnTelemetrySample]) {
    let _ = writeln!(out);
    let _ = writeln!(out, "### Recent Turns");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Turn | Provider | Model | In | Cache Read | Out | Latency (ms) | Failover |"
    );
    let _ = writeln!(
        out,
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | --- |"
    );
    for sample in recent {
        let provider = escape_md_cell(&sample.provider);
        let model = escape_md_cell(&sample.model);
        let failover = if sample.failover_triggered {
            "yes"
        } else {
            "no"
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            sample.turn_index,
            provider,
            model,
            sample.input_tokens,
            sample.cache_read_tokens,
            sample.output_tokens,
            sample.latency_ms,
            failover
        );
    }
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|")
}

fn sanitize_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LABEL_BYTES));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_LABEL_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn compute_cache_hit_permille(input: u64, cache_read: u64, cache_write: u64) -> u16 {
    let denom = u128::from(input)
        .saturating_add(u128::from(cache_read))
        .saturating_add(u128::from(cache_write));
    if denom == 0 {
        return 0;
    }
    let num = u128::from(cache_read).saturating_mul(1_000);
    let permille = (num / denom).min(1_000);
    u16::try_from(permille).unwrap_or(1_000)
}

fn compute_p95_latency_ms(samples: &VecDeque<TurnTelemetrySample>) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut latencies: Vec<u64> = samples.iter().map(|s| s.latency_ms).collect();
    latencies.sort_unstable();
    let n = latencies.len();
    let rank = n.saturating_mul(95).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    latencies.get(idx).copied().unwrap_or(0)
}

fn compute_projected_5h_tokens(
    input: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
    window_secs: u64,
) -> u64 {
    let total = u128::from(input)
        .saturating_add(u128::from(cache_read))
        .saturating_add(u128::from(cache_write))
        .saturating_add(u128::from(output));
    let projected = if window_secs == 0 {
        total
    } else {
        total.saturating_mul(FIVE_HOURS_SECS) / u128::from(window_secs)
    };
    u64::try_from(projected).unwrap_or(u64::MAX)
}

fn u64_to_json(value: u64) -> JsonValue {
    JsonValue::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn sample_to_json(sample: &TurnTelemetrySample) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("turn_index".to_string(), u64_to_json(sample.turn_index));
    obj.insert(
        "provider".to_string(),
        JsonValue::Str(sample.provider.clone()),
    );
    obj.insert("model".to_string(), JsonValue::Str(sample.model.clone()));
    obj.insert("input_tokens".to_string(), u64_to_json(sample.input_tokens));
    obj.insert(
        "cache_read_tokens".to_string(),
        u64_to_json(sample.cache_read_tokens),
    );
    obj.insert(
        "cache_write_tokens".to_string(),
        u64_to_json(sample.cache_write_tokens),
    );
    obj.insert(
        "output_tokens".to_string(),
        u64_to_json(sample.output_tokens),
    );
    obj.insert(
        "cost_micro_usd".to_string(),
        u64_to_json(sample.cost_micro_usd),
    );
    obj.insert("latency_ms".to_string(), u64_to_json(sample.latency_ms));
    obj.insert(
        "failover_triggered".to_string(),
        JsonValue::Bool(sample.failover_triggered),
    );
    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sample(
        turn_index: u64,
        latency_ms: u64,
        failover_triggered: bool,
    ) -> TurnTelemetrySample {
        TurnTelemetrySample {
            turn_index,
            provider: "anthropic".to_string(),
            model: "claude-sonnet".to_string(),
            input_tokens: 100,
            cache_read_tokens: 300,
            cache_write_tokens: 100,
            output_tokens: 50,
            cost_micro_usd: 2_500,
            latency_ms,
            failover_triggered,
        }
    }

    #[test]
    fn empty_ledger_summary_is_zeroed() {
        let ledger = BrokerTelemetryLedger::new();
        let summary = ledger.summarize(3_600);
        assert_eq!(summary.total_turns, 0);
        assert_eq!(summary.retained_samples, 0);
        assert_eq!(summary.cache_hit_ratio_permille, 0);
        assert_eq!(summary.total_input_tokens, 0);
        assert_eq!(summary.total_cache_read_tokens, 0);
        assert_eq!(summary.total_output_tokens, 0);
        assert_eq!(summary.total_cost_micro_usd, 0);
        assert_eq!(summary.p95_latency_ms, 0);
        assert_eq!(summary.failover_count, 0);
        assert_eq!(summary.projected_5h_tokens, 0);
        assert!(ledger.recent_samples(10).is_empty());
    }

    #[test]
    fn ring_eviction_preserves_cumulative_lifetime_totals() -> Result<(), String> {
        let mut ledger = BrokerTelemetryLedger::new();
        let total = MAX_TELEMETRY_SAMPLES as u64 + 10;
        for i in 0..total {
            let mut s = make_sample(i, i + 1, i % 100 == 0);
            s.input_tokens = 10;
            s.cache_read_tokens = 20;
            s.cache_write_tokens = 0;
            s.output_tokens = 5;
            s.cost_micro_usd = 100;
            ledger.record_turn(s);
        }

        let summary = ledger.summarize(0);
        assert_eq!(summary.total_turns, total);
        assert_eq!(summary.retained_samples, MAX_TELEMETRY_SAMPLES);
        assert_eq!(summary.total_input_tokens, total * 10);
        assert_eq!(summary.total_cache_read_tokens, total * 20);
        assert_eq!(summary.total_output_tokens, total * 5);
        assert_eq!(summary.total_cost_micro_usd, total * 100);
        assert_eq!(summary.failover_count, 6);
        assert_eq!(summary.projected_5h_tokens, total * 35);

        let recent = ledger.recent_samples(3);
        assert_eq!(recent.len(), 3);
        let first_turn = recent.first().ok_or("missing first recent sample")?;
        let last_turn = recent.last().ok_or("missing last recent sample")?;
        assert_eq!(first_turn.turn_index, total - 3);
        assert_eq!(last_turn.turn_index, total - 1);
        Ok(())
    }

    #[test]
    fn exact_cache_hit_permille_p95_and_projection() {
        let mut ledger = BrokerTelemetryLedger::new();
        // 20 turns with latencies 10, 20, ..., 200 in reversed order so sorting is exercised.
        for i in (1..=20u64).rev() {
            ledger.record_turn(make_sample(i, i * 10, i == 5 || i == 15));
        }

        // Cache hit: 300 / (100 + 300 + 100) = 600 permille.
        // Nearest-rank p95 for n=20: ceil(0.95 * 20) = 19 -> 19th sorted value = 190 ms.
        // Cumulative tokens per turn: 100 + 300 + 100 + 50 = 550; across 20 turns = 11_000.
        // Over 3_600s window -> 11_000 * 18_000 / 3_600 = 55_000 projected 5h tokens.
        let summary = ledger.summarize(3_600);
        assert_eq!(summary.cache_hit_ratio_permille, 600);
        assert_eq!(summary.p95_latency_ms, 190);
        assert_eq!(summary.failover_count, 2);
        assert_eq!(summary.projected_5h_tokens, 55_000);

        // Zero window returns cumulative tokens unextrapolated.
        assert_eq!(ledger.summarize(0).projected_5h_tokens, 11_000);
        // Oversized window (36_000s) scales down cleanly without rounding prematurely to 0.
        assert_eq!(ledger.summarize(36_000).projected_5h_tokens, 5_500);
    }

    #[test]
    fn sanitizes_control_chars_and_caps_labels_to_64_bytes() -> Result<(), String> {
        let mut ledger = BrokerTelemetryLedger::new();
        let dirty_provider = format!("an\x00th\n\r\tro\x1bpic{}", "x".repeat(80));
        let dirty_model = format!("mod\x7fel-{}", "\u{00e9}".repeat(40));

        ledger.record_turn(TurnTelemetrySample {
            turn_index: 1,
            provider: dirty_provider,
            model: dirty_model,
            input_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            output_tokens: 0,
            cost_micro_usd: 0,
            latency_ms: 42,
            failover_triggered: false,
        });

        let recent = ledger.recent_samples(1);
        let sample = recent.first().ok_or("expected one sample")?;
        assert!(sample.provider.starts_with("anthropic"));
        assert!(sample.provider.chars().all(|c| !c.is_control()));
        assert_eq!(sample.provider.len(), MAX_LABEL_BYTES);

        assert!(sample.model.starts_with("model-"));
        assert!(sample.model.chars().all(|c| !c.is_control()));
        assert!(sample.model.len() <= MAX_LABEL_BYTES);
        assert!(sample.model.is_char_boundary(sample.model.len()));
        Ok(())
    }

    #[test]
    fn saturating_counters_never_overflow() {
        let mut ledger = BrokerTelemetryLedger::new();
        ledger.record_turn(TurnTelemetrySample {
            turn_index: 1,
            provider: "p".to_string(),
            model: "m".to_string(),
            input_tokens: u64::MAX - 5,
            cache_read_tokens: u64::MAX - 5,
            cache_write_tokens: 10,
            output_tokens: u64::MAX,
            cost_micro_usd: u64::MAX,
            latency_ms: 100,
            failover_triggered: true,
        });
        ledger.record_turn(TurnTelemetrySample {
            turn_index: 2,
            provider: "p".to_string(),
            model: "m".to_string(),
            input_tokens: 100,
            cache_read_tokens: 100,
            cache_write_tokens: 100,
            output_tokens: 100,
            cost_micro_usd: 100,
            latency_ms: 200,
            failover_triggered: true,
        });

        let summary = ledger.summarize(60);
        assert_eq!(summary.total_input_tokens, u64::MAX);
        assert_eq!(summary.total_cache_read_tokens, u64::MAX);
        assert_eq!(summary.total_output_tokens, u64::MAX);
        assert_eq!(summary.total_cost_micro_usd, u64::MAX);
        assert_eq!(summary.projected_5h_tokens, u64::MAX);
        assert!(summary.cache_hit_ratio_permille <= 1_000);
        assert_eq!(summary.failover_count, 2);
    }

    #[test]
    fn json_and_markdown_outputs_reflect_summary() -> Result<(), String> {
        let mut ledger = BrokerTelemetryLedger::new();
        let mut sample = make_sample(7, 123, true);
        sample.provider = "open|ai".to_string();
        sample.model = "gpt-test".to_string();
        ledger.record_turn(sample);

        let json = ledger.to_json(1_800);
        assert_eq!(json.get("total_turns").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            json.get("retained_samples").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(
            json.get("cache_hit_ratio_permille")
                .and_then(JsonValue::as_i64),
            Some(600)
        );
        assert_eq!(
            json.get("p95_latency_ms").and_then(JsonValue::as_i64),
            Some(123)
        );
        assert_eq!(
            json.get("failover_count").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(
            json.get("projected_5h_tokens").and_then(JsonValue::as_i64),
            Some(5_500)
        );
        let recent = json
            .get("recent_samples")
            .and_then(JsonValue::as_array)
            .ok_or("missing recent_samples array")?;
        assert_eq!(recent.len(), 1);

        let md = ledger.to_markdown(1_800);
        assert!(md.contains("## Broker Telemetry Summary"));
        assert!(md.contains("60.0% (600 permille)"));
        assert!(md.contains("123 ms"));
        assert!(md.contains("5500"));
        assert!(md.contains("open\\|ai"));
        assert!(md.contains("gpt-test"));
        assert!(md.contains("| yes |"));
        Ok(())
    }
}
