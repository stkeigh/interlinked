//! Token-budgeted, secret-redacted Repository Learning Digest (`build_repo_learning_digest`).
//!
//! Compresses a [`RepoKnowledgeGraph`] into prioritized active facts, module-scoped
//! `agentskills.io`-compliant [`SynthesizedRepoSkill`] cards, and deterministic
//! [`DigestTokenSavings`] accounting strictly within `max_tokens` BPE tokens.

use std::collections::{BTreeMap, BTreeSet};

use crate::repo_learner::{
    DistilledFact, DistilledFactKind, RepoKnowledgeGraph, clip_chars, normalize_subject_path,
    redact_secrets, sanitize_single_line,
};
use crate::token_budget::estimate_bpe_tokens;

/// Minimum clamped BPE token budget accepted by [`build_repo_learning_digest`].
pub const MIN_DIGEST_MAX_TOKENS: usize = 64;
/// Maximum character length allowed in synthesized skill YAML frontmatter `name`.
const MAX_SKILL_NAME_CHARS: usize = 48;
/// Maximum character length allowed in synthesized skill YAML frontmatter `description`.
const MAX_SKILL_DESCRIPTION_CHARS: usize = 160;
/// Conservative baseline raw BPE tokens avoided per indexed source file when reading
/// the compressed digest instead of opening raw repository files directly.
pub const ESTIMATED_RAW_TOKENS_PER_SOURCE_FILE: usize = 320;
/// Maximum source paths listed in a synthesized skill header line.
const MAX_SKILL_HEADER_PATHS: usize = 4;
/// Maximum bulleted fact lines included in a single synthesized skill card.
const MAX_SKILL_BULLETS: usize = 6;
/// Maximum character length for a single bullet summary inside a synthesized skill card.
const MAX_SKILL_BULLET_SUMMARY_CHARS: usize = 140;

/// Token-compression accounting comparing raw indexed repository footprint against
/// the emitted [`RepoLearningDigest`].
///
/// Formula:
/// - `raw_estimated_tokens = 0` when `indexed_fact_count == 0 && indexed_source_files == 0`,
///   otherwise `sum(active_fact.token_estimate) + indexed_source_files * ESTIMATED_RAW_TOKENS_PER_SOURCE_FILE`.
/// - `saved_tokens = raw_estimated_tokens.saturating_sub(digest_estimated_tokens)`.
/// - `compression_ratio_permille = (saved_tokens * 1000) / raw_estimated_tokens` in `0..=1000`
///   (representing permille of raw tokens saved; `0` when `raw_estimated_tokens == 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestTokenSavings {
    pub indexed_fact_count: usize,
    pub indexed_source_files: usize,
    pub raw_estimated_tokens: usize,
    pub digest_estimated_tokens: usize,
    pub saved_tokens: usize,
    pub compression_ratio_permille: u32,
}

/// Module-scoped `agentskills.io`-compliant `SKILL.md` card synthesized from
/// secret-redacted repository facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesizedRepoSkill {
    pub name: String,
    pub description: String,
    pub source_paths: Vec<String>,
    pub fact_count: usize,
    pub estimated_tokens: usize,
    pub markdown: String,
}

/// Token-budgeted, secret-redacted architectural digest of a [`RepoKnowledgeGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoLearningDigest {
    pub repo_focus: String,
    pub max_tokens: usize,
    pub used_tokens: usize,
    pub top_facts: Vec<DistilledFact>,
    pub synthesized_skills: Vec<SynthesizedRepoSkill>,
    pub token_savings: DigestTokenSavings,
}

struct ModuleGroup {
    slug: String,
    scope_display: String,
    best_rank: usize,
    total_occurrences: u64,
    facts: Vec<DistilledFact>,
}

/// Builds a deterministic, secret-redacted [`RepoLearningDigest`] strictly within
/// `max_tokens.max(64)` BPE tokens and at most `max_skills` synthesized module skill cards.
///
/// Ranking:
/// - When `focus_query` is `Some(q)` with non-empty trimmed text, ranks active facts via
///   [`RepoKnowledgeGraph::query_hybrid`] and appends any remaining active facts in
///   deterministic fallback order if hybrid hits are sparse.
/// - When `focus_query` is `None` or empty, ranks active facts deterministically by
///   `(occurrences desc, kind_priority desc, created_epoch desc, fact_id asc)`.
#[must_use]
pub fn build_repo_learning_digest(
    graph: &RepoKnowledgeGraph,
    focus_query: Option<&str>,
    max_tokens: usize,
    max_skills: usize,
) -> RepoLearningDigest {
    let effective_max_tokens = max_tokens.max(MIN_DIGEST_MAX_TOKENS);
    let focus_trimmed = focus_query.map(str::trim).unwrap_or("");
    let repo_focus = if focus_trimmed.is_empty() {
        "repository-overview".to_string()
    } else {
        sanitize_single_line(&redact_secrets(focus_trimmed))
    };

    let active_facts = collect_active_facts(graph);
    let raw_estimated_tokens = compute_raw_estimated_tokens(graph, &active_facts);
    let indexed_source_files = count_indexed_source_files(graph, &active_facts);
    let indexed_fact_count = active_facts.len();

    let ranked_sanitized = rank_and_redact_facts(graph, &active_facts, focus_trimmed);

    let (top_facts, synthesized_skills, used_tokens) =
        pack_digest_budget(&ranked_sanitized, effective_max_tokens, max_skills);

    let saved_tokens = raw_estimated_tokens.saturating_sub(used_tokens);
    let compression_ratio_permille = compute_savings_permille(raw_estimated_tokens, saved_tokens);

    RepoLearningDigest {
        repo_focus,
        max_tokens: effective_max_tokens,
        used_tokens,
        top_facts,
        synthesized_skills,
        token_savings: DigestTokenSavings {
            indexed_fact_count,
            indexed_source_files,
            raw_estimated_tokens,
            digest_estimated_tokens: used_tokens,
            saved_tokens,
            compression_ratio_permille,
        },
    }
}

fn collect_active_facts(graph: &RepoKnowledgeGraph) -> Vec<&DistilledFact> {
    graph
        .facts()
        .iter()
        .filter(|fact| fact.valid_until_epoch.is_none())
        .collect()
}

fn count_indexed_source_files(
    graph: &RepoKnowledgeGraph,
    active_facts: &[&DistilledFact],
) -> usize {
    let mut files = BTreeSet::new();
    for path in graph.file_fingerprints().keys() {
        let norm = normalize_subject_path(path);
        if !norm.is_empty() {
            files.insert(norm);
        }
    }
    for fact in active_facts {
        let norm = normalize_subject_path(&fact.subject_path);
        if !norm.is_empty() {
            files.insert(norm);
        }
    }
    files.len()
}

fn compute_raw_estimated_tokens(
    graph: &RepoKnowledgeGraph,
    active_facts: &[&DistilledFact],
) -> usize {
    let indexed_files = count_indexed_source_files(graph, active_facts);
    if active_facts.is_empty() && indexed_files == 0 {
        return 0;
    }
    let fact_tokens: usize = active_facts
        .iter()
        .map(|fact| fact.token_estimate.max(1))
        .fold(0usize, usize::saturating_add);
    let source_tokens = indexed_files.saturating_mul(ESTIMATED_RAW_TOKENS_PER_SOURCE_FILE);
    fact_tokens.saturating_add(source_tokens)
}

fn compute_savings_permille(raw_tokens: usize, saved_tokens: usize) -> u32 {
    if raw_tokens == 0 {
        return 0;
    }
    let ratio = saved_tokens.saturating_mul(1_000) / raw_tokens;
    u32::try_from(ratio.min(1_000)).unwrap_or(1_000)
}

fn rank_and_redact_facts(
    graph: &RepoKnowledgeGraph,
    active_facts: &[&DistilledFact],
    focus_trimmed: &str,
) -> Vec<DistilledFact> {
    if active_facts.is_empty() {
        return Vec::new();
    }

    let mut ordered_refs: Vec<&DistilledFact> = Vec::with_capacity(active_facts.len());
    let mut fallback: Vec<&DistilledFact> = active_facts.to_vec();
    fallback.sort_by(|a, b| compare_facts_fallback(a, b));

    if !focus_trimmed.is_empty() {
        let by_id: BTreeMap<&str, &DistilledFact> = active_facts
            .iter()
            .map(|fact| (fact.fact_id.as_str(), *fact))
            .collect();
        let hits = graph.query_hybrid(focus_trimmed, active_facts.len(), usize::MAX);
        let mut seen = BTreeSet::new();

        for hit in hits {
            if let Some(&fact) = by_id.get(hit.fact_id.as_str())
                && seen.insert(fact.fact_id.as_str())
            {
                ordered_refs.push(fact);
            }
        }
        for fact in fallback {
            if seen.insert(fact.fact_id.as_str()) {
                ordered_refs.push(fact);
            }
        }
    } else {
        ordered_refs = fallback;
    }

    ordered_refs
        .into_iter()
        .map(sanitize_fact_secrets)
        .collect()
}

fn compare_facts_fallback(a: &DistilledFact, b: &DistilledFact) -> std::cmp::Ordering {
    b.occurrences
        .cmp(&a.occurrences)
        .then_with(|| fact_kind_priority(b.kind).cmp(&fact_kind_priority(a.kind)))
        .then_with(|| b.created_epoch.cmp(&a.created_epoch))
        .then_with(|| a.fact_id.cmp(&b.fact_id))
}

const fn fact_kind_priority(kind: DistilledFactKind) -> u8 {
    match kind {
        DistilledFactKind::BugRootCause => 5,
        DistilledFactKind::ArchitectureDecision => 4,
        DistilledFactKind::ConversationLesson => 3,
        DistilledFactKind::HotFilePattern => 2,
        DistilledFactKind::SymbolContract => 1,
    }
}

fn sanitize_fact_secrets(fact: &DistilledFact) -> DistilledFact {
    let clean_path = sanitize_single_line(&redact_secrets(&fact.subject_path));
    let clean_summary = sanitize_single_line(&redact_secrets(&fact.summary));
    let combined = format!("{clean_path}: {clean_summary}");
    let token_estimate = estimate_bpe_tokens(&combined).max(1);

    DistilledFact {
        fact_id: fact.fact_id.clone(),
        kind: fact.kind,
        subject_path: clean_path,
        merkle_hash: fact.merkle_hash,
        created_epoch: fact.created_epoch,
        valid_until_epoch: fact.valid_until_epoch,
        summary: clean_summary,
        token_estimate,
        occurrences: fact.occurrences,
        signature_bits: fact.signature_bits,
    }
}

fn pack_digest_budget(
    ranked_facts: &[DistilledFact],
    max_tokens: usize,
    max_skills: usize,
) -> (Vec<DistilledFact>, Vec<SynthesizedRepoSkill>, usize) {
    if ranked_facts.is_empty() {
        return (Vec::new(), Vec::new(), 0);
    }

    let initial_fact_cap = if max_skills == 0 {
        max_tokens
    } else {
        (max_tokens.saturating_mul(55) / 100).max(16)
    };

    let mut top_facts = Vec::new();
    let mut included_ids = BTreeSet::new();
    let mut used_tokens = 0usize;

    for fact in ranked_facts {
        let next = used_tokens.saturating_add(fact.token_estimate);
        if next <= initial_fact_cap {
            used_tokens = next;
            included_ids.insert(fact.fact_id.clone());
            top_facts.push(fact.clone());
        }
    }

    let skill_source = if top_facts.is_empty() {
        ranked_facts
    } else {
        &top_facts
    };
    let remaining_for_skills = max_tokens.saturating_sub(used_tokens);
    let synthesized_skills =
        synthesize_module_skills(skill_source, max_skills, remaining_for_skills);
    for skill in &synthesized_skills {
        used_tokens = used_tokens.saturating_add(skill.estimated_tokens);
    }

    // Backfill any leftover token budget with remaining high-priority facts.
    for fact in ranked_facts {
        if included_ids.contains(&fact.fact_id) {
            continue;
        }
        let next = used_tokens.saturating_add(fact.token_estimate);
        if next <= max_tokens {
            used_tokens = next;
            included_ids.insert(fact.fact_id.clone());
            top_facts.push(fact.clone());
        }
    }

    (top_facts, synthesized_skills, used_tokens)
}

fn synthesize_module_skills(
    facts: &[DistilledFact],
    max_skills: usize,
    token_budget: usize,
) -> Vec<SynthesizedRepoSkill> {
    if max_skills == 0 || token_budget == 0 || facts.is_empty() {
        return Vec::new();
    }

    let groups = group_facts_by_module(facts);
    let mut skills = Vec::new();
    let mut remaining = token_budget;

    for group in groups {
        if skills.len() >= max_skills || remaining < 24 {
            break;
        }
        let remaining_slots = max_skills.saturating_sub(skills.len()).max(1);
        let per_skill_cap = (remaining / remaining_slots).max(remaining.min(180));
        let skill_cap = per_skill_cap.min(remaining);

        if let Some(skill) = build_module_skill(&group, skill_cap)
            && skill.estimated_tokens <= remaining
        {
            remaining = remaining.saturating_sub(skill.estimated_tokens);
            skills.push(skill);
        }
    }

    skills
}

fn group_facts_by_module(facts: &[DistilledFact]) -> Vec<ModuleGroup> {
    let mut by_slug: BTreeMap<String, ModuleGroup> = BTreeMap::new();

    for (rank_idx, fact) in facts.iter().enumerate() {
        let (slug, scope_display) = module_slug_and_scope(&fact.subject_path);
        let entry = by_slug.entry(slug.clone()).or_insert_with(|| ModuleGroup {
            slug,
            scope_display,
            best_rank: rank_idx,
            total_occurrences: 0,
            facts: Vec::new(),
        });
        entry.best_rank = entry.best_rank.min(rank_idx);
        entry.total_occurrences = entry
            .total_occurrences
            .saturating_add(u64::from(fact.occurrences));
        entry.facts.push(fact.clone());
    }

    let mut groups: Vec<ModuleGroup> = by_slug.into_values().collect();
    groups.sort_by(|a, b| {
        a.best_rank
            .cmp(&b.best_rank)
            .then_with(|| b.total_occurrences.cmp(&a.total_occurrences))
            .then_with(|| a.slug.cmp(&b.slug))
    });
    groups
}

fn module_slug_and_scope(subject_path: &str) -> (String, String) {
    let norm = normalize_subject_path(subject_path);
    let segments: Vec<&str> = norm.split('/').filter(|seg| !seg.is_empty()).collect();

    let (raw_slug, scope_display) = match segments.as_slice() {
        [first, second, ..]
            if matches!(
                *first,
                "crates" | "packages" | "apps" | "services" | "libs" | "modules"
            ) =>
        {
            (sanitize_skill_slug(second), format!("{first}/{second}"))
        }
        [first, _second, ..] => (sanitize_skill_slug(first), (*first).to_string()),
        _ => ("root".to_string(), "repository root".to_string()),
    };

    let clean_slug = if raw_slug.is_empty() {
        "root".to_string()
    } else {
        raw_slug
    };
    let name = build_skill_name(&clean_slug);
    (name, scope_display)
}

fn build_skill_name(clean_slug: &str) -> String {
    let prefixed = if clean_slug.starts_with("repo-") {
        clean_slug.to_string()
    } else {
        format!("repo-{clean_slug}")
    };
    let mut clipped: String = prefixed.chars().take(MAX_SKILL_NAME_CHARS).collect();
    while clipped.ends_with('-') {
        clipped.pop();
    }
    if clipped.is_empty() {
        "repo-root".to_string()
    } else {
        clipped
    }
}

fn sanitize_skill_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_hyphen = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_hyphen = false;
        } else if !prev_hyphen {
            out.push('-');
            prev_hyphen = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn build_module_skill(group: &ModuleGroup, token_cap: usize) -> Option<SynthesizedRepoSkill> {
    let name = group.slug.clone();
    let human_title = humanize_skill_name(&name);
    let scope_clean = sanitize_single_line(&redact_secrets(&group.scope_display));
    let description = build_skill_description(&scope_clean, group.facts.len());

    let all_paths: Vec<String> = collect_unique_paths(&group.facts);
    let header_base =
        format!("---\nname: {name}\ndescription: {description}\n---\n\n# {human_title}\n");
    if estimate_bpe_tokens(&header_base) >= token_cap {
        return None;
    }

    let mut markdown = header_base;
    if !all_paths.is_empty() {
        let preview_paths: Vec<String> = all_paths
            .iter()
            .take(MAX_SKILL_HEADER_PATHS)
            .map(|p| format!("`{p}`"))
            .collect();
        let sources_line = format!("\nSources: {}\n", preview_paths.join(", "));
        let with_sources = format!("{markdown}{sources_line}");
        if estimate_bpe_tokens(&with_sources) + 8 <= token_cap {
            markdown = with_sources;
        }
    }

    let mut included_paths = BTreeSet::new();
    let mut included_bullets = BTreeSet::new();
    let mut fact_count = 0usize;

    for fact in &group.facts {
        if fact_count >= MAX_SKILL_BULLETS {
            break;
        }
        let summary_clean = clip_chars(
            &sanitize_single_line(&redact_secrets(&fact.summary)),
            MAX_SKILL_BULLET_SUMMARY_CHARS,
        );
        if summary_clean.is_empty() {
            continue;
        }
        let bullet = format!(
            "- [{}] `{}`: {summary_clean}",
            fact.kind.as_str(),
            fact.subject_path
        );
        if !included_bullets.insert(bullet.clone()) {
            continue;
        }
        let candidate = format!("{markdown}\n{bullet}");
        if estimate_bpe_tokens(&candidate) <= token_cap {
            markdown = candidate;
            included_paths.insert(fact.subject_path.clone());
            fact_count += 1;
        } else if fact_count == 0
            && let Some(fitted) = fit_truncated_skill_bullet(&markdown, &bullet, token_cap)
        {
            markdown = fitted;
            included_paths.insert(fact.subject_path.clone());
            fact_count = 1;
            break;
        }
    }

    if fact_count == 0 {
        return None;
    }

    if !markdown.ends_with('\n') {
        markdown.push('\n');
    }
    let estimated_tokens = estimate_bpe_tokens(&markdown);
    if estimated_tokens > token_cap {
        return None;
    }

    let source_paths = if included_paths.is_empty() {
        all_paths
    } else {
        included_paths.into_iter().collect()
    };

    Some(SynthesizedRepoSkill {
        name,
        description,
        source_paths,
        fact_count,
        estimated_tokens,
        markdown,
    })
}

fn build_skill_description(scope_display: &str, fact_count: usize) -> String {
    let raw = format!(
        "Summarizes {scope_display} contracts and lessons ({fact_count} facts). Use when editing or reviewing {scope_display}."
    );
    let clean = sanitize_single_line(&redact_secrets(&raw)).replace(':', " -");
    clip_chars_exact(&clean, MAX_SKILL_DESCRIPTION_CHARS)
}

fn collect_unique_paths(facts: &[DistilledFact]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for fact in facts {
        if !fact.subject_path.is_empty() {
            set.insert(fact.subject_path.clone());
        }
    }
    set.into_iter().collect()
}

fn fit_truncated_skill_bullet(header: &str, bullet: &str, token_cap: usize) -> Option<String> {
    let chars: Vec<char> = bullet.chars().collect();
    let mut take = chars.len();
    while take >= 16 {
        let clipped: String = chars[..take].iter().collect();
        let trial = format!("{header}\n{}...\n", clipped.trim_end());
        if estimate_bpe_tokens(&trial) <= token_cap {
            return Some(trial);
        }
        take = take.saturating_sub(8);
    }
    None
}

fn humanize_skill_name(name: &str) -> String {
    let words: Vec<String> = name
        .split('-')
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect();
    if words.is_empty() {
        "Repo Digest".to_string()
    } else {
        words.join(" ")
    }
}

fn clip_chars_exact(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    if max_chars <= 3 {
        return raw.chars().take(max_chars).collect();
    }
    let prefix: String = raw.chars().take(max_chars - 3).collect();
    format!("{}...", prefix.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_multi_module_graph() -> RepoKnowledgeGraph {
        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=4 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/interlinked-crypto/src/ml_kem.rs",
                [0x11; 32],
                epoch,
                "Always reject tampered ML-KEM ciphertext in constant time without early branch",
            );
        }
        for epoch in 1..=2 {
            graph.ingest_fact(
                DistilledFactKind::ArchitectureDecision,
                "crates/interlinked-cortex/src/repo_learner.rs",
                [0x22; 32],
                epoch,
                "Bi-temporal drift quarantine invalidates stale file facts on BLAKE3 hash change",
            );
        }
        graph.ingest_fact(
            DistilledFactKind::ConversationLesson,
            "crates/interlinked-mcp/src/server/tools.rs",
            [0x33; 32],
            5,
            "Keep ambient MCP tools/list strictly at 19 tools and under 3000 BPE tokens",
        );
        graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            "docs/architecture.md",
            [0x44; 32],
            6,
            "Pure Rust zero-dependency workspace with forbid unsafe in core crates",
        );
        for idx in 0..12u8 {
            graph.ingest_fact(
                DistilledFactKind::SymbolContract,
                &format!("crates/interlinked-core/src/mod_{idx}.rs"),
                [idx.wrapping_add(0x50); 32],
                u64::from(idx) + 10,
                &format!(
                    "Module mod_{idx} enforces bounded UTF-8 file reads and strict path confinement"
                ),
            );
        }
        graph
    }

    #[test]
    fn enforces_strict_max_tokens_budget_across_small_and_large_caps() {
        let graph = seed_multi_module_graph();

        for requested_cap in [10usize, 64, 140, 320, 800] {
            let expected_cap = requested_cap.max(MIN_DIGEST_MAX_TOKENS);
            let digest = build_repo_learning_digest(&graph, None, requested_cap, 4);

            assert_eq!(digest.max_tokens, expected_cap);
            assert!(
                digest.used_tokens <= digest.max_tokens,
                "used_tokens {} exceeded max_tokens {} for requested_cap {requested_cap}",
                digest.used_tokens,
                digest.max_tokens
            );
            let recomputed_used: usize = digest
                .top_facts
                .iter()
                .map(|f| f.token_estimate)
                .sum::<usize>()
                + digest
                    .synthesized_skills
                    .iter()
                    .map(|s| s.estimated_tokens)
                    .sum::<usize>();
            assert_eq!(digest.used_tokens, recomputed_used);
            assert!(digest.synthesized_skills.len() <= 4);
        }

        let no_skills = build_repo_learning_digest(&graph, None, 250, 0);
        assert!(no_skills.synthesized_skills.is_empty());
        assert!(no_skills.used_tokens <= 250);
        assert!(!no_skills.top_facts.is_empty());
    }

    #[test]
    fn redacts_secrets_from_facts_and_synthesized_skills() {
        let mut graph = RepoKnowledgeGraph::new();
        let aws_secret = format!("{}{}{}", "AK", "IA", "0123456789ABCDEF");
        let gh_secret = format!("{}{}{}", "gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let pem_secret = format!("{}{}{}", "-----BEG", "IN RSA PRIV", "ATE KEY-----");

        graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/auth/src/client.rs",
            [0xaa; 32],
            1,
            &format!("Never log aws={aws_secret} or github={gh_secret} in diagnostics"),
        );
        graph.ingest_fact(
            DistilledFactKind::ConversationLesson,
            "crates/auth/src/tls.rs",
            [0xbb; 32],
            2,
            &format!("Reject embedded key headers like {pem_secret} before persisting"),
        );

        let digest = build_repo_learning_digest(&graph, Some("auth diagnostics"), 800, 3);
        assert!(!digest.top_facts.is_empty());
        assert!(!digest.synthesized_skills.is_empty());

        for fact in &digest.top_facts {
            assert!(!fact.summary.contains(&aws_secret));
            assert!(!fact.summary.contains(&gh_secret));
            assert!(!fact.summary.contains(&pem_secret));
            assert!(interlinked_core::secrets::scan_secrets(&fact.summary).is_empty());
        }
        for skill in &digest.synthesized_skills {
            assert!(!skill.markdown.contains(&aws_secret));
            assert!(!skill.markdown.contains(&gh_secret));
            assert!(!skill.markdown.contains(&pem_secret));
            assert!(interlinked_core::secrets::scan_secrets(&skill.markdown).is_empty());
            assert!(interlinked_core::secrets::scan_secrets(&skill.description).is_empty());
        }
    }

    #[test]
    fn synthesized_skills_emit_valid_yaml_frontmatter_and_length_bounds() {
        let graph = seed_multi_module_graph();
        let digest = build_repo_learning_digest(&graph, None, 1_200, 4);

        assert!(!digest.synthesized_skills.is_empty());
        assert!(digest.synthesized_skills.len() <= 4);

        for skill in &digest.synthesized_skills {
            assert!(!skill.name.is_empty());
            assert!(skill.name.len() <= MAX_SKILL_NAME_CHARS);
            assert!(
                skill
                    .name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "invalid skill name '{}'",
                skill.name
            );
            assert!(skill.name.starts_with("repo-"));
            assert!(!skill.description.is_empty());
            assert!(
                skill.description.chars().count() <= MAX_SKILL_DESCRIPTION_CHARS,
                "description too long ({} chars): {}",
                skill.description.chars().count(),
                skill.description
            );
            assert!(skill.fact_count >= 1);
            assert!(!skill.source_paths.is_empty());
            assert_eq!(skill.estimated_tokens, estimate_bpe_tokens(&skill.markdown));

            // Validate YAML frontmatter delimiters and required keys.
            let lines: Vec<&str> = skill.markdown.lines().collect();
            assert_eq!(lines.first().copied(), Some("---"));
            let closing_idx = lines
                .iter()
                .skip(1)
                .position(|&line| line == "---")
                .map(|pos| pos + 1);
            assert!(
                closing_idx.is_some(),
                "missing closing YAML frontmatter ---"
            );
            let end_idx = closing_idx.unwrap_or(0);
            let frontmatter = &lines[1..end_idx];
            assert!(
                frontmatter
                    .iter()
                    .any(|&line| line == format!("name: {}", skill.name))
            );
            assert!(
                frontmatter
                    .iter()
                    .any(|&line| line == format!("description: {}", skill.description))
            );
        }
    }

    #[test]
    fn computes_deterministic_token_savings_and_prioritizes_focus_query() {
        let graph = seed_multi_module_graph();

        // Empty graph produces zeroed savings cleanly.
        let empty = build_repo_learning_digest(&RepoKnowledgeGraph::new(), None, 400, 3);
        assert_eq!(empty.used_tokens, 0);
        assert_eq!(empty.token_savings.indexed_fact_count, 0);
        assert_eq!(empty.token_savings.indexed_source_files, 0);
        assert_eq!(empty.token_savings.raw_estimated_tokens, 0);
        assert_eq!(empty.token_savings.saved_tokens, 0);
        assert_eq!(empty.token_savings.compression_ratio_permille, 0);

        // Unfocused digest prioritizes highest-occurrence BugRootCause first and is deterministic.
        let d1 = build_repo_learning_digest(&graph, None, 600, 3);
        let d2 = build_repo_learning_digest(&graph, None, 600, 3);
        assert_eq!(d1, d2);
        assert_eq!(d1.repo_focus, "repository-overview");
        assert!(
            d1.top_facts
                .first()
                .is_some_and(|f| f.subject_path.contains("ml_kem.rs"))
        );

        let expected_fact_tokens: usize = graph
            .facts()
            .iter()
            .filter(|f| f.valid_until_epoch.is_none())
            .map(|f| f.token_estimate.max(1))
            .sum();
        let expected_files = 16usize;
        let expected_raw =
            expected_fact_tokens + expected_files * ESTIMATED_RAW_TOKENS_PER_SOURCE_FILE;
        let expected_saved = expected_raw.saturating_sub(d1.used_tokens);
        let expected_permille = u32::try_from((expected_saved * 1_000) / expected_raw).unwrap_or(0);

        assert_eq!(d1.token_savings.indexed_fact_count, 16);
        assert_eq!(d1.token_savings.indexed_source_files, expected_files);
        assert_eq!(d1.token_savings.raw_estimated_tokens, expected_raw);
        assert_eq!(d1.token_savings.digest_estimated_tokens, d1.used_tokens);
        assert_eq!(d1.token_savings.saved_tokens, expected_saved);
        assert_eq!(
            d1.token_savings.compression_ratio_permille,
            expected_permille
        );
        assert!(d1.token_savings.compression_ratio_permille > 0);
        assert!(d1.token_savings.compression_ratio_permille <= 1_000);

        // Focused query prioritizes matching MCP tools fact ahead of higher-occurrence crypto fact.
        let focused =
            build_repo_learning_digest(&graph, Some("ambient MCP tools/list 3000"), 600, 3);
        assert_eq!(focused.repo_focus, "ambient MCP tools/list 3000");
        assert!(
            focused
                .top_facts
                .first()
                .is_some_and(|f| f.subject_path.contains("tools.rs")),
            "expected focused query to rank MCP tools fact first"
        );
    }
}
