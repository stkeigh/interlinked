//! Deterministic token-budgeted JIT card ranker and selector.
//!
//! Scores candidate cards against edited paths (prefix and glob overlap),
//! case-insensitive keywords, static priority, and epoch freshness, then
//! selects the highest-ranked cards within strict count and token budgets.

const PATH_MATCH_SCORE: u32 = 50;
const KEYWORD_MATCH_SCORE: u32 = 20;
const STALE_EPOCH_PENALTY: u32 = 30;

/// Metadata for a card eligible for ranking against an active edit query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RankableCard {
    pub card_id: String,
    pub path_prefixes: Vec<String>,
    pub keywords: Vec<String>,
    pub priority: u8,
    pub epoch: u64,
    pub token_cost: usize,
}

/// Active edit context and strict injection budgets for card selection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardRankQuery {
    pub edited_paths: Vec<String>,
    pub keywords: Vec<String>,
    pub current_epoch: u64,
    pub max_tokens: usize,
    pub max_cards: usize,
}

/// A scored card hit returned inside [`CardSelectionPlan::selected`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedCardHit {
    pub card_id: String,
    pub score: u32,
    pub token_cost: usize,
    pub stale_demoted: bool,
    pub matched_signals: Vec<String>,
}

/// Outcome of ranking and budget-enforced card selection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardSelectionPlan {
    pub selected: Vec<RankedCardHit>,
    pub dropped_budget: usize,
    pub total_tokens: usize,
}

/// Deterministically scores matching cards and selects up to `query.max_cards`
/// cards whose combined `token_cost` does not exceed `query.max_tokens`.
///
/// Ties on `score` are broken by `card_id` ascending. Stale cards
/// (`card.epoch < query.current_epoch`) receive a score penalty and have
/// `stale_demoted` set to `true`. Any scored card skipped due to either budget
/// cap increments `dropped_budget`.
#[must_use]
pub fn rank_and_select_cards(cards: &[RankableCard], query: &CardRankQuery) -> CardSelectionPlan {
    let norm_paths = normalize_paths(&query.edited_paths);
    let norm_keywords = normalize_keywords(&query.keywords);

    if cards.is_empty() || (norm_paths.is_empty() && norm_keywords.is_empty()) {
        return CardSelectionPlan::default();
    }

    let mut candidates: Vec<RankedCardHit> = cards
        .iter()
        .filter_map(|card| score_card(card, &norm_paths, &norm_keywords, query.current_epoch))
        .collect();

    candidates.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.card_id.cmp(&b.card_id))
    });

    enforce_budgets(candidates, query.max_cards, query.max_tokens)
}

fn enforce_budgets(
    candidates: Vec<RankedCardHit>,
    max_cards: usize,
    max_tokens: usize,
) -> CardSelectionPlan {
    let mut selected = Vec::new();
    let mut total_tokens: usize = 0;
    let mut dropped_budget: usize = 0;

    for hit in candidates {
        if selected.len() >= max_cards {
            dropped_budget = dropped_budget.saturating_add(1);
            continue;
        }
        let Some(next_total) = total_tokens.checked_add(hit.token_cost) else {
            dropped_budget = dropped_budget.saturating_add(1);
            continue;
        };
        if next_total > max_tokens {
            dropped_budget = dropped_budget.saturating_add(1);
            continue;
        }
        total_tokens = next_total;
        selected.push(hit);
    }

    CardSelectionPlan {
        selected,
        dropped_budget,
        total_tokens,
    }
}

fn score_card(
    card: &RankableCard,
    norm_paths: &[String],
    norm_keywords: &[String],
    current_epoch: u64,
) -> Option<RankedCardHit> {
    let mut matched_signals = Vec::new();
    let path_score = match_path_signals(&card.path_prefixes, norm_paths, &mut matched_signals);
    let kw_score = match_keyword_signals(&card.keywords, norm_keywords, &mut matched_signals);

    if matched_signals.is_empty() {
        return None;
    }

    let raw_score = path_score
        .saturating_add(kw_score)
        .saturating_add(u32::from(card.priority));
    let stale_demoted = card.epoch < current_epoch;
    let score = if stale_demoted {
        raw_score.saturating_sub(STALE_EPOCH_PENALTY)
    } else {
        raw_score
    };

    Some(RankedCardHit {
        card_id: card.card_id.clone(),
        score,
        token_cost: card.token_cost,
        stale_demoted,
        matched_signals,
    })
}

fn match_path_signals(
    card_prefixes: &[String],
    norm_paths: &[String],
    signals: &mut Vec<String>,
) -> u32 {
    if norm_paths.is_empty() {
        return 0;
    }

    let mut seen: Vec<String> = Vec::new();
    let mut score: u32 = 0;

    for raw_prefix in card_prefixes {
        let norm_prefix = normalize_path(raw_prefix);
        if norm_prefix.is_empty() || seen.contains(&norm_prefix) {
            continue;
        }
        let hit = norm_paths
            .iter()
            .any(|path| matches_prefix_or_glob(&norm_prefix, path));
        if hit {
            signals.push(format!("path:{norm_prefix}"));
            seen.push(norm_prefix);
            score = score.saturating_add(PATH_MATCH_SCORE);
        }
    }

    score
}

fn match_keyword_signals(
    card_keywords: &[String],
    norm_query_keywords: &[String],
    signals: &mut Vec<String>,
) -> u32 {
    if norm_query_keywords.is_empty() || card_keywords.is_empty() {
        return 0;
    }

    let norm_card_kw = normalize_keywords(card_keywords);
    let mut score: u32 = 0;

    for qk in norm_query_keywords {
        if norm_card_kw.contains(qk) {
            signals.push(format!("kw:{qk}"));
            score = score.saturating_add(KEYWORD_MATCH_SCORE);
        }
    }

    score
}

fn normalize_paths(paths: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        let norm = normalize_path(raw);
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

fn normalize_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let mut trimmed = replaced.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.to_ascii_lowercase()
}

fn normalize_keywords(keywords: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(keywords.len());
    for raw in keywords {
        let norm = raw.trim().to_ascii_lowercase();
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

fn matches_prefix_or_glob(pattern: &str, path: &str) -> bool {
    if pattern.contains('*') || pattern.contains('?') {
        return glob_match(pattern, path);
    }
    if pattern.ends_with('/') {
        return path.starts_with(pattern);
    }
    if path == pattern {
        return true;
    }
    path.strip_prefix(pattern)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobToken {
    Lit(char),
    AnyNonSlash,
    Star,
    StarStar,
    StarStarSlash,
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = tokenize_glob(pattern);
    let chars: Vec<char> = text.chars().collect();
    let mut prev = vec![false; chars.len() + 1];
    let mut curr = vec![false; chars.len() + 1];
    prev[0] = true;

    for token in tokens {
        step_glob_token(token, &prev, &mut curr, &chars);
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[chars.len()]
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                let (tok, advance) = consume_star_token(&chars, i);
                tokens.push(tok);
                i += advance;
            }
            '?' => {
                tokens.push(GlobToken::AnyNonSlash);
                i += 1;
            }
            c => {
                tokens.push(GlobToken::Lit(c));
                i += 1;
            }
        }
    }
    tokens
}

fn consume_star_token(chars: &[char], idx: usize) -> (GlobToken, usize) {
    let mut end = idx;
    while end < chars.len() && chars[end] == '*' {
        end += 1;
    }
    let count = end - idx;
    if count >= 2 {
        if end < chars.len() && chars[end] == '/' {
            (GlobToken::StarStarSlash, count + 1)
        } else {
            (GlobToken::StarStar, count)
        }
    } else {
        (GlobToken::Star, 1)
    }
}

fn step_glob_token(token: GlobToken, prev: &[bool], curr: &mut [bool], text: &[char]) {
    curr.fill(false);
    match token {
        GlobToken::Lit(ch) => {
            for (j, &t) in text.iter().enumerate() {
                curr[j + 1] = prev[j] && t == ch;
            }
        }
        GlobToken::AnyNonSlash => {
            for (j, &t) in text.iter().enumerate() {
                curr[j + 1] = prev[j] && t != '/';
            }
        }
        GlobToken::Star => {
            curr[0] = prev[0];
            for (j, &t) in text.iter().enumerate() {
                curr[j + 1] = prev[j + 1] || (t != '/' && curr[j]);
            }
        }
        GlobToken::StarStar => {
            curr[0] = prev[0];
            for j in 0..text.len() {
                curr[j + 1] = prev[j + 1] || curr[j];
            }
        }
        GlobToken::StarStarSlash => {
            let mut seen_prev = prev[0];
            curr[0] = prev[0];
            for (j, &t) in text.iter().enumerate() {
                if prev[j + 1] {
                    seen_prev = true;
                }
                curr[j + 1] = prev[j + 1] || (t == '/' && seen_prev);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(
        card_id: &str,
        path_prefixes: &[&str],
        keywords: &[&str],
        priority: u8,
        epoch: u64,
        token_cost: usize,
    ) -> RankableCard {
        RankableCard {
            card_id: card_id.to_owned(),
            path_prefixes: path_prefixes.iter().map(|s| (*s).to_owned()).collect(),
            keywords: keywords.iter().map(|s| (*s).to_owned()).collect(),
            priority,
            epoch,
            token_cost,
        }
    }

    fn query(
        edited_paths: &[&str],
        keywords: &[&str],
        current_epoch: u64,
        max_tokens: usize,
        max_cards: usize,
    ) -> CardRankQuery {
        CardRankQuery {
            edited_paths: edited_paths.iter().map(|s| (*s).to_owned()).collect(),
            keywords: keywords.iter().map(|s| (*s).to_owned()).collect(),
            current_epoch,
            max_tokens,
            max_cards,
        }
    }

    fn hit_ids(plan: &CardSelectionPlan) -> Vec<&str> {
        plan.selected.iter().map(|h| h.card_id.as_str()).collect()
    }

    #[test]
    fn ranks_by_path_keyword_and_priority_signals() {
        let cards = vec![
            card("kw-only", &[], &["auth"], 1, 5, 10),
            card("path-and-kw", &["crates/auth"], &["AUTH"], 2, 5, 10),
            card("path-only-hi", &["crates/auth/"], &[], 9, 5, 10),
            card("path-only-lo", &["crates/auth/"], &[], 1, 5, 10),
            card("unmatched", &["crates/other"], &["sql"], 99, 5, 10),
        ];
        let q = query(&["./crates/auth/src/lib.rs"], &["auth"], 5, 100, 10);
        let plan = rank_and_select_cards(&cards, &q);

        assert_eq!(
            hit_ids(&plan),
            vec!["path-and-kw", "path-only-hi", "path-only-lo", "kw-only"]
        );
        assert_eq!(plan.selected[0].score, 72);
        assert_eq!(
            plan.selected[0].matched_signals,
            vec!["path:crates/auth", "kw:auth"]
        );
        assert_eq!(plan.dropped_budget, 0);
        assert_eq!(plan.total_tokens, 40);
    }

    #[test]
    fn matches_globs_and_respects_prefix_boundaries() {
        let cards = vec![
            card("glob-rs", &["crates/**/*.rs"], &[], 1, 1, 10),
            card("glob-single", &["src/*.sql"], &[], 1, 1, 10),
            card("glob-q", &["src/v?.rs"], &[], 1, 1, 10),
            card("prefix-miss", &["src/auth"], &[], 50, 1, 10),
            card("win-path", &[r"crates\jit\src"], &[], 1, 1, 10),
        ];
        let q = query(
            &[
                "crates/jit/src/lib.rs",
                "src/author.rs",
                "src/a/b.sql",
                "src/v2.rs",
            ],
            &[],
            1,
            200,
            10,
        );
        let plan = rank_and_select_cards(&cards, &q);
        let ids = hit_ids(&plan);

        assert!(ids.contains(&"glob-rs"));
        assert!(ids.contains(&"glob-q"));
        assert!(ids.contains(&"win-path"));
        assert!(!ids.contains(&"glob-single"));
        assert!(!ids.contains(&"prefix-miss"));
    }

    #[test]
    fn stale_epoch_cards_are_demoted_and_flagged() {
        let cards = vec![
            card("stale-path", &["src/db"], &[], 10, 2, 15),
            card("fresh-path", &["src/db"], &[], 1, 5, 15),
            card("stale-kw", &[], &["mutex"], 0, 4, 15),
            card("future-kw", &[], &["mutex"], 0, 7, 15),
        ];
        let q = query(&["src/db/pool.rs"], &["mutex"], 5, 200, 10);
        let plan = rank_and_select_cards(&cards, &q);

        assert_eq!(
            hit_ids(&plan),
            vec!["fresh-path", "stale-path", "future-kw", "stale-kw"]
        );
        assert!(!plan.selected[0].stale_demoted);
        assert_eq!(plan.selected[0].score, 51);
        assert!(plan.selected[1].stale_demoted);
        assert_eq!(plan.selected[1].score, 30);
        assert!(!plan.selected[2].stale_demoted);
        assert_eq!(plan.selected[2].score, 20);
        assert!(plan.selected[3].stale_demoted);
        assert_eq!(plan.selected[3].score, 0);
    }

    #[test]
    fn enforces_strict_token_budget_and_counts_drops() {
        let cards = vec![
            card("heavy-top", &["src/"], &["a"], 10, 1, 40),
            card("mid", &["src/"], &[], 5, 1, 30),
            card("light", &["src/"], &[], 1, 1, 20),
            card("tiny", &["src/"], &[], 0, 1, 15),
        ];
        let q = query(&["src/main.rs"], &["a"], 1, 55, 10);
        let plan = rank_and_select_cards(&cards, &q);

        // heavy-top (40) fits; mid (30) exceeds 55 (dropped); light (20) exceeds 55 (dropped); tiny (15) fits (55 total)
        assert_eq!(hit_ids(&plan), vec!["heavy-top", "tiny"]);
        assert_eq!(plan.total_tokens, 55);
        assert_eq!(plan.dropped_budget, 2);
    }

    #[test]
    fn enforces_max_cards_cutoff() {
        let cards = vec![
            card("c1", &["src/"], &[], 9, 1, 5),
            card("c2", &["src/"], &[], 8, 1, 5),
            card("c3", &["src/"], &[], 7, 1, 5),
            card("c4", &["src/"], &[], 6, 1, 5),
        ];
        let q = query(&["src/lib.rs"], &[], 1, 500, 2);
        let plan = rank_and_select_cards(&cards, &q);

        assert_eq!(hit_ids(&plan), vec!["c1", "c2"]);
        assert_eq!(plan.total_tokens, 10);
        assert_eq!(plan.dropped_budget, 2);
    }

    #[test]
    fn breaks_score_ties_deterministically_by_card_id_ascending() {
        let cards = vec![
            card("zeta", &["src/"], &[], 5, 3, 10),
            card("alpha", &["src/"], &[], 5, 3, 10),
            card("mid", &["src/"], &[], 5, 3, 10),
        ];
        let q = query(&["src/lib.rs"], &[], 3, 100, 10);
        let plan = rank_and_select_cards(&cards, &q);

        assert_eq!(hit_ids(&plan), vec!["alpha", "mid", "zeta"]);
        assert!(plan.selected.iter().all(|h| h.score == 55));
    }

    #[test]
    fn handles_empty_inputs_and_zero_budgets() {
        let sample = vec![
            card("paid", &["src/"], &["k"], 5, 1, 10),
            card("free", &["src/"], &["k"], 5, 1, 0),
        ];

        let empty_cards = rank_and_select_cards(&[], &query(&["src/a.rs"], &["k"], 1, 100, 5));
        assert_eq!(empty_cards, CardSelectionPlan::default());

        let empty_query = rank_and_select_cards(&sample, &query(&[], &[], 1, 100, 5));
        assert_eq!(empty_query, CardSelectionPlan::default());

        let zero_cards = rank_and_select_cards(&sample, &query(&["src/a.rs"], &["k"], 1, 100, 0));
        assert!(zero_cards.selected.is_empty());
        assert_eq!(zero_cards.dropped_budget, 2);
        assert_eq!(zero_cards.total_tokens, 0);

        let zero_tokens = rank_and_select_cards(&sample, &query(&["src/a.rs"], &["k"], 1, 0, 5));
        assert_eq!(hit_ids(&zero_tokens), vec!["free"]);
        assert_eq!(zero_tokens.dropped_budget, 1);
        assert_eq!(zero_tokens.total_tokens, 0);
    }

    #[test]
    fn deduplicates_repeated_signals_and_keywords() {
        let cards = vec![card(
            "dedup",
            &["src/", "./src/", r"SRC\"],
            &["Auth", "auth"],
            0,
            1,
            10,
        )];
        let q = query(&["src/a.rs", "./src/a.rs"], &["AUTH", "auth"], 1, 100, 5);
        let plan = rank_and_select_cards(&cards, &q);

        assert_eq!(plan.selected.len(), 1);
        assert_eq!(plan.selected[0].score, 70);
        assert_eq!(
            plan.selected[0].matched_signals,
            vec!["path:src/", "kw:auth"]
        );
    }

    #[test]
    fn glob_star_star_slash_matches_zero_and_nested_directories() {
        let cards = vec![card("root-or-nested", &["**/lib.rs"], &[], 1, 1, 5)];
        let q_root = query(&["lib.rs"], &[], 1, 50, 5);
        assert_eq!(
            hit_ids(&rank_and_select_cards(&cards, &q_root)),
            vec!["root-or-nested"]
        );

        let q_nested = query(&["crates/foo/src/lib.rs"], &[], 1, 50, 5);
        assert_eq!(
            hit_ids(&rank_and_select_cards(&cards, &q_nested)),
            vec!["root-or-nested"]
        );

        let q_suffix_only = query(&["crates/foo/mylib.rs"], &[], 1, 50, 5);
        assert!(
            rank_and_select_cards(&cards, &q_suffix_only)
                .selected
                .is_empty()
        );
    }
}
