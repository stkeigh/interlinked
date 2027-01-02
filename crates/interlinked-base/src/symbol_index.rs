//! Incremental multi-buffer symbol index with bounded file capacity, control-character
//! sanitization, and deterministic Smith-Waterman fuzzy search backed by [`crate::fuzzy`].

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::fuzzy::{FuzzyQuery, FuzzyTraceScratch};

/// Hard upper bound on distinct files tracked in a [`MultiBufferSymbolIndex`].
pub const MAX_INDEXED_FILES: usize = 4_096;

/// Single symbol entry indexed from a workspace buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedSymbol {
    pub file_path: String,
    pub name: String,
    pub kind: String,
    pub line: u32,
    pub col: u32,
}

/// Ranked fuzzy search match returned by [`MultiBufferSymbolIndex::search`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSearchHit {
    pub symbol: IndexedSymbol,
    pub score: i32,
    /// Strictly ascending 0-based character indices into `symbol.name`.
    pub matched_positions: Vec<usize>,
}

/// Bounded in-memory symbol index supporting incremental per-file upsert and removal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiBufferSymbolIndex {
    files: BTreeMap<String, Vec<IndexedSymbol>>,
}

impl MultiBufferSymbolIndex {
    /// Creates an empty symbol index.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            files: BTreeMap::new(),
        }
    }

    /// Replaces the indexed symbols for `file_path`, stripping control characters from
    /// string fields.
    ///
    /// Updating an already-indexed file succeeds even when [`Self::file_count`] equals
    /// [`MAX_INDEXED_FILES`]. Inserting a brand-new file beyond [`MAX_INDEXED_FILES`]
    /// leaves the index unchanged and returns `false`.
    pub fn upsert_file_symbols(&mut self, file_path: &str, symbols: Vec<IndexedSymbol>) -> bool {
        let clean_path = sanitize_control_chars(file_path);
        if !self.files.contains_key(&clean_path) && self.files.len() >= MAX_INDEXED_FILES {
            return false;
        }

        let sanitized: Vec<IndexedSymbol> = symbols
            .into_iter()
            .map(|sym| IndexedSymbol {
                file_path: clean_path.clone(),
                name: sanitize_control_chars(&sym.name),
                kind: sanitize_control_chars(&sym.kind),
                line: sym.line,
                col: sym.col,
            })
            .collect();

        self.files.insert(clean_path, sanitized);
        true
    }

    /// Removes all indexed symbols for `file_path`, returning `true` if the file was present.
    pub fn remove_file(&mut self, file_path: &str) -> bool {
        let clean_path = sanitize_control_chars(file_path);
        self.files.remove(&clean_path).is_some()
    }

    /// Returns the number of distinct files currently tracked.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Returns the total number of indexed symbols across all tracked files.
    #[must_use]
    pub fn total_symbols(&self) -> usize {
        self.files.values().map(Vec::len).sum()
    }

    /// Searches indexed symbol names using the crate's Smith-Waterman fuzzy scorer.
    ///
    /// Results are ordered deterministically by `(score DESC, name ASC, file_path ASC,
    /// line ASC, col ASC)` and capped at `limit`. An empty query returns up to `limit`
    /// symbols with `score == 0` and empty `matched_positions`.
    #[must_use]
    pub fn search(&self, query: &str, limit: usize) -> Vec<SymbolSearchHit> {
        if limit == 0 {
            return Vec::new();
        }
        if query.is_empty() {
            return self.collect_empty_query_hits(limit);
        }

        let parsed = FuzzyQuery::new(query);
        let mut scratch = FuzzyTraceScratch::default();
        let mut matches = Vec::new();

        for sym in self.files.values().flat_map(|syms| syms.iter()) {
            if let Some((score, positions)) = scratch.score_with_positions(&parsed, &sym.name) {
                matches.push((sym, score, positions));
            }
        }

        rank_and_materialize(matches, limit)
    }

    fn collect_empty_query_hits(&self, limit: usize) -> Vec<SymbolSearchHit> {
        let matches = self
            .files
            .values()
            .flat_map(|syms| syms.iter())
            .map(|sym| (sym, 0, Vec::new()))
            .collect();
        rank_and_materialize(matches, limit)
    }
}

fn sanitize_control_chars(input: &str) -> String {
    input.chars().filter(|c| !c.is_control()).collect()
}

fn cmp_ranked_hits(
    a: &(&IndexedSymbol, i32, Vec<usize>),
    b: &(&IndexedSymbol, i32, Vec<usize>),
) -> Ordering {
    b.1.cmp(&a.1)
        .then_with(|| a.0.name.cmp(&b.0.name))
        .then_with(|| a.0.file_path.cmp(&b.0.file_path))
        .then_with(|| a.0.line.cmp(&b.0.line))
        .then_with(|| a.0.col.cmp(&b.0.col))
}

fn rank_and_materialize(
    mut matches: Vec<(&IndexedSymbol, i32, Vec<usize>)>,
    limit: usize,
) -> Vec<SymbolSearchHit> {
    if matches.len() > limit {
        matches.select_nth_unstable_by(limit - 1, cmp_ranked_hits);
        matches.truncate(limit);
    }
    matches.sort_by(cmp_ranked_hits);
    matches
        .into_iter()
        .map(|(sym, score, matched_positions)| SymbolSearchHit {
            symbol: sym.clone(),
            score,
            matched_positions,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzy::fuzzy_match_items;

    fn sym(file_path: &str, name: &str, kind: &str, line: u32, col: u32) -> IndexedSymbol {
        IndexedSymbol {
            file_path: file_path.to_owned(),
            name: name.to_owned(),
            kind: kind.to_owned(),
            line,
            col,
        }
    }

    fn positions_match_query(name: &str, query: &str, positions: &[usize]) -> bool {
        let chars: Vec<char> = name.chars().collect();
        let q_chars: Vec<char> = query.chars().collect();
        if positions.len() != q_chars.len() {
            return false;
        }
        let mut prev: Option<usize> = None;
        for (&pos, &qc) in positions.iter().zip(&q_chars) {
            if pos >= chars.len() || prev.is_some_and(|p| pos <= p) {
                return false;
            }
            let c_lo = chars[pos].to_lowercase().next();
            let q_lo = qc.to_lowercase().next();
            if c_lo != q_lo {
                return false;
            }
            prev = Some(pos);
        }
        true
    }

    #[test]
    fn upsert_sanitizes_control_chars_in_path_name_and_kind() {
        let mut index = MultiBufferSymbolIndex::new();
        assert_eq!(index.file_count(), 0);
        assert_eq!(index.total_symbols(), 0);

        let inserted = index.upsert_file_symbols(
            "src/alpha\n.rs",
            vec![
                sym("ignored", "Alpha\x07One", "fn\r", 10, 4),
                sym("ignored", "AlphaTwo", "struct\x1b", 20, 0),
            ],
        );
        assert!(inserted);
        assert_eq!(index.file_count(), 1);
        assert_eq!(index.total_symbols(), 2);

        let hits = index.search("Alpha", 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].symbol.file_path, "src/alpha.rs");
        assert_eq!(hits[0].symbol.name, "AlphaOne");
        assert_eq!(hits[0].symbol.kind, "fn");
        assert_eq!(hits[1].symbol.name, "AlphaTwo");
        assert_eq!(hits[1].symbol.kind, "struct");
    }

    #[test]
    fn replace_and_remove_update_index_counts_and_search() {
        let mut index = MultiBufferSymbolIndex::new();
        assert!(index.upsert_file_symbols(
            "src/alpha\n.rs",
            vec![
                sym("src/alpha.rs", "AlphaOne", "fn", 10, 4),
                sym("src/alpha.rs", "AlphaTwo", "struct", 20, 0),
            ],
        ));

        // Replacing the same file updates symbols in place without increasing file count.
        assert!(index.upsert_file_symbols(
            "src/alpha.rs",
            vec![sym("src/alpha.rs", "AlphaReplacement", "enum", 30, 2)],
        ));
        assert_eq!(index.file_count(), 1);
        assert_eq!(index.total_symbols(), 1);
        assert!(index.search("AlphaOne", 5).is_empty());
        assert_eq!(index.search("Replacement", 5).len(), 1);

        assert!(index.remove_file("src/alpha\n.rs"));
        assert!(!index.remove_file("src/alpha.rs"));
        assert_eq!(index.file_count(), 0);
        assert_eq!(index.total_symbols(), 0);
    }

    #[test]
    fn fuzzy_ranked_search_matches_scorer_and_returns_positions() -> Result<(), String> {
        let mut index = MultiBufferSymbolIndex::new();
        let names = [
            "scatter_a_u_s_a_l_b_u_f",
            "causal_buffer",
            "CausalBuffer",
            "unrelated_item",
        ];
        index.upsert_file_symbols(
            "src/lib.rs",
            names
                .iter()
                .enumerate()
                .map(|(i, name)| sym("src/lib.rs", name, "fn", i as u32 + 1, 0))
                .collect(),
        );

        let hits = index.search("CB", 10);
        let ref_scores = fuzzy_match_items("CB", &names, 10);
        assert_eq!(hits.len(), ref_scores.len());
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].symbol.name, "CausalBuffer");
        assert_eq!(hits[1].symbol.name, "causal_buffer");
        assert_eq!(hits[2].symbol.name, "scatter_a_u_s_a_l_b_u_f");
        assert_eq!(hits[0].matched_positions, vec![0, 6]);
        assert_eq!(hits[1].matched_positions, vec![0, 7]);

        for (hit, &(idx, expected_score)) in hits.iter().zip(&ref_scores) {
            assert_eq!(hit.symbol.name, names[idx]);
            assert_eq!(hit.score, expected_score);
            if !positions_match_query(&hit.symbol.name, "CB", &hit.matched_positions) {
                return Err(format!(
                    "invalid positions {:?} for {}",
                    hit.matched_positions, hit.symbol.name
                ));
            }
        }

        // Verify Unicode char positions match `cand.chars()` indices rather than byte offsets.
        index.upsert_file_symbols(
            "src/uni.rs",
            vec![sym("src/uni.rs", "α_x_β", "const", 1, 0)],
        );
        let uni_hits = index.search("αβ", 5);
        assert_eq!(uni_hits.len(), 1);
        assert_eq!(uni_hits[0].matched_positions, vec![0, 4]);
        let uni_ref = fuzzy_match_items("αβ", &["α_x_β"], 5);
        assert_eq!(uni_hits[0].score, uni_ref[0].1);

        // Verify limit cap is enforced.
        assert_eq!(index.search("CB", 2).len(), 2);
        assert!(index.search("CB", 0).is_empty());
        Ok(())
    }

    #[test]
    fn deterministic_tie_breaking_orders_by_name_path_and_line() {
        let mut index = MultiBufferSymbolIndex::new();
        index.upsert_file_symbols(
            "src/z.rs",
            vec![
                sym("src/z.rs", "Handler", "fn", 50, 0),
                sym("src/z.rs", "Handler", "fn", 10, 0),
            ],
        );
        index.upsert_file_symbols(
            "src/a.rs",
            vec![
                sym("src/a.rs", "Handler", "fn", 20, 0),
                sym("src/a.rs", "Handler", "fn", 5, 0),
            ],
        );

        let hits = index.search("Handler", 10);
        assert_eq!(hits.len(), 4);
        assert!(hits.windows(2).all(|w| w[0].score == w[1].score));

        let ordered: Vec<(&str, u32)> = hits
            .iter()
            .map(|h| (h.symbol.file_path.as_str(), h.symbol.line))
            .collect();
        assert_eq!(
            ordered,
            vec![
                ("src/a.rs", 5),
                ("src/a.rs", 20),
                ("src/z.rs", 10),
                ("src/z.rs", 50),
            ]
        );
    }

    #[test]
    fn empty_query_returns_deterministic_capped_results() {
        let mut index = MultiBufferSymbolIndex::new();
        index.upsert_file_symbols(
            "src/b.rs",
            vec![
                sym("src/b.rs", "zeta", "fn", 3, 0),
                sym("src/b.rs", "beta", "fn", 8, 0),
            ],
        );
        index.upsert_file_symbols(
            "src/a.rs",
            vec![
                sym("src/a.rs", "alpha", "fn", 2, 0),
                sym("src/a.rs", "beta", "fn", 1, 0),
            ],
        );

        let hits = index.search("", 3);
        assert_eq!(hits.len(), 3);
        let summary: Vec<(&str, &str, u32, i32)> = hits
            .iter()
            .map(|h| {
                assert!(h.matched_positions.is_empty());
                (
                    h.symbol.name.as_str(),
                    h.symbol.file_path.as_str(),
                    h.symbol.line,
                    h.score,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("alpha", "src/a.rs", 2, 0),
                ("beta", "src/a.rs", 1, 0),
                ("beta", "src/b.rs", 8, 0),
            ]
        );
        assert!(index.search("", 0).is_empty());
    }

    #[test]
    fn max_indexed_files_cap_rejects_new_but_allows_existing_updates() {
        let mut index = MultiBufferSymbolIndex::new();
        for i in 0..MAX_INDEXED_FILES {
            let path = format!("src/f_{i:04}.rs");
            assert!(index.upsert_file_symbols(&path, vec![sym(&path, "sym", "fn", 1, 0)]));
        }
        assert_eq!(index.file_count(), MAX_INDEXED_FILES);
        assert_eq!(index.total_symbols(), MAX_INDEXED_FILES);

        // Inserting one more distinct file fails without mutating the index.
        assert!(!index.upsert_file_symbols(
            "src/overflow.rs",
            vec![sym("src/overflow.rs", "OverflowSym", "fn", 1, 0)],
        ));
        assert_eq!(index.file_count(), MAX_INDEXED_FILES);
        assert_eq!(index.total_symbols(), MAX_INDEXED_FILES);
        assert!(index.search("OverflowSym", 5).is_empty());

        // Updating an existing file succeeds in place at capacity.
        let existing = "src/f_0000.rs";
        assert!(index.upsert_file_symbols(
            existing,
            vec![
                sym(existing, "UpdatedOne", "fn", 1, 0),
                sym(existing, "UpdatedTwo", "fn", 2, 0),
            ],
        ));
        assert_eq!(index.file_count(), MAX_INDEXED_FILES);
        assert_eq!(index.total_symbols(), MAX_INDEXED_FILES + 1);
        assert_eq!(index.search("UpdatedOne", 5).len(), 1);

        // Removing a file frees capacity for a new file.
        assert!(index.remove_file(existing));
        assert!(index.upsert_file_symbols(
            "src/overflow.rs",
            vec![sym("src/overflow.rs", "OverflowSym", "fn", 1, 0)],
        ));
        assert_eq!(index.file_count(), MAX_INDEXED_FILES);
        assert_eq!(index.search("OverflowSym", 5).len(), 1);
    }
}
