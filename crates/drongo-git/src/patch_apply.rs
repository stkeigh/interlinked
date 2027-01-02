//! Pure-Rust unified diff hunk parsing, selective hunk application, and deterministic 3-way line merge.
//!
//! Zero subprocess calls; every parser and applier check fails closed with [`GitError::CorruptPack`].

use std::collections::BTreeMap;

use crate::GitError;

const MAX_LCS_CELLS: usize = 250_000;
const MAX_ANCHOR_DEPTH: usize = 16;

/// Single line entry within a full unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchHunkLine {
    /// Unchanged context line prefixed with `' '`.
    Context(String),
    /// Added line prefixed with `'+'`.
    Added(String),
    /// Removed line prefixed with `'-'`.
    Removed(String),
}

/// Complete unified diff hunk preserving every body line without preview truncation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPatchHunk {
    /// 1-based starting line in the old text (`0` for pure insertion before line 1).
    pub old_start: usize,
    /// Number of old lines covered by this hunk.
    pub old_count: usize,
    /// 1-based starting line in the new text (`0` for pure deletion of an entire file).
    pub new_start: usize,
    /// Number of new lines covered by this hunk.
    pub new_count: usize,
    /// All hunk body lines in order (`Context`, `Added`, `Removed`).
    pub lines: Vec<PatchHunkLine>,
}

/// Structured metadata for a single conflict region emitted by [`merge3_lines`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflictBlock {
    /// 1-based line number of the opening `<<<<<<< ours` marker in [`MergeOutcomeLines::merged`].
    pub start_line: usize,
    /// Lines from `base` covered by this conflicting region.
    pub base_lines: Vec<String>,
    /// Lines from `ours` covered by this conflicting region.
    pub ours_lines: Vec<String>,
    /// Lines from `theirs` covered by this conflicting region.
    pub theirs_lines: Vec<String>,
}

/// Result of a deterministic 3-way line merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcomeLines {
    /// Merged text, including standard conflict markers when `conflict_count > 0`.
    pub merged: String,
    /// Number of conflict blocks emitted.
    pub conflict_count: usize,
    /// Structured metadata for each conflict block in output order.
    pub conflicts: Vec<MergeConflictBlock>,
}

/// Parses full unified diff hunks, preserving all body lines and enforcing `max_hunks`.
///
/// Validates `@@ -a,b +c,d @@` headers (defaulting omitted `,count` to `1`) and ignores
/// `\ No newline at end of file` markers.
pub fn parse_patch_hunks(diff: &str, max_hunks: usize) -> Result<Vec<ParsedPatchHunk>, GitError> {
    let mut hunks = Vec::new();
    let mut active: Option<HunkBuilder> = None;

    for (line_idx, raw_line) in diff.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if let Some(builder) = active.as_mut() {
            if builder.feed(line, line_no)?
                && let Some(finished) = active.take()
            {
                hunks.push(finished.into_hunk());
            }
            continue;
        }

        if line.starts_with("@@") {
            if hunks.len() >= max_hunks {
                return Err(GitError::CorruptPack(format!(
                    "patch exceeds max_hunks limit of {max_hunks} at line {line_no}"
                )));
            }
            let (old_start, old_count, new_start, new_count) = parse_hunk_header(line, line_no)?;
            let builder = HunkBuilder::new(old_start, old_count, new_start, new_count);
            if builder.is_complete() {
                hunks.push(builder.into_hunk());
            } else {
                active = Some(builder);
            }
        }
    }

    if let Some(builder) = active {
        return Err(GitError::CorruptPack(format!(
            "truncated patch hunk at EOF (expected old={}/{} new={}/{})",
            builder.old_seen, builder.old_count, builder.new_seen, builder.new_count
        )));
    }

    Ok(hunks)
}

struct HunkBuilder {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    old_seen: usize,
    new_seen: usize,
    lines: Vec<PatchHunkLine>,
}

impl HunkBuilder {
    fn new(old_start: usize, old_count: usize, new_start: usize, new_count: usize) -> Self {
        Self {
            old_start,
            old_count,
            new_start,
            new_count,
            old_seen: 0,
            new_seen: 0,
            lines: Vec::with_capacity(old_count.max(new_count).min(256)),
        }
    }

    const fn is_complete(&self) -> bool {
        self.old_seen == self.old_count && self.new_seen == self.new_count
    }

    /// Consumes one line; returns `Ok(true)` once the hunk reaches its declared line counts.
    fn feed(&mut self, line: &str, line_no: usize) -> Result<bool, GitError> {
        if let Some(rest) = line.strip_prefix(' ') {
            self.old_seen = checked_inc(self.old_seen, self.old_count, "old", line_no)?;
            self.new_seen = checked_inc(self.new_seen, self.new_count, "new", line_no)?;
            self.lines.push(PatchHunkLine::Context(rest.to_owned()));
            return Ok(self.is_complete());
        }
        if let Some(rest) = line.strip_prefix('+') {
            self.new_seen = checked_inc(self.new_seen, self.new_count, "new", line_no)?;
            self.lines.push(PatchHunkLine::Added(rest.to_owned()));
            return Ok(self.is_complete());
        }
        if let Some(rest) = line.strip_prefix('-') {
            self.old_seen = checked_inc(self.old_seen, self.old_count, "old", line_no)?;
            self.lines.push(PatchHunkLine::Removed(rest.to_owned()));
            return Ok(self.is_complete());
        }
        if line.starts_with("\\ No newline at end of file") {
            return Ok(false);
        }
        Err(GitError::CorruptPack(format!(
            "unexpected hunk line prefix at line {line_no}: {line:?}"
        )))
    }

    fn into_hunk(self) -> ParsedPatchHunk {
        ParsedPatchHunk {
            old_start: self.old_start,
            old_count: self.old_count,
            new_start: self.new_start,
            new_count: self.new_count,
            lines: self.lines,
        }
    }
}

fn checked_inc(
    current: usize,
    limit: usize,
    side: &str,
    line_no: usize,
) -> Result<usize, GitError> {
    let next = current
        .checked_add(1)
        .ok_or_else(|| GitError::CorruptPack(format!("hunk line counter overflow at {line_no}")))?;
    if next > limit {
        return Err(GitError::CorruptPack(format!(
            "hunk {side} line count exceeds header limit {limit} at line {line_no}"
        )));
    }
    Ok(next)
}

fn parse_hunk_header(line: &str, line_no: usize) -> Result<(usize, usize, usize, usize), GitError> {
    let after_open = line.strip_prefix("@@ ").ok_or_else(|| {
        GitError::CorruptPack(format!("malformed hunk header at line {line_no}: {line:?}"))
    })?;
    let (coords, trailing) = after_open.split_once(" @@").ok_or_else(|| {
        GitError::CorruptPack(format!(
            "hunk header missing closing ' @@' at line {line_no}: {line:?}"
        ))
    })?;
    if !trailing.is_empty() && !trailing.starts_with(' ') {
        return Err(GitError::CorruptPack(format!(
            "malformed hunk header suffix at line {line_no}: {line:?}"
        )));
    }
    let mut parts = coords.split_whitespace();
    let old_tok = parts
        .next()
        .and_then(|t| t.strip_prefix('-'))
        .ok_or_else(|| {
            GitError::CorruptPack(format!(
                "hunk header missing '-start[,count]' at line {line_no}: {line:?}"
            ))
        })?;
    let new_tok = parts
        .next()
        .and_then(|t| t.strip_prefix('+'))
        .ok_or_else(|| {
            GitError::CorruptPack(format!(
                "hunk header missing '+start[,count]' at line {line_no}: {line:?}"
            ))
        })?;
    if parts.next().is_some() {
        return Err(GitError::CorruptPack(format!(
            "hunk header has unexpected extra token at line {line_no}: {line:?}"
        )));
    }
    let (old_start, old_count) = parse_hunk_range(old_tok, line_no)?;
    let (new_start, new_count) = parse_hunk_range(new_tok, line_no)?;
    Ok((old_start, old_count, new_start, new_count))
}

fn parse_hunk_range(token: &str, line_no: usize) -> Result<(usize, usize), GitError> {
    if let Some((start_s, count_s)) = token.split_once(',') {
        let start = start_s.parse::<usize>().map_err(|_| {
            GitError::CorruptPack(format!("invalid hunk start {start_s:?} at line {line_no}"))
        })?;
        let count = count_s.parse::<usize>().map_err(|_| {
            GitError::CorruptPack(format!("invalid hunk count {count_s:?} at line {line_no}"))
        })?;
        Ok((start, count))
    } else {
        let start = token.parse::<usize>().map_err(|_| {
            GitError::CorruptPack(format!("invalid hunk start {token:?} at line {line_no}"))
        })?;
        Ok((start, 1))
    }
}

/// Selectively applies the chosen hunk indices to `base`, failing closed on any mismatch.
///
/// Indices are sorted and deduplicated. Out-of-range indices, overlapping hunks, out-of-bounds
/// line offsets, malformed hunk counts, and context/removed line mismatches all return
/// [`GitError::CorruptPack`]. Trailing newline semantics from `base` are preserved cleanly.
pub fn apply_selected_hunks(
    base: &str,
    hunks: &[ParsedPatchHunk],
    selected_indices: &[usize],
) -> Result<String, GitError> {
    if selected_indices.is_empty() {
        return Ok(base.to_owned());
    }

    let (base_lines, has_trailing_nl) = split_lines_preserve_trailing(base);
    let ordered = validate_and_order_hunks(hunks, selected_indices, base_lines.len())?;

    let mut out = Vec::with_capacity(base_lines.len());
    let mut cursor = 0usize;

    for span in ordered {
        let hunk = &hunks[span.hunk_idx];
        for &line in &base_lines[cursor..span.start] {
            out.push(line.to_owned());
        }
        apply_single_hunk(
            &base_lines,
            span.start,
            span.end,
            span.hunk_idx,
            hunk,
            &mut out,
        )?;
        cursor = span.end;
    }

    for &line in &base_lines[cursor..] {
        out.push(line.to_owned());
    }

    Ok(join_lines(&out, has_trailing_nl))
}

#[derive(Debug, Clone, Copy)]
struct HunkSpan {
    start: usize,
    end: usize,
    hunk_idx: usize,
}

fn validate_and_order_hunks(
    hunks: &[ParsedPatchHunk],
    selected_indices: &[usize],
    base_len: usize,
) -> Result<Vec<HunkSpan>, GitError> {
    let mut indices = selected_indices.to_vec();
    indices.sort_unstable();
    indices.dedup();

    let mut spans = Vec::with_capacity(indices.len());
    for idx in indices {
        let hunk = hunks.get(idx).ok_or_else(|| {
            GitError::CorruptPack(format!(
                "selected hunk index {idx} out of range (len={})",
                hunks.len()
            ))
        })?;
        validate_hunk_body_counts(hunk, idx)?;
        let (start, end) = compute_hunk_span(hunk, idx, base_len)?;
        spans.push(HunkSpan {
            start,
            end,
            hunk_idx: idx,
        });
    }

    spans.sort_by_key(|s| (s.start, s.end, s.hunk_idx));
    for pair in spans.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        let same_insert_point =
            prev.start == prev.end && curr.start == curr.end && prev.start == curr.start;
        if curr.start < prev.end || same_insert_point {
            return Err(GitError::CorruptPack(format!(
                "overlapping selected hunks {} ([{}..{})) and {} ([{}..{}))",
                prev.hunk_idx, prev.start, prev.end, curr.hunk_idx, curr.start, curr.end
            )));
        }
    }

    Ok(spans)
}

fn validate_hunk_body_counts(hunk: &ParsedPatchHunk, idx: usize) -> Result<(), GitError> {
    let mut old_seen = 0usize;
    let mut new_seen = 0usize;
    for line in &hunk.lines {
        match line {
            PatchHunkLine::Context(_) => {
                old_seen = old_seen.saturating_add(1);
                new_seen = new_seen.saturating_add(1);
            }
            PatchHunkLine::Removed(_) => {
                old_seen = old_seen.saturating_add(1);
            }
            PatchHunkLine::Added(_) => {
                new_seen = new_seen.saturating_add(1);
            }
        }
    }
    if old_seen != hunk.old_count || new_seen != hunk.new_count {
        return Err(GitError::CorruptPack(format!(
            "hunk {idx} body count mismatch: header old={}/new={}, body old={old_seen}/new={new_seen}",
            hunk.old_count, hunk.new_count
        )));
    }
    Ok(())
}

fn compute_hunk_span(
    hunk: &ParsedPatchHunk,
    idx: usize,
    base_len: usize,
) -> Result<(usize, usize), GitError> {
    let start = if hunk.old_count == 0 {
        hunk.old_start
    } else if hunk.old_start == 0 {
        return Err(GitError::CorruptPack(format!(
            "hunk {idx} has invalid old_start=0 with old_count={}",
            hunk.old_count
        )));
    } else {
        hunk.old_start - 1
    };

    let end = start
        .checked_add(hunk.old_count)
        .ok_or_else(|| GitError::CorruptPack(format!("hunk {idx} line range overflow")))?;
    if end > base_len {
        return Err(GitError::CorruptPack(format!(
            "hunk {idx} range [{start}..{end}) exceeds base line count {base_len}"
        )));
    }
    Ok((start, end))
}

fn apply_single_hunk(
    base_lines: &[&str],
    start: usize,
    end: usize,
    hunk_idx: usize,
    hunk: &ParsedPatchHunk,
    out: &mut Vec<String>,
) -> Result<(), GitError> {
    let mut pos = start;
    for line in &hunk.lines {
        match line {
            PatchHunkLine::Context(expected) => {
                verify_base_line(base_lines, pos, expected, hunk_idx, "context")?;
                out.push(expected.clone());
                pos += 1;
            }
            PatchHunkLine::Removed(expected) => {
                verify_base_line(base_lines, pos, expected, hunk_idx, "removed")?;
                pos += 1;
            }
            PatchHunkLine::Added(added) => {
                out.push(added.clone());
            }
        }
    }
    if pos != end {
        return Err(GitError::CorruptPack(format!(
            "hunk {hunk_idx} consumed {} lines instead of {}",
            pos - start,
            end - start
        )));
    }
    Ok(())
}

fn verify_base_line(
    base_lines: &[&str],
    pos: usize,
    expected: &str,
    hunk_idx: usize,
    kind: &str,
) -> Result<(), GitError> {
    match base_lines.get(pos) {
        Some(&actual) if actual == expected => Ok(()),
        Some(&actual) => Err(GitError::CorruptPack(format!(
            "hunk {hunk_idx} {kind} mismatch at line {}: expected {expected:?}, found {actual:?}",
            pos + 1
        ))),
        None => Err(GitError::CorruptPack(format!(
            "hunk {hunk_idx} {kind} line {} out of bounds",
            pos + 1
        ))),
    }
}

/// Performs a deterministic 3-way line merge of `ours` and `theirs` relative to `base`.
///
/// Disjoint edits auto-merge cleanly, identical edits collapse cleanly, and overlapping
/// conflicting edits emit standard `<<<<<<< ours` / `=======` / `>>>>>>> theirs` markers
/// accompanied by structured [`MergeConflictBlock`] metadata.
#[must_use]
pub fn merge3_lines(base: &str, ours: &str, theirs: &str) -> MergeOutcomeLines {
    let (base_lines, base_nl) = split_lines_preserve_trailing(base);
    let (ours_lines, ours_nl) = split_lines_preserve_trailing(ours);
    let (theirs_lines, theirs_nl) = split_lines_preserve_trailing(theirs);

    let ours_map = build_base_match_map(&base_lines, &ours_lines);
    let theirs_map = build_base_match_map(&base_lines, &theirs_lines);

    let mut out = Vec::new();
    let mut conflicts = Vec::new();
    let mut cursors = MergeCursors {
        base: 0,
        ours: 0,
        theirs: 0,
    };

    while cursors.base < base_lines.len()
        || cursors.ours < ours_lines.len()
        || cursors.theirs < theirs_lines.len()
    {
        if cursors.base < base_lines.len()
            && ours_map[cursors.base] == Some(cursors.ours)
            && theirs_map[cursors.base] == Some(cursors.theirs)
        {
            out.push(base_lines[cursors.base].to_owned());
            cursors.base += 1;
            cursors.ours += 1;
            cursors.theirs += 1;
            continue;
        }

        let end = next_merge_boundary(
            &base_lines,
            &ours_lines,
            &theirs_lines,
            &ours_map,
            &theirs_map,
            cursors,
        );
        emit_merge_region(
            &base_lines[cursors.base..end.base],
            &ours_lines[cursors.ours..end.ours],
            &theirs_lines[cursors.theirs..end.theirs],
            &mut out,
            &mut conflicts,
        );
        cursors = end;
    }

    let has_trailing_nl = resolve_trailing_newline(base_nl, ours_nl, theirs_nl);
    let merged = join_lines(&out, has_trailing_nl);
    let conflict_count = conflicts.len();
    MergeOutcomeLines {
        merged,
        conflict_count,
        conflicts,
    }
}

#[derive(Debug, Clone, Copy)]
struct MergeCursors {
    base: usize,
    ours: usize,
    theirs: usize,
}

fn next_merge_boundary(
    base_lines: &[&str],
    ours_lines: &[&str],
    theirs_lines: &[&str],
    ours_map: &[Option<usize>],
    theirs_map: &[Option<usize>],
    cursors: MergeCursors,
) -> MergeCursors {
    let mut b_end = cursors.base;
    if b_end < base_lines.len() && (ours_map[b_end].is_none() || theirs_map[b_end].is_none()) {
        b_end += 1;
        while b_end < base_lines.len() && (ours_map[b_end].is_none() || theirs_map[b_end].is_none())
        {
            b_end += 1;
        }
    }

    let o_end = if b_end < base_lines.len() {
        ours_map[b_end].unwrap_or(ours_lines.len())
    } else {
        ours_lines.len()
    };
    let t_end = if b_end < base_lines.len() {
        theirs_map[b_end].unwrap_or(theirs_lines.len())
    } else {
        theirs_lines.len()
    };

    MergeCursors {
        base: b_end,
        ours: o_end,
        theirs: t_end,
    }
}

fn emit_merge_region(
    base_slice: &[&str],
    ours_slice: &[&str],
    theirs_slice: &[&str],
    out: &mut Vec<String>,
    conflicts: &mut Vec<MergeConflictBlock>,
) {
    if ours_slice == theirs_slice || theirs_slice == base_slice {
        out.extend(ours_slice.iter().map(|&s| s.to_owned()));
        return;
    }
    if ours_slice == base_slice {
        out.extend(theirs_slice.iter().map(|&s| s.to_owned()));
        return;
    }

    let start_line = out.len() + 1;
    out.push("<<<<<<< ours".to_owned());
    out.extend(ours_slice.iter().map(|&s| s.to_owned()));
    out.push("=======".to_owned());
    out.extend(theirs_slice.iter().map(|&s| s.to_owned()));
    out.push(">>>>>>> theirs".to_owned());

    conflicts.push(MergeConflictBlock {
        start_line,
        base_lines: base_slice.iter().map(|&s| s.to_owned()).collect(),
        ours_lines: ours_slice.iter().map(|&s| s.to_owned()).collect(),
        theirs_lines: theirs_slice.iter().map(|&s| s.to_owned()).collect(),
    });
}

fn resolve_trailing_newline(base_nl: bool, ours_nl: bool, theirs_nl: bool) -> bool {
    if ours_nl == theirs_nl || ours_nl != base_nl {
        ours_nl
    } else {
        theirs_nl
    }
}

fn build_base_match_map(base: &[&str], side: &[&str]) -> Vec<Option<usize>> {
    let mut map = vec![None; base.len()];
    let pairs = compute_lcs_matches(base, side, 0, 0, 0);
    for (b_idx, s_idx) in pairs {
        if let Some(slot) = map.get_mut(b_idx) {
            *slot = Some(s_idx);
        }
    }
    map
}

fn compute_lcs_matches(
    base: &[&str],
    side: &[&str],
    b_offset: usize,
    s_offset: usize,
    depth: usize,
) -> Vec<(usize, usize)> {
    let (prefix, suffix) = common_affix_lengths(base, side);
    let mut matches = Vec::with_capacity(prefix + suffix);

    for i in 0..prefix {
        matches.push((b_offset + i, s_offset + i));
    }

    let b_mid = &base[prefix..base.len() - suffix];
    let s_mid = &side[prefix..side.len() - suffix];
    if !b_mid.is_empty() && !s_mid.is_empty() {
        let cells = b_mid.len().saturating_mul(s_mid.len());
        if cells <= MAX_LCS_CELLS {
            matches.extend(lcs_dp_matches(
                b_mid,
                s_mid,
                b_offset + prefix,
                s_offset + prefix,
            ));
        } else if depth < MAX_ANCHOR_DEPTH {
            matches.extend(anchor_matches(
                b_mid,
                s_mid,
                b_offset + prefix,
                s_offset + prefix,
                depth + 1,
            ));
        }
    }

    let b_tail = base.len() - suffix;
    let s_tail = side.len() - suffix;
    for i in 0..suffix {
        matches.push((b_offset + b_tail + i, s_offset + s_tail + i));
    }

    matches
}

fn common_affix_lengths(base: &[&str], side: &[&str]) -> (usize, usize) {
    let mut prefix = 0;
    while prefix < base.len() && prefix < side.len() && base[prefix] == side[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < base.len() - prefix
        && suffix < side.len() - prefix
        && base[base.len() - 1 - suffix] == side[side.len() - 1 - suffix]
    {
        suffix += 1;
    }
    (prefix, suffix)
}

fn lcs_dp_matches(
    base: &[&str],
    side: &[&str],
    b_offset: usize,
    s_offset: usize,
) -> Vec<(usize, usize)> {
    let rows = base.len() + 1;
    let cols = side.len() + 1;
    let mut dp = vec![0u32; rows * cols];

    for i in (0..base.len()).rev() {
        for j in (0..side.len()).rev() {
            let val = if base[i] == side[j] {
                dp[(i + 1) * cols + (j + 1)].saturating_add(1)
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
            dp[i * cols + j] = val;
        }
    }

    let mut matches = Vec::with_capacity(dp[0] as usize);
    let (mut i, mut j) = (0usize, 0usize);
    while i < base.len() && j < side.len() {
        if base[i] == side[j] {
            matches.push((b_offset + i, s_offset + j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    matches
}

fn anchor_matches(
    base: &[&str],
    side: &[&str],
    b_offset: usize,
    s_offset: usize,
    depth: usize,
) -> Vec<(usize, usize)> {
    let base_unique = unique_line_positions(base);
    let side_unique = unique_line_positions(side);

    let mut candidates = Vec::new();
    for (i, line) in base.iter().enumerate() {
        if let (Some(&b_pos), Some(&s_pos)) = (base_unique.get(line), side_unique.get(line))
            && b_pos == i
        {
            candidates.push((b_pos, s_pos));
        }
    }

    let anchors = longest_increasing_pairs(&candidates);
    if anchors.is_empty() {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let (mut b_prev, mut s_prev) = (0usize, 0usize);
    for (b_idx, s_idx) in anchors {
        if b_idx > b_prev && s_idx > s_prev {
            matches.extend(compute_lcs_matches(
                &base[b_prev..b_idx],
                &side[s_prev..s_idx],
                b_offset + b_prev,
                s_offset + s_prev,
                depth,
            ));
        }
        matches.push((b_offset + b_idx, s_offset + s_idx));
        b_prev = b_idx + 1;
        s_prev = s_idx + 1;
    }

    if b_prev < base.len() && s_prev < side.len() {
        matches.extend(compute_lcs_matches(
            &base[b_prev..],
            &side[s_prev..],
            b_offset + b_prev,
            s_offset + s_prev,
            depth,
        ));
    }

    matches
}

fn unique_line_positions<'a>(lines: &[&'a str]) -> BTreeMap<&'a str, usize> {
    let mut seen: BTreeMap<&'a str, Option<usize>> = BTreeMap::new();
    for (idx, &line) in lines.iter().enumerate() {
        seen.entry(line)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(idx));
    }
    seen.into_iter()
        .filter_map(|(line, opt)| opt.map(|idx| (line, idx)))
        .collect()
}

fn longest_increasing_pairs(pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    if pairs.is_empty() {
        return Vec::new();
    }
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];

    for (idx, &(_, s_pos)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&tail_idx| pairs[tail_idx].1 < s_pos);
        if pos > 0 {
            prev[idx] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(idx);
        } else {
            tails[pos] = idx;
        }
    }

    let mut result = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(idx) = cur {
        result.push(pairs[idx]);
        cur = prev[idx];
    }
    result.reverse();
    result
}

fn split_lines_preserve_trailing(text: &str) -> (Vec<&str>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let has_trailing_nl = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    (body.split('\n').collect(), has_trailing_nl)
}

fn join_lines(lines: &[String], has_trailing_nl: bool) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    if has_trailing_nl {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn multi_hunk_diff_over_20_lines() -> String {
        let mut diff = String::from(
            "\
diff --git a/src/demo.rs b/src/demo.rs
index 1111111..2222222 100644
--- a/src/demo.rs
+++ b/src/demo.rs
@@ -1,3 +1,22 @@
 line1
-old_line2
+new_line2
",
        );
        for i in 0..19 {
            diff.push_str(&format!("+added_{i}\n"));
        }
        diff.push_str(
            " line3
@@ -10 +29,2 @@
-single_old
+single_new_a
+single_new_b
\\ No newline at end of file
",
        );
        diff
    }

    #[test]
    fn parse_patch_hunks_preserves_full_lines_and_omitted_counts() -> Result<(), GitError> {
        let diff = multi_hunk_diff_over_20_lines();
        let hunks = parse_patch_hunks(&diff, 10)?;
        assert_eq!(hunks.len(), 2);

        assert_eq!(hunks[0].old_start, 1);
        assert_eq!(hunks[0].old_count, 3);
        assert_eq!(hunks[0].new_start, 1);
        assert_eq!(hunks[0].new_count, 22);
        // 2 context + 1 removed + 20 added = 23 lines (not truncated to 16).
        assert_eq!(hunks[0].lines.len(), 23);
        assert_eq!(
            hunks[0].lines[0],
            PatchHunkLine::Context("line1".to_owned())
        );
        assert_eq!(
            hunks[0].lines[1],
            PatchHunkLine::Removed("old_line2".to_owned())
        );
        assert_eq!(
            hunks[0].lines[2],
            PatchHunkLine::Added("new_line2".to_owned())
        );
        assert_eq!(
            hunks[0].lines[22],
            PatchHunkLine::Context("line3".to_owned())
        );

        assert_eq!(hunks[1].old_start, 10);
        assert_eq!(hunks[1].old_count, 1);
        assert_eq!(hunks[1].new_start, 29);
        assert_eq!(hunks[1].new_count, 2);
        assert_eq!(hunks[1].lines.len(), 3);
        Ok(())
    }

    #[test]
    fn parse_patch_hunks_enforces_max_hunks_and_rejects_malformed() {
        let diff = multi_hunk_diff_over_20_lines();
        assert!(matches!(
            parse_patch_hunks(&diff, 1),
            Err(GitError::CorruptPack(_))
        ));
        assert!(matches!(
            parse_patch_hunks("@@ -bad +header @@\n+x\n", 4),
            Err(GitError::CorruptPack(_))
        ));
        assert!(matches!(
            parse_patch_hunks("@@ -1,2 +1,1 @@\n-only_one\n", 4),
            Err(GitError::CorruptPack(_))
        ));
        assert!(matches!(
            parse_patch_hunks("@@ -1,1 +1,1 @@\n?bad_prefix\n", 4),
            Err(GitError::CorruptPack(_))
        ));
    }

    fn two_hunk_base_and_patch() -> Result<(String, Vec<ParsedPatchHunk>), GitError> {
        let base = "l1\nl2\nl3\nl4\nl5\nl6\nl7\n".to_owned();
        let diff = "\
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
 l1
-l2
+L2
 l3
@@ -5,3 +5,4 @@
 l5
-l6
+L6a
+L6b
 l7
";
        let hunks = parse_patch_hunks(diff, 10)?;
        Ok((base, hunks))
    }

    #[test]
    fn apply_selected_hunks_supports_subset_both_empty_and_dedup() -> Result<(), GitError> {
        let (base, hunks) = two_hunk_base_and_patch()?;

        let only_first = apply_selected_hunks(&base, &hunks, &[0])?;
        assert_eq!(only_first, "l1\nL2\nl3\nl4\nl5\nl6\nl7\n");

        let only_second = apply_selected_hunks(&base, &hunks, &[1])?;
        assert_eq!(only_second, "l1\nl2\nl3\nl4\nl5\nL6a\nL6b\nl7\n");

        let both_unsorted_dup = apply_selected_hunks(&base, &hunks, &[1, 0, 1])?;
        assert_eq!(both_unsorted_dup, "l1\nL2\nl3\nl4\nl5\nL6a\nL6b\nl7\n");

        let empty = apply_selected_hunks(&base, &hunks, &[])?;
        assert_eq!(empty, base);

        let no_nl_base = "l1\nl2\nl3\nl4\nl5\nl6\nl7";
        let no_nl_applied = apply_selected_hunks(no_nl_base, &hunks, &[0])?;
        assert_eq!(no_nl_applied, "l1\nL2\nl3\nl4\nl5\nl6\nl7");
        Ok(())
    }

    #[test]
    fn apply_selected_hunks_fails_closed_on_invalid_inputs() -> Result<(), GitError> {
        let (base, hunks) = two_hunk_base_and_patch()?;

        assert!(matches!(
            apply_selected_hunks(&base, &hunks, &[2]),
            Err(GitError::CorruptPack(_))
        ));

        let mismatched_base = "l1\nWRONG\nl3\nl4\nl5\nl6\nl7\n";
        assert!(matches!(
            apply_selected_hunks(mismatched_base, &hunks, &[0]),
            Err(GitError::CorruptPack(_))
        ));

        let short_base = "l1\nl2\n";
        assert!(matches!(
            apply_selected_hunks(short_base, &hunks, &[1]),
            Err(GitError::CorruptPack(_))
        ));

        let overlap_diff = "\
@@ -1,2 +1,2 @@
-l1
+A1
 l2
@@ -2,2 +2,2 @@
-l2
+B2
 l3
";
        let overlap_hunks = parse_patch_hunks(overlap_diff, 10)?;
        assert!(matches!(
            apply_selected_hunks(&base, &overlap_hunks, &[0, 1]),
            Err(GitError::CorruptPack(_))
        ));
        Ok(())
    }

    #[test]
    fn apply_selected_hunks_handles_pure_insertion_into_empty_base() -> Result<(), GitError> {
        let diff = "@@ -0,0 +1,2 @@\n+first\n+second\n";
        let hunks = parse_patch_hunks(diff, 4)?;
        let out = apply_selected_hunks("", &hunks, &[0])?;
        assert_eq!(out, "first\nsecond");
        Ok(())
    }

    #[test]
    fn merge3_lines_auto_merges_disjoint_and_collapses_identical() {
        let base = "a\nb\nc\nd\ne\n";
        let ours_disjoint = "a\nB\nc\nd\ne\n";
        let theirs_disjoint = "a\nb\nc\nD\ne\n";
        let disjoint = merge3_lines(base, ours_disjoint, theirs_disjoint);
        assert_eq!(disjoint.conflict_count, 0);
        assert!(disjoint.conflicts.is_empty());
        assert_eq!(disjoint.merged, "a\nB\nc\nD\ne\n");

        let same_edit = merge3_lines(base, "a\nX\nc\nd\ne\n", "a\nX\nc\nd\ne\n");
        assert_eq!(same_edit.conflict_count, 0);
        assert!(same_edit.conflicts.is_empty());
        assert_eq!(same_edit.merged, "a\nX\nc\nd\ne\n");
    }

    #[test]
    fn merge3_lines_emits_conflict_markers_and_metadata() {
        let base = "a\nb\nc\nd\n";
        let ours = "a\nOURS\nc\nOURS_2\n";
        let theirs = "a\nTHEIRS\nc\nTHEIRS_2\n";
        let outcome = merge3_lines(base, ours, theirs);

        assert_eq!(outcome.conflict_count, 2);
        assert_eq!(outcome.conflicts.len(), 2);
        assert_eq!(
            outcome.merged,
            "\
a
<<<<<<< ours
OURS
=======
THEIRS
>>>>>>> theirs
c
<<<<<<< ours
OURS_2
=======
THEIRS_2
>>>>>>> theirs
"
        );
        assert_eq!(outcome.conflicts[0].start_line, 2);
        assert_eq!(outcome.conflicts[0].base_lines, vec!["b"]);
        assert_eq!(outcome.conflicts[0].ours_lines, vec!["OURS"]);
        assert_eq!(outcome.conflicts[0].theirs_lines, vec!["THEIRS"]);

        assert_eq!(outcome.conflicts[1].start_line, 8);
        assert_eq!(outcome.conflicts[1].base_lines, vec!["d"]);
        assert_eq!(outcome.conflicts[1].ours_lines, vec!["OURS_2"]);
        assert_eq!(outcome.conflicts[1].theirs_lines, vec!["THEIRS_2"]);
    }

    #[test]
    fn merge3_lines_handles_prepend_and_append_without_conflict() {
        let base = "a\nb\nc\n";
        let ours = "head\na\nb\nc\n";
        let theirs = "a\nb\nc\ntail\n";
        let outcome = merge3_lines(base, ours, theirs);
        assert_eq!(outcome.conflict_count, 0);
        assert_eq!(outcome.merged, "head\na\nb\nc\ntail\n");
    }
}
