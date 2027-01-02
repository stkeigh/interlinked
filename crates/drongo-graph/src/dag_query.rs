//! Bounded DAG ancestry queries, deterministic lowest-common-ancestor lookup,
//! branch divergence metrics, and DAW layer composition previews.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::layers::{LayerTrack, MergeOutcome, compose_layers};
use crate::topology::CommitTopology;

/// Maximum number of commits visited in default bounded DAG traversals.
pub const MAX_DAG_WALK_NODES: usize = 16_384;

/// Divergence summary between a `head` commit and an `upstream` commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchDivergence {
    pub merge_base: Option<usize>,
    pub ahead: usize,
    pub behind: usize,
}

/// Summary of composing a set of DAW [`LayerTrack`]s without materializing deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerPreviewSummary {
    pub layer_count: usize,
    pub merged_symbol_count: usize,
    pub conflict_count: usize,
    pub clean: bool,
}

/// Returns up to `max_nodes` ancestors of `start` (including `start`) discovered via
/// deterministic BFS traversal over `topo`.
#[must_use]
pub fn ancestors_bounded(topo: &CommitTopology, start: usize, max_nodes: usize) -> BTreeSet<usize> {
    rev_walk_bounded(topo, start, max_nodes)
        .into_iter()
        .collect()
}

/// Finds the deterministic lowest common ancestor of rows `a` and `b` within
/// [`MAX_DAG_WALK_NODES`] per side.
///
/// Shared ancestors are ranked by:
/// 1. minimum `max(dist_a, dist_b)`
/// 2. minimum total distance `dist_a + dist_b`
/// 3. lowest row index
#[must_use]
pub fn find_merge_base(topo: &CommitTopology, a: usize, b: usize) -> Option<usize> {
    let dists_a = ancestor_distances_bounded(topo, a, MAX_DAG_WALK_NODES);
    let dists_b = ancestor_distances_bounded(topo, b, MAX_DAG_WALK_NODES);
    find_merge_base_from_dists(&dists_a, &dists_b)
}

/// Computes the merge base and ahead/behind commit counts between `head` and `upstream`,
/// bounded to [`MAX_DAG_WALK_NODES`] ancestors per side.
#[must_use]
pub fn compute_branch_divergence(
    topo: &CommitTopology,
    head: usize,
    upstream: usize,
) -> BranchDivergence {
    let head_dists = ancestor_distances_bounded(topo, head, MAX_DAG_WALK_NODES);
    let upstream_dists = ancestor_distances_bounded(topo, upstream, MAX_DAG_WALK_NODES);
    let merge_base = find_merge_base_from_dists(&head_dists, &upstream_dists);
    let ahead = head_dists
        .keys()
        .filter(|node| !upstream_dists.contains_key(node))
        .count();
    let behind = upstream_dists
        .keys()
        .filter(|node| !head_dists.contains_key(node))
        .count();

    BranchDivergence {
        merge_base,
        ahead,
        behind,
    }
}

/// Performs a deterministic BFS revision walk starting at `start`, returning at most
/// `limit` valid row indices.
#[must_use]
pub fn rev_walk_bounded(topo: &CommitTopology, start: usize, limit: usize) -> Vec<usize> {
    let count = topo.commit_count();
    if limit == 0 || start >= count {
        return Vec::new();
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut order = Vec::with_capacity(limit.min(count));

    visited.insert(start);
    queue.push_back(start);

    while let Some(node) = queue.pop_front() {
        order.push(node);
        if visited.len() >= limit {
            continue;
        }
        enqueue_unvisited_parents(topo, node, count, limit, &mut visited, &mut queue);
    }

    order
}

/// Previews the outcome of composing `layers` via [`compose_layers`].
#[must_use]
pub fn preview_layer_composition(layers: &[LayerTrack]) -> LayerPreviewSummary {
    let layer_count = layers.len();
    match compose_layers(layers) {
        MergeOutcome::Clean(merged) => LayerPreviewSummary {
            layer_count,
            merged_symbol_count: merged.len(),
            conflict_count: 0,
            clean: true,
        },
        MergeOutcome::Superposition { clean, forks } => LayerPreviewSummary {
            layer_count,
            merged_symbol_count: clean.len(),
            conflict_count: forks.len(),
            clean: false,
        },
    }
}

fn valid_row_parents(topo: &CommitTopology, node: usize, count: usize) -> &[u32] {
    if node >= count {
        return &[];
    }
    let Ok(row) = u32::try_from(node) else {
        return &[];
    };
    topo.parents_of(row)
}

fn enqueue_unvisited_parents(
    topo: &CommitTopology,
    node: usize,
    count: usize,
    limit: usize,
    visited: &mut BTreeSet<usize>,
    queue: &mut VecDeque<usize>,
) {
    for &parent_u32 in valid_row_parents(topo, node, count) {
        let parent = parent_u32 as usize;
        if parent < count && visited.insert(parent) {
            queue.push_back(parent);
            if visited.len() >= limit {
                break;
            }
        }
    }
}

fn ancestor_distances_bounded(
    topo: &CommitTopology,
    start: usize,
    max_nodes: usize,
) -> BTreeMap<usize, usize> {
    let mut dists = BTreeMap::new();
    let count = topo.commit_count();
    if max_nodes == 0 || start >= count {
        return dists;
    }

    let mut queue = VecDeque::new();
    dists.insert(start, 0);
    queue.push_back(start);

    while let Some(node) = queue.pop_front() {
        let Some(&dist) = dists.get(&node) else {
            continue;
        };
        let next_dist = dist.saturating_add(1);
        for &parent_u32 in valid_row_parents(topo, node, count) {
            if dists.len() >= max_nodes {
                return dists;
            }
            let parent = parent_u32 as usize;
            if parent < count && !dists.contains_key(&parent) {
                dists.insert(parent, next_dist);
                queue.push_back(parent);
            }
        }
    }

    dists
}

fn find_merge_base_from_dists(
    dists_a: &BTreeMap<usize, usize>,
    dists_b: &BTreeMap<usize, usize>,
) -> Option<usize> {
    let mut best: Option<((usize, usize, usize), usize)> = None;
    for (&node, &dist_a) in dists_a {
        let Some(&dist_b) = dists_b.get(&node) else {
            continue;
        };
        let score = (dist_a.max(dist_b), dist_a.saturating_add(dist_b), node);
        if best.is_none_or(|(best_score, _)| score < best_score) {
            best = Some((score, node));
        }
    }
    best.map(|(_, node)| node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::SymbolDelta;
    use drongo_syntax::SymbolId;
    use interlinked_crypto::blake3_hash;

    fn build_topology(parents: Vec<Vec<u32>>) -> CommitTopology {
        let oids: Vec<[u8; 20]> = (0..parents.len())
            .map(|idx| {
                let mut oid = [0u8; 20];
                let bytes = (idx as u64).to_be_bytes();
                oid[12..20].copy_from_slice(&bytes);
                oid
            })
            .collect();
        CommitTopology::from_commits(&oids, &parents)
    }

    fn make_delta(sym: u128, body: Option<&str>) -> SymbolDelta {
        SymbolDelta {
            symbol_id: SymbolId(sym),
            location_path: None,
            new_contract_hash: None,
            new_body: body.map(str::to_string),
            new_trivia: None,
            callees: Vec::new(),
        }
    }

    fn make_track(name: &str, deltas: Vec<SymbolDelta>) -> LayerTrack {
        let mut map = BTreeMap::new();
        for delta in deltas {
            map.insert(delta.symbol_id, delta);
        }
        LayerTrack {
            id: blake3_hash(name.as_bytes()),
            name: name.to_string(),
            muted: false,
            solo: false,
            deltas: map,
        }
    }

    #[test]
    fn linear_history_ancestors_lca_and_divergence() {
        // 0 -> 1 -> 2 -> 3
        let topo = build_topology(vec![vec![1], vec![2], vec![3], vec![]]);

        assert_eq!(
            ancestors_bounded(&topo, 1, MAX_DAG_WALK_NODES),
            BTreeSet::from([1, 2, 3])
        );
        assert_eq!(find_merge_base(&topo, 0, 2), Some(2));
        assert_eq!(find_merge_base(&topo, 2, 0), Some(2));
        assert_eq!(
            compute_branch_divergence(&topo, 0, 2),
            BranchDivergence {
                merge_base: Some(2),
                ahead: 2,
                behind: 0,
            }
        );
        assert_eq!(
            compute_branch_divergence(&topo, 3, 1),
            BranchDivergence {
                merge_base: Some(3),
                ahead: 0,
                behind: 2,
            }
        );
        assert_eq!(
            compute_branch_divergence(&topo, 1, 1),
            BranchDivergence {
                merge_base: Some(1),
                ahead: 0,
                behind: 0,
            }
        );
    }

    #[test]
    fn diamond_merge_and_tie_breaking_lca() {
        // Criss-cross / diamond:
        // 0 -> [1, 2], 1 -> [3, 4], 2 -> [3, 4], 3 -> [5], 4 -> [5], 5 -> []
        let topo = build_topology(vec![
            vec![1, 2],
            vec![3, 4],
            vec![3, 4],
            vec![5],
            vec![5],
            vec![],
        ]);
        // 3 and 4 tie on max(1, 1) = 1 and sum = 2; lowest row index (3) wins.
        assert_eq!(find_merge_base(&topo, 1, 2), Some(3));
        assert_eq!(find_merge_base(&topo, 0, 2), Some(2));
    }

    #[test]
    fn asymmetric_lca_prefers_min_max_distance_then_total_distance() {
        // 0 -> [1], 1 -> [3, 4], 2 -> [3, 4], 3 -> [5], 4 -> [5], 5 -> []
        // From 0 to 3: 2, from 2 to 3: 1 -> (max=2, sum=3, row=3)
        // From 0 to 4: 2, from 2 to 4: 1 -> (max=2, sum=3, row=4)
        // From 0 to 5: 3, from 2 to 5: 2 -> (max=3, sum=5, row=5)
        let topo = build_topology(vec![
            vec![1],
            vec![3, 4],
            vec![3, 4],
            vec![5],
            vec![5],
            vec![],
        ]);
        assert_eq!(find_merge_base(&topo, 0, 2), Some(3));

        // 0 -> [1], 1 -> [2], 2 -> [5] (dist 0->5 is 3)
        // 3 -> [4], 4 -> [5] (dist 3->5 is 2)
        // 5 -> [6]
        // Compare branch tips with disjoint mid-history.
        let fork_topo = build_topology(vec![
            vec![1],
            vec![2],
            vec![5],
            vec![4],
            vec![5],
            vec![6],
            vec![],
        ]);
        assert_eq!(
            compute_branch_divergence(&fork_topo, 0, 3),
            BranchDivergence {
                merge_base: Some(5),
                ahead: 3,
                behind: 2,
            }
        );
    }

    #[test]
    fn bounded_rev_walk_is_deterministic_and_capped() {
        // 0 -> [1, 2], 1 -> [3], 2 -> [3], 3 -> [4], 4 -> []
        let topo = build_topology(vec![vec![1, 2], vec![3], vec![3], vec![4], vec![]]);
        assert_eq!(rev_walk_bounded(&topo, 0, 0), Vec::<usize>::new());
        assert_eq!(rev_walk_bounded(&topo, 0, 1), vec![0]);
        assert_eq!(rev_walk_bounded(&topo, 0, 3), vec![0, 1, 2]);
        assert_eq!(rev_walk_bounded(&topo, 0, 10), vec![0, 1, 2, 3, 4]);
        assert_eq!(ancestors_bounded(&topo, 0, 3), BTreeSet::from([0, 1, 2]));
    }

    #[test]
    fn out_of_range_and_disjoint_nodes_are_safe() {
        // 0 -> [99] (dangling parent), 1 -> [] (disjoint root)
        let topo = build_topology(vec![vec![99], vec![]]);

        assert_eq!(rev_walk_bounded(&topo, 42, 10), Vec::<usize>::new());
        assert_eq!(ancestors_bounded(&topo, 42, 10), BTreeSet::new());
        assert_eq!(ancestors_bounded(&topo, 0, 10), BTreeSet::from([0]));
        assert_eq!(find_merge_base(&topo, 0, 42), None);
        assert_eq!(find_merge_base(&topo, 42, 99), None);
        assert_eq!(
            compute_branch_divergence(&topo, 42, 99),
            BranchDivergence {
                merge_base: None,
                ahead: 0,
                behind: 0,
            }
        );
        assert_eq!(
            compute_branch_divergence(&topo, 0, 1),
            BranchDivergence {
                merge_base: None,
                ahead: 1,
                behind: 1,
            }
        );
    }

    #[test]
    fn preview_layer_composition_reports_clean_and_conflict_summaries() {
        let track_a = make_track(
            "layer-a",
            vec![
                make_delta(1, Some("fn a() {}")),
                make_delta(2, Some("fn s() { 1 }")),
            ],
        );
        let track_clean = make_track("layer-clean", vec![make_delta(3, Some("fn c() {}"))]);

        let clean_summary = preview_layer_composition(&[track_a.clone(), track_clean]);
        assert_eq!(
            clean_summary,
            LayerPreviewSummary {
                layer_count: 2,
                merged_symbol_count: 3,
                conflict_count: 0,
                clean: true,
            }
        );

        let track_conflict = make_track("layer-b", vec![make_delta(2, Some("fn s() { 2 }"))]);
        let conflict_summary = preview_layer_composition(&[track_a, track_conflict]);
        assert_eq!(
            conflict_summary,
            LayerPreviewSummary {
                layer_count: 2,
                merged_symbol_count: 1,
                conflict_count: 1,
                clean: false,
            }
        );
    }

    #[test]
    fn preview_layer_composition_handles_empty_layers() {
        assert_eq!(
            preview_layer_composition(&[]),
            LayerPreviewSummary {
                layer_count: 0,
                merged_symbol_count: 0,
                conflict_count: 0,
                clean: true,
            }
        );
    }
}
