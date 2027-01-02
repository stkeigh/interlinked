//! Deterministic frame damage coalescing, front-to-back opaque occlusion culling,
//! [`TrustDomain`] chrome border preservation, and instant [`HostKillSwitch`] blanking.

use interlinked_surface_proto::HostKillSwitch;
use mia_gpu::DamageRect;

use crate::domain_frame::TrustDomain;
use crate::surface_graph::{CompositorOutput, SurfaceId};

/// Default upper bound on coalesced damage rectangles emitted in a [`ComposedFramePlan`].
pub const MAX_COMPOSED_DAMAGE_RECTS: usize = 128;

/// Conservative cap on remainder fragments tracked during multi-rect occlusion subtraction.
///
/// If subtracting opaque occluders fragments a target beyond this cap, occlusion culling
/// conservatively treats the layer as visible rather than risking a false cull.
const MAX_COVERAGE_FRAGMENTS: usize = 256;

/// Single positioned surface layer submitted to [`plan_frame_composition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceLayerRect {
    /// Stable compositor surface identifier.
    pub surface_id: SurfaceId,
    /// Cryptographic trust domain owning this layer.
    pub domain: TrustDomain,
    /// Layer bounds in output physical pixels.
    pub bounds_px: DamageRect,
    /// Whether this layer is fully opaque across `bounds_px`.
    pub opaque: bool,
    /// Stacking order (higher values render in front of lower values).
    pub z_index: i32,
    /// Tamper-proof compositor chrome border width in physical pixels.
    pub border_px: u32,
    /// Pending damage rectangles in output physical pixels.
    pub damage: Vec<DamageRect>,
}

/// Deterministic composition plan for a single output frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComposedFramePlan {
    /// Surface IDs that must be composited, ordered front-to-back.
    pub visible_surfaces: Vec<SurfaceId>,
    /// Surface IDs culled because they are off-screen or completely occluded.
    pub occluded_surfaces: Vec<SurfaceId>,
    /// Count of visible layers whose non-zero compositor chrome border is preserved.
    pub preserved_chrome_borders: usize,
    /// Coalesced output-clipped damage rectangles capped at [`MAX_COMPOSED_DAMAGE_RECTS`].
    pub merged_damage: Vec<DamageRect>,
    /// `true` when [`HostKillSwitch::is_revoked`] forced an instant fail-closed frame blank.
    pub blanked_by_kill_switch: bool,
}

/// Deterministically coalesces `rects` into at most `max_rects` non-empty rectangles.
///
/// Processing steps:
/// 1. Drops empty rectangles (`w <= 0 || h <= 0`).
/// 2. Repeatedly merges overlapping or edge-adjacent rectangles to a fixed point.
/// 3. While `len > max_rects`, collapses the pair whose bounding-box union adds the smallest
///    pixel area (tie-broken by union area and canonical coordinates), then re-merges any newly
///    created overlaps or adjacencies.
///
/// When `max_rects == 0`, returns an empty `Vec` (strictly honoring `len <= max_rects`). For every
/// `max_rects >= 1`, no damaged pixel is ever lost.
#[must_use]
pub fn coalesce_damage_rects(rects: &[DamageRect], max_rects: usize) -> Vec<DamageRect> {
    if max_rects == 0 {
        return Vec::new();
    }

    let mut out: Vec<DamageRect> = rects.iter().copied().filter(|r| !r.is_empty()).collect();
    if out.is_empty() {
        return out;
    }

    merge_overlapping_and_adjacent(&mut out);

    while out.len() > max_rects {
        let Some((i, j)) = find_best_merge_pair(&out) else {
            break;
        };
        let merged = out[i].union(out[j]);
        out[i] = merged;
        out.remove(j);
        merge_overlapping_and_adjacent(&mut out);
    }

    out
}

/// Plans deterministic front-to-back composition for `output` under `kill_switch`.
///
/// When `kill_switch.is_revoked()` is `true`, returns an instant fail-closed blank frame with
/// `blanked_by_kill_switch = true`, zero visible surfaces, `preserved_chrome_borders = 0`, and
/// `merged_damage` covering the full output (if non-empty).
///
/// Otherwise, layers are sorted front-to-back (highest `z_index` first, ascending `surface_id.0`
/// tie-breaker), clipped to `output.size_px`, and culled against higher opaque layers. A lower
/// layer is occluded only when its bounds and `border_px` chrome frame are fully covered. Non-host
/// layers (`!domain.is_host_system()`) are never allowed to occlude a
/// [`TrustDomain::HostSystem`] layer's chrome border (`border_px > 0`).
#[must_use]
pub fn plan_frame_composition(
    output: &CompositorOutput,
    layers: &[SurfaceLayerRect],
    kill_switch: &HostKillSwitch,
) -> ComposedFramePlan {
    let output_bounds = output_bounds_rect(output);
    if kill_switch.is_revoked() {
        return build_blanked_plan(output_bounds);
    }

    let mut ordered: Vec<&SurfaceLayerRect> = layers.iter().collect();
    ordered.sort_by(|a, b| {
        b.z_index
            .cmp(&a.z_index)
            .then_with(|| a.surface_id.0.cmp(&b.surface_id.0))
    });

    let mut plan = ComposedFramePlan::default();
    let mut all_occluders: Vec<DamageRect> = Vec::new();
    let mut host_occluders: Vec<DamageRect> = Vec::new();
    let mut raw_damage: Vec<DamageRect> = Vec::new();

    for layer in ordered {
        let Some(clipped_bounds) = clip_rect(layer.bounds_px, output_bounds) else {
            plan.occluded_surfaces.push(layer.surface_id);
            continue;
        };

        let coverage_rect = layer_coverage_rect(layer, clipped_bounds, output_bounds);
        let occluders = if layer.domain.is_host_system() && layer.border_px > 0 {
            &host_occluders
        } else {
            &all_occluders
        };

        if is_fully_covered(coverage_rect, occluders) {
            plan.occluded_surfaces.push(layer.surface_id);
            continue;
        }

        plan.visible_surfaces.push(layer.surface_id);
        if layer.border_px > 0 {
            plan.preserved_chrome_borders += 1;
        }
        collect_clipped_damage(layer, output_bounds, &mut raw_damage);

        if layer.opaque {
            all_occluders.push(clipped_bounds);
            if layer.domain.is_host_system() {
                host_occluders.push(clipped_bounds);
            }
        }
    }

    plan.merged_damage = coalesce_damage_rects(&raw_damage, MAX_COMPOSED_DAMAGE_RECTS);
    plan
}

fn build_blanked_plan(output_bounds: DamageRect) -> ComposedFramePlan {
    let merged_damage = if output_bounds.is_empty() {
        Vec::new()
    } else {
        vec![output_bounds]
    };
    ComposedFramePlan {
        visible_surfaces: Vec::new(),
        occluded_surfaces: Vec::new(),
        preserved_chrome_borders: 0,
        merged_damage,
        blanked_by_kill_switch: true,
    }
}

fn layer_coverage_rect(
    layer: &SurfaceLayerRect,
    clipped_bounds: DamageRect,
    output_bounds: DamageRect,
) -> DamageRect {
    if layer.border_px == 0 {
        return clipped_bounds;
    }
    expand_and_clip_rect(layer.bounds_px, layer.border_px, output_bounds).unwrap_or(clipped_bounds)
}

fn collect_clipped_damage(
    layer: &SurfaceLayerRect,
    output_bounds: DamageRect,
    raw_damage: &mut Vec<DamageRect>,
) {
    for &rect in &layer.damage {
        if let Some(clipped) = clip_rect(rect, output_bounds) {
            raw_damage.push(clipped);
        }
    }
}

fn merge_overlapping_and_adjacent(rects: &mut Vec<DamageRect>) {
    rects.sort_by_key(|&r| rect_sort_key(r));
    while let Some((i, j)) = find_overlapping_pair(rects) {
        let merged = rects[i].union(rects[j]);
        rects[i] = merged;
        rects.remove(j);
    }
    rects.sort_by_key(|&r| rect_sort_key(r));
}

fn find_overlapping_pair(rects: &[DamageRect]) -> Option<(usize, usize)> {
    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            if rects_overlap_or_touch_edge(rects[i], rects[j]) {
                return Some((i, j));
            }
        }
    }
    None
}

fn find_best_merge_pair(rects: &[DamageRect]) -> Option<(usize, usize)> {
    #[derive(Clone, Copy)]
    struct MergeCandidate {
        growth: i128,
        union_area: i128,
        i: usize,
        j: usize,
    }

    let mut best: Option<MergeCandidate> = None;
    for i in 0..rects.len() {
        let area_i = i128::from(rects[i].area());
        for j in (i + 1)..rects.len() {
            let union_area = i128::from(rects[i].union(rects[j]).area());
            let growth = union_area - (area_i + i128::from(rects[j].area()));
            let candidate = MergeCandidate {
                growth,
                union_area,
                i,
                j,
            };
            let is_better = best.is_none_or(|b| {
                (
                    candidate.growth,
                    candidate.union_area,
                    candidate.i,
                    candidate.j,
                ) < (b.growth, b.union_area, b.i, b.j)
            });
            if is_better {
                best = Some(candidate);
            }
        }
    }
    best.map(|c| (c.i, c.j))
}

fn rects_overlap_or_touch_edge(a: DamageRect, b: DamageRect) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let ax0 = i64::from(a.x);
    let ay0 = i64::from(a.y);
    let ax1 = ax0 + i64::from(a.w);
    let ay1 = ay0 + i64::from(a.h);
    let bx0 = i64::from(b.x);
    let by0 = i64::from(b.y);
    let bx1 = bx0 + i64::from(b.w);
    let by1 = by0 + i64::from(b.h);

    let x_overlap = ax0 < bx1 && bx0 < ax1;
    let y_overlap = ay0 < by1 && by0 < ay1;
    let x_touch = ax0 <= bx1 && bx0 <= ax1;
    let y_touch = ay0 <= by1 && by0 <= ay1;

    (x_overlap && y_touch) || (y_overlap && x_touch)
}

const fn rect_sort_key(r: DamageRect) -> (i32, i32, i32, i32) {
    (r.y, r.x, r.h, r.w)
}

fn output_bounds_rect(output: &CompositorOutput) -> DamageRect {
    let w = i32::try_from(output.size_px[0]).unwrap_or(i32::MAX);
    let h = i32::try_from(output.size_px[1]).unwrap_or(i32::MAX);
    DamageRect::new(0, 0, w, h)
}

fn clip_rect(rect: DamageRect, bounds: DamageRect) -> Option<DamageRect> {
    if rect.is_empty() || bounds.is_empty() {
        return None;
    }
    let x0 = i64::from(rect.x).max(i64::from(bounds.x));
    let y0 = i64::from(rect.y).max(i64::from(bounds.y));
    let x1 = (i64::from(rect.x) + i64::from(rect.w)).min(i64::from(bounds.x) + i64::from(bounds.w));
    let y1 = (i64::from(rect.y) + i64::from(rect.h)).min(i64::from(bounds.y) + i64::from(bounds.h));
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    Some(DamageRect::new(
        clamp_i64_to_i32(x0),
        clamp_i64_to_i32(y0),
        clamp_i64_to_i32(x1 - x0),
        clamp_i64_to_i32(y1 - y0),
    ))
}

fn expand_and_clip_rect(
    rect: DamageRect,
    border_px: u32,
    bounds: DamageRect,
) -> Option<DamageRect> {
    if rect.is_empty() || bounds.is_empty() {
        return None;
    }
    let b = i64::from(border_px);
    let x0 = (i64::from(rect.x) - b).max(i64::from(bounds.x));
    let y0 = (i64::from(rect.y) - b).max(i64::from(bounds.y));
    let x1 =
        (i64::from(rect.x) + i64::from(rect.w) + b).min(i64::from(bounds.x) + i64::from(bounds.w));
    let y1 =
        (i64::from(rect.y) + i64::from(rect.h) + b).min(i64::from(bounds.y) + i64::from(bounds.h));
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    Some(DamageRect::new(
        clamp_i64_to_i32(x0),
        clamp_i64_to_i32(y0),
        clamp_i64_to_i32(x1 - x0),
        clamp_i64_to_i32(y1 - y0),
    ))
}

fn is_fully_covered(target: DamageRect, occluders: &[DamageRect]) -> bool {
    if target.is_empty() {
        return true;
    }
    if occluders.is_empty() {
        return false;
    }

    let mut remaining = vec![target];
    let mut next = Vec::new();
    for &cutter in occluders {
        if remaining.is_empty() {
            return true;
        }
        next.clear();
        for &subject in &remaining {
            subtract_rect(subject, cutter, &mut next);
            if next.len() > MAX_COVERAGE_FRAGMENTS {
                return false;
            }
        }
        std::mem::swap(&mut remaining, &mut next);
    }
    remaining.is_empty()
}

fn subtract_rect(subject: DamageRect, cutter: DamageRect, out: &mut Vec<DamageRect>) {
    let Some(inter) = clip_rect(subject, cutter) else {
        out.push(subject);
        return;
    };

    let sx0 = i64::from(subject.x);
    let sy0 = i64::from(subject.y);
    let sx1 = sx0 + i64::from(subject.w);
    let sy1 = sy0 + i64::from(subject.h);
    let ix0 = i64::from(inter.x);
    let iy0 = i64::from(inter.y);
    let ix1 = ix0 + i64::from(inter.w);
    let iy1 = iy0 + i64::from(inter.h);

    if iy0 > sy0 {
        out.push(make_rect_i64(sx0, sy0, sx1 - sx0, iy0 - sy0));
    }
    if sy1 > iy1 {
        out.push(make_rect_i64(sx0, iy1, sx1 - sx0, sy1 - iy1));
    }
    if ix0 > sx0 {
        out.push(make_rect_i64(sx0, iy0, ix0 - sx0, iy1 - iy0));
    }
    if sx1 > ix1 {
        out.push(make_rect_i64(ix1, iy0, sx1 - ix1, iy1 - iy0));
    }
}

fn make_rect_i64(x: i64, y: i64, w: i64, h: i64) -> DamageRect {
    DamageRect::new(
        clamp_i64_to_i32(x),
        clamp_i64_to_i32(y),
        clamp_i64_to_i32(w),
        clamp_i64_to_i32(h),
    )
}

fn clamp_i64_to_i32(value: i64) -> i32 {
    value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface_graph::{OutputId, OutputKind};

    fn test_output(width: u32, height: u32) -> CompositorOutput {
        CompositorOutput {
            id: OutputId(1),
            kind: OutputKind::LocalDisplay,
            size_px: [width, height],
            scale_milli: 1000,
        }
    }

    fn layer(
        id: u64,
        domain: TrustDomain,
        bounds_px: DamageRect,
        opaque: bool,
        z_index: i32,
        border_px: u32,
        damage: Vec<DamageRect>,
    ) -> SurfaceLayerRect {
        SurfaceLayerRect {
            surface_id: SurfaceId(id),
            domain,
            bounds_px,
            opaque,
            z_index,
            border_px,
            damage,
        }
    }

    fn rect_contains(outer: DamageRect, inner: DamageRect) -> bool {
        let ox0 = i64::from(outer.x);
        let oy0 = i64::from(outer.y);
        let ox1 = ox0 + i64::from(outer.w);
        let oy1 = oy0 + i64::from(outer.h);
        let ix0 = i64::from(inner.x);
        let iy0 = i64::from(inner.y);
        let ix1 = ix0 + i64::from(inner.w);
        let iy1 = iy0 + i64::from(inner.h);
        ix0 >= ox0 && iy0 >= oy0 && ix1 <= ox1 && iy1 <= oy1
    }

    #[test]
    fn coalesce_drops_empty_and_handles_zero_cap() {
        let input = [
            DamageRect::new(0, 0, 0, 10),
            DamageRect::new(5, 5, -3, 10),
            DamageRect::new(10, 10, 20, 20),
        ];
        assert!(coalesce_damage_rects(&input, 0).is_empty());
        assert_eq!(
            coalesce_damage_rects(&input, 4),
            vec![DamageRect::new(10, 10, 20, 20)]
        );
        assert!(coalesce_damage_rects(&[], 10).is_empty());
    }

    #[test]
    fn coalesce_merges_overlapping_and_adjacent_but_keeps_disjoint() {
        let rects = [
            DamageRect::new(100, 0, 20, 20),
            DamageRect::new(0, 0, 10, 10),
            DamageRect::new(10, 0, 15, 10), // horizontally adjacent
            DamageRect::new(0, 10, 25, 5),  // vertically adjacent to union above
            DamageRect::new(5, 5, 10, 12),  // overlapping inside union
        ];
        let coalesced = coalesce_damage_rects(&rects, 16);
        assert_eq!(
            coalesced,
            vec![
                DamageRect::new(0, 0, 25, 17),
                DamageRect::new(100, 0, 20, 20),
            ]
        );
    }

    #[test]
    fn coalesce_enforces_cap_by_smallest_area_growth_without_pixel_loss() {
        let rects = [
            DamageRect::new(0, 0, 10, 10),
            DamageRect::new(12, 0, 10, 10),  // gap 2 -> growth 20
            DamageRect::new(200, 0, 10, 10), // far away
            DamageRect::new(500, 500, 10, 10),
        ];
        let capped = coalesce_damage_rects(&rects, 3);
        assert_eq!(capped.len(), 3);
        assert_eq!(
            capped,
            vec![
                DamageRect::new(0, 0, 22, 10),
                DamageRect::new(200, 0, 10, 10),
                DamageRect::new(500, 500, 10, 10),
            ]
        );

        let one = coalesce_damage_rects(&rects, 1);
        assert_eq!(one.len(), 1);
        for r in rects {
            assert!(rect_contains(one[0], r));
        }

        // Determinism under reversed input order.
        let mut rev = rects;
        rev.reverse();
        assert_eq!(
            coalesce_damage_rects(&rev, 2),
            coalesce_damage_rects(&rects, 2)
        );
    }

    #[test]
    fn front_to_back_opaque_occlusion_and_translucent_passthrough() {
        let output = test_output(800, 600);
        let ks = HostKillSwitch::new();

        // Translucent overlay does NOT occlude lower layer.
        let translucent_layers = [
            layer(
                1,
                TrustDomain::LocalTrusted,
                DamageRect::new(0, 0, 400, 300),
                true,
                1,
                0,
                vec![DamageRect::new(10, 10, 20, 20)],
            ),
            layer(
                2,
                TrustDomain::LocalTrusted,
                DamageRect::new(0, 0, 400, 300),
                false,
                10,
                0,
                vec![DamageRect::new(30, 30, 20, 20)],
            ),
        ];
        let translucent_plan = plan_frame_composition(&output, &translucent_layers, &ks);
        assert_eq!(
            translucent_plan.visible_surfaces,
            vec![SurfaceId(2), SurfaceId(1)]
        );
        assert!(translucent_plan.occluded_surfaces.is_empty());
        assert_eq!(translucent_plan.merged_damage.len(), 2);

        // Two adjacent opaque higher layers together fully occlude lower layer.
        let opaque_layers = [
            layer(
                1,
                TrustDomain::LocalTrusted,
                DamageRect::new(100, 100, 400, 200),
                true,
                1,
                0,
                vec![DamageRect::new(120, 120, 50, 50)],
            ),
            layer(
                2,
                TrustDomain::LocalTrusted,
                DamageRect::new(100, 100, 200, 200),
                true,
                10,
                0,
                vec![DamageRect::new(100, 100, 10, 10)],
            ),
            layer(
                3,
                TrustDomain::LocalTrusted,
                DamageRect::new(300, 100, 200, 200),
                true,
                10,
                0,
                vec![DamageRect::new(490, 290, 20, 20)],
            ),
        ];
        let opaque_plan = plan_frame_composition(&output, &opaque_layers, &ks);
        assert_eq!(
            opaque_plan.visible_surfaces,
            vec![SurfaceId(2), SurfaceId(3)]
        );
        assert_eq!(opaque_plan.occluded_surfaces, vec![SurfaceId(1)]);
        assert_eq!(
            opaque_plan.merged_damage,
            vec![
                DamageRect::new(100, 100, 10, 10),
                DamageRect::new(490, 290, 20, 20),
            ]
        );
        assert!(!opaque_plan.blanked_by_kill_switch);
    }

    #[test]
    fn host_chrome_border_cannot_be_hidden_by_guest_surface() {
        let output = test_output(1920, 1080);
        let ks = HostKillSwitch::new();

        // Fullscreen opaque sandboxed agent tries to cover a HostSystem layer with a 4px border.
        let layers = [
            layer(
                10,
                TrustDomain::HostSystem,
                DamageRect::new(200, 200, 400, 300),
                true,
                1,
                4,
                vec![DamageRect::new(196, 196, 408, 4)],
            ),
            layer(
                20,
                TrustDomain::SandboxedAgent {
                    agent_id: "untrusted-ui".to_string(),
                },
                DamageRect::new(0, 0, 1920, 1080),
                true,
                100,
                3,
                vec![DamageRect::new(0, 0, 100, 100)],
            ),
        ];
        let plan = plan_frame_composition(&output, &layers, &ks);
        assert_eq!(plan.visible_surfaces, vec![SurfaceId(20), SurfaceId(10)]);
        assert!(plan.occluded_surfaces.is_empty());
        assert_eq!(plan.preserved_chrome_borders, 2);

        // A higher opaque HostSystem layer covering the full border DOES occlude the lower host layer.
        let host_cover_layers = [
            layer(
                10,
                TrustDomain::HostSystem,
                DamageRect::new(200, 200, 400, 300),
                true,
                1,
                4,
                Vec::new(),
            ),
            layer(
                11,
                TrustDomain::HostSystem,
                DamageRect::new(190, 190, 420, 320),
                true,
                5,
                0,
                Vec::new(),
            ),
        ];
        let host_plan = plan_frame_composition(&output, &host_cover_layers, &ks);
        assert_eq!(host_plan.visible_surfaces, vec![SurfaceId(11)]);
        assert_eq!(host_plan.occluded_surfaces, vec![SurfaceId(10)]);
        assert_eq!(host_plan.preserved_chrome_borders, 0);
    }

    #[test]
    fn guest_border_remains_visible_when_only_interior_is_covered() {
        let output = test_output(1280, 720);
        let ks = HostKillSwitch::new();
        let layers = [
            layer(
                1,
                TrustDomain::IsolatedMicroVm {
                    vm_id: "work-vm".to_string(),
                },
                DamageRect::new(100, 100, 300, 200),
                true,
                1,
                4,
                Vec::new(),
            ),
            layer(
                2,
                TrustDomain::LocalTrusted,
                DamageRect::new(100, 100, 300, 200),
                true,
                5,
                2,
                Vec::new(),
            ),
        ];
        let plan = plan_frame_composition(&output, &layers, &ks);
        assert_eq!(plan.visible_surfaces, vec![SurfaceId(2), SurfaceId(1)]);
        assert!(plan.occluded_surfaces.is_empty());
        assert_eq!(plan.preserved_chrome_borders, 2);
    }

    #[test]
    fn kill_switch_instantly_blanks_frame_with_full_output_damage() {
        let output = test_output(1920, 1080);
        let mut ks = HostKillSwitch::new();
        let _ = ks.trigger_esc_kill_switch();

        let layers = [
            layer(
                1,
                TrustDomain::RemotePeer {
                    peer_key_id: [0xAB; 32],
                },
                DamageRect::new(0, 0, 800, 600),
                true,
                10,
                4,
                vec![DamageRect::new(10, 10, 50, 50)],
            ),
            layer(
                2,
                TrustDomain::HostSystem,
                DamageRect::new(100, 100, 400, 300),
                true,
                20,
                4,
                vec![DamageRect::new(100, 100, 20, 20)],
            ),
        ];
        let plan = plan_frame_composition(&output, &layers, &ks);
        assert!(plan.blanked_by_kill_switch);
        assert!(plan.visible_surfaces.is_empty());
        assert_eq!(plan.preserved_chrome_borders, 0);
        assert_eq!(plan.merged_damage, vec![DamageRect::new(0, 0, 1920, 1080)]);

        // Empty output emits no damage rectangle even when blanked.
        let empty_plan = plan_frame_composition(&test_output(0, 1080), &layers, &ks);
        assert!(empty_plan.blanked_by_kill_switch);
        assert!(empty_plan.merged_damage.is_empty());
    }

    #[test]
    fn corner_touching_rects_remain_disjoint_under_cap() {
        let rects = [
            DamageRect::new(0, 0, 10, 10),
            DamageRect::new(10, 10, 10, 10),
        ];
        assert_eq!(coalesce_damage_rects(&rects, 4), rects.to_vec());
    }

    #[test]
    fn clips_damage_culls_offscreen_and_caps_merged_damage() {
        let output = test_output(1000, 1000);
        let ks = HostKillSwitch::new();

        let mut many_damage = Vec::new();
        for idx in 0..(MAX_COMPOSED_DAMAGE_RECTS + 16) {
            let col = (idx % 16) as i32;
            let row = (idx / 16) as i32;
            many_damage.push(DamageRect::new(col * 40, row * 40, 10, 10));
        }
        // Partially off-screen rect gets clipped to [990..1000, 990..1000].
        let clipped_src = DamageRect::new(990, 990, 50, 50);
        many_damage.push(clipped_src);

        let layers = [
            layer(
                1,
                TrustDomain::LocalTrusted,
                DamageRect::new(1200, 1200, 100, 100), // completely off-screen
                true,
                20,
                2,
                vec![DamageRect::new(1200, 1200, 50, 50)],
            ),
            layer(
                2,
                TrustDomain::LocalTrusted,
                DamageRect::new(-10, -10, 1050, 1050),
                true,
                10,
                0,
                many_damage.clone(),
            ),
        ];

        let plan = plan_frame_composition(&output, &layers, &ks);
        assert_eq!(plan.visible_surfaces, vec![SurfaceId(2)]);
        assert_eq!(plan.occluded_surfaces, vec![SurfaceId(1)]);
        assert_eq!(plan.preserved_chrome_borders, 0);
        assert!(plan.merged_damage.len() <= MAX_COMPOSED_DAMAGE_RECTS);

        // Every clipped source rect must be covered by at least one merged rect.
        let output_bounds = DamageRect::new(0, 0, 1000, 1000);
        for src in &many_damage {
            if let Some(expected) = clip_rect(*src, output_bounds) {
                assert!(
                    plan.merged_damage
                        .iter()
                        .any(|&merged| rect_contains(merged, expected))
                );
            }
        }
    }
}
