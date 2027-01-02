//! Clean-room `SpaceCreative` viewport state, ArtCraft creative studio pipelines, and primitive emitter:
//! - Power-of-2 quantized `f64 -> f32` anti-jitter 3D/CAD camera origin shifting
//!   ([`mia_gpu::CameraOrigin`], [`mia_gpu::DVec3`], [`mia_gpu::choose_origin_3d`]).
//! - Drift-free `254.016 GHz` rational timeline playhead stepping
//!   ([`interlinked_model::Tick`], [`interlinked_model::FrameRate`]).
//! - Coalesced stroke/nudge undo history with `MergedToNoOp` self-cancellation and
//!   `clean_epoch` save barrier ([`interlinked_model::CoalescedHistory`]).
//! - Wired Ring-1 creative engines: `interlinked-creative-core` (OKLCH CMS, bounded Bézier
//!   flattening, fail-closed PDF redaction), `interlinked-codec-indd` (INDD -> IDML),
//!   `interlinked-cad-solve` (LM+QR parametric solver), and `interlinked-dsp` (wait-free audio).

use interlinked_cad_solve::{
    Constraint, ConstraintKind, DxfEntity, PointId, SketchPoint, SolveConfig,
    emit_dxf_r12_document, sketch_points_to_closed_dxf_lines, solve_sketch,
};
use interlinked_codec_indd::{InddError, InddLimits, emit_idml_designmap, parse_indd_bytes};
use interlinked_creative_core::CreativeError;
use interlinked_creative_core::bezier_path::{
    CubicBez, Point2, QuadBez, cubic_to_quadratics_bounded,
};
use interlinked_creative_core::color_cms::{OkLch, RgbF32, linear_to_srgb, oklch_to_linear_srgb};
use interlinked_creative_core::palette_gen::{
    HarmonyScheme, PaletteSwatch, generate_oklch_harmony,
};
use interlinked_creative_core::pdf_cos::{
    PdfGlyphSpan, RedactionBox, redact_and_verify_fail_closed,
};
use interlinked_creative_core::raster_export::{
    MAX_RASTER_DIM, RgbaImage, encode_png_rgba8, verify_png_chunks,
};
use interlinked_creative_core::svg_emit::emit_svg_document_from_quads;
use interlinked_crypto::blake3_hash;
use interlinked_dsp::{
    AdsrEnvelope, AdsrParams, AudioRing, MixTrack, PolyBlepOsc, ThreeBandEq, ThreeBandEqParams,
    WavBuffer, WavFormat, WaveShape, decode_wav_bytes, encode_wav_pcm16, mix_tracks_stereo,
};
use interlinked_model::{CoalescableTx, CoalescedHistory, FrameRate, MergeOutcome, Tick};
use mia_gpu::{
    CameraOrigin, DVec3, PrimKind, UberPrimitiveInstance, ZOOM_QUANTIZE_RATIO, choose_origin_3d,
};

const GAMUT_EPS: f32 = 1e-4;
const STROKE_NOOP_EPSILON: f64 = 1e-9;
const DEFAULT_TIMELINE_FRAMES: i64 = 240;
const TIMELINE_BAR_RESERVE_PX: i32 = 28;
const GIZMO_ARM_HALF_LEN_PX: f32 = 18.0;
const GIZMO_ARM_THICKNESS_PX: f32 = 2.0;
const GIZMO_PIVOT_SIZE_PX: f32 = 6.0;

const COLOR_VIEWPORT_BG: u32 = 0x1E22_2AFF;
const COLOR_GIZMO_X: u32 = 0xE06C_75FF;
const COLOR_GIZMO_Y: u32 = 0x98C3_79FF;
const COLOR_GIZMO_ORIGIN: u32 = 0x61AF_EFFF;
const COLOR_TIMELINE_TRACK: u32 = 0x2C31_3CFF;
const COLOR_TIMELINE_FILL: u32 = 0x56B6_C2FF;
const COLOR_PLAYHEAD: u32 = 0xE5C0_7BFF;

/// Reversible 2D viewport stroke/nudge delta implementing [`CoalescableTx`] with
/// automatic [`MergeOutcome::MergedToNoOp`] self-cancellation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CreativeStrokeTx {
    pub delta_x: f64,
    pub delta_y: f64,
}

impl CreativeStrokeTx {
    /// Constructs a new stroke delta transaction.
    #[must_use]
    pub const fn new(delta_x: f64, delta_y: f64) -> Self {
        Self { delta_x, delta_y }
    }
}

impl CoalescableTx<(f64, f64)> for CreativeStrokeTx {
    fn apply(&mut self, state: &mut (f64, f64)) {
        state.0 += self.delta_x;
        state.1 += self.delta_y;
    }

    fn undo(&mut self, state: &mut (f64, f64)) {
        state.0 -= self.delta_x;
        state.1 -= self.delta_y;
    }

    fn merge_with(&mut self, next: &Self) -> MergeOutcome {
        let merged_x = self.delta_x + next.delta_x;
        let merged_y = self.delta_y + next.delta_y;
        if merged_x.abs() <= STROKE_NOOP_EPSILON && merged_y.abs() <= STROKE_NOOP_EPSILON {
            self.delta_x = 0.0;
            self.delta_y = 0.0;
            MergeOutcome::MergedToNoOp
        } else {
            self.delta_x = merged_x;
            self.delta_y = merged_y;
            MergeOutcome::Merged
        }
    }

    fn label(&self) -> &str {
        "creative.stroke"
    }
}

/// Active ArtCraft studio tool mode hosted inside `SpaceCreative`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CreativeStudioTool {
    #[default]
    VectorBezier,
    ColorCmsProof,
    PdfRedaction,
    InddLayout,
    CadSketch,
    AudioTimeline,
}

impl CreativeStudioTool {
    /// Canonical cycling order across all six creative studios.
    pub const ALL: [Self; 6] = [
        Self::VectorBezier,
        Self::ColorCmsProof,
        Self::PdfRedaction,
        Self::InddLayout,
        Self::CadSketch,
        Self::AudioTimeline,
    ];

    /// Advances to the next creative studio tool in cyclic order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::VectorBezier => Self::ColorCmsProof,
            Self::ColorCmsProof => Self::PdfRedaction,
            Self::PdfRedaction => Self::InddLayout,
            Self::InddLayout => Self::CadSketch,
            Self::CadSketch => Self::AudioTimeline,
            Self::AudioTimeline => Self::VectorBezier,
        }
    }

    /// Returns a concise human-readable label for HUD and toolbar rendering.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VectorBezier => "Vector Bezier",
            Self::ColorCmsProof => "Color CMS Proof",
            Self::PdfRedaction => "PDF Redaction",
            Self::InddLayout => "INDD Layout",
            Self::CadSketch => "CAD Sketch",
            Self::AudioTimeline => "Audio Timeline",
        }
    }

    /// Returns a distinct RGBA accent color for the active studio indicator.
    #[must_use]
    pub const fn accent_rgba(self) -> u32 {
        match self {
            Self::VectorBezier => 0x98C3_79FF,
            Self::ColorCmsProof => 0xC678_DDFF,
            Self::PdfRedaction => 0xE06C_75FF,
            Self::InddLayout => 0x61AF_EFFF,
            Self::CadSketch => 0x56B6_C2FF,
            Self::AudioTimeline => 0xE5C0_7BFF,
        }
    }
}

/// Supported pure Sans-I/O export formats for `SpaceCreative`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreativeExportKind {
    Png,
    Svg,
    Dxf,
    Wav,
}

impl CreativeExportKind {
    /// Returns the canonical lowercase format identifier (`"png"`, `"svg"`, `"dxf"`, `"wav"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Svg => "svg",
            Self::Dxf => "dxf",
            Self::Wav => "wav",
        }
    }

    /// Returns the file extension without leading dot (`"png"`, `"svg"`, `"dxf"`, `"wav"`).
    #[must_use]
    pub const fn extension(self) -> &'static str {
        self.as_str()
    }
}

/// Deterministic in-memory export artifact produced by [`CreativeViewportState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreativeExportArtifact {
    pub kind: CreativeExportKind,
    pub bytes: Vec<u8>,
    pub summary: String,
    pub blake3_hex: String,
}

/// Interactive state for a 3D/CAD and rational-timeline creative viewport.
pub struct CreativeViewportState {
    pub active_tool: CreativeStudioTool,
    bounds_center: DVec3,
    bounds_extent: f64,
    view_center: DVec3,
    view_span: f64,
    camera_origin: CameraOrigin,
    playhead: Tick,
    timeline_duration: Tick,
    frame_rate: FrameRate,
    canvas_offset: (f64, f64),
    history: CoalescedHistory<(f64, f64), CreativeStrokeTx>,
    last_export_summary: Option<String>,
}

impl Default for CreativeViewportState {
    fn default() -> Self {
        Self::new(DVec3::ZERO, 1_000.0, 100.0, FrameRate::FPS_24)
    }
}

impl CreativeViewportState {
    /// Creates a new [`CreativeViewportState`] anchored around `bounds_center` with
    /// an exact rational timeline at `frame_rate`.
    #[must_use]
    pub fn new(
        bounds_center: DVec3,
        bounds_extent: f64,
        view_span: f64,
        frame_rate: FrameRate,
    ) -> Self {
        let camera_origin =
            choose_origin_3d(bounds_center, bounds_extent, bounds_center, view_span);
        let timeline_duration = Tick::from_frames(DEFAULT_TIMELINE_FRAMES, frame_rate)
            .or_else(|| Tick::from_seconds(10))
            .unwrap_or(Tick::ZERO);
        Self {
            active_tool: CreativeStudioTool::default(),
            bounds_center,
            bounds_extent,
            view_center: bounds_center,
            view_span,
            camera_origin,
            playhead: Tick::ZERO,
            timeline_duration,
            frame_rate,
            canvas_offset: (0.0, 0.0),
            history: CoalescedHistory::new(),
            last_export_summary: None,
        }
    }

    /// Advances [`Self::active_tool`] to the next [`CreativeStudioTool`] and returns it.
    pub fn cycle_tool(&mut self) -> CreativeStudioTool {
        self.active_tool = self.active_tool.next();
        self.active_tool
    }

    /// Updates the camera view center and span, preserving the active [`CameraOrigin`]
    /// while inside its drift hysteresis envelope and re-anchoring via [`choose_origin_3d`]
    /// when drifting out of bounds or entering deep zoom quantization.
    pub fn set_view(&mut self, view_center: DVec3, view_span: f64) {
        self.view_center = view_center;
        self.view_span = view_span;
        let should_quantize = view_span.is_finite()
            && view_span > 0.0
            && self.bounds_extent > 0.0
            && view_span < self.bounds_extent / ZOOM_QUANTIZE_RATIO;
        let entered_quant_regime = should_quantize && self.camera_origin.quant_step == 0.0;
        if entered_quant_regime || !self.camera_origin.origin_usable(view_center, view_span) {
            self.camera_origin = choose_origin_3d(
                self.bounds_center,
                self.bounds_extent,
                view_center,
                view_span,
            );
        }
    }

    /// Translates the 3D camera center by `delta` in double-precision world units.
    pub fn pan_world(&mut self, delta: DVec3) {
        let next = DVec3::new(
            self.view_center.x + delta.x,
            self.view_center.y + delta.y,
            self.view_center.z + delta.z,
        );
        self.set_view(next, self.view_span);
    }

    /// Projects a double-precision world point into camera-origin-relative `[f32; 3]`
    /// GPU coordinates without precision collapse at geospatial scales (`1e7`).
    #[must_use]
    pub fn rel_f32(&self, world: DVec3) -> [f32; 3] {
        self.camera_origin.rel_f32(world)
    }

    /// Returns the active anti-jitter [`CameraOrigin`].
    #[must_use]
    pub const fn camera_origin(&self) -> CameraOrigin {
        self.camera_origin
    }

    /// Returns the current double-precision camera target center.
    #[must_use]
    pub const fn view_center(&self) -> DVec3 {
        self.view_center
    }

    /// Returns the current viewport world span.
    #[must_use]
    pub const fn view_span(&self) -> f64 {
        self.view_span
    }

    /// Advances or rewinds the rational `254.016 GHz` timeline playhead by `delta_frames`
    /// without floating-point accumulation drift, clamping at `Tick::ZERO`.
    pub fn step_frames(&mut self, delta_frames: i64) -> Option<Tick> {
        let next = if let Some(tpf) = self.frame_rate.ticks_per_frame_exact() {
            let delta_ticks = delta_frames.checked_mul(tpf)?;
            self.playhead.checked_add(Tick(delta_ticks))?
        } else {
            let current_frame = self.playhead.to_frame_floor(self.frame_rate)?;
            let target_frame = current_frame.checked_add(delta_frames)?;
            Tick::from_frames(target_frame, self.frame_rate)?
        };
        let clamped = Tick(next.0.max(0));
        self.playhead = clamped;
        Some(clamped)
    }

    /// Updates the timeline total duration to an exact frame count at the active frame rate.
    pub fn set_timeline_duration_frames(&mut self, frames: i64) -> Option<Tick> {
        if frames <= 0 {
            return None;
        }
        let duration = Tick::from_frames(frames, self.frame_rate)?;
        self.timeline_duration = duration;
        Some(duration)
    }

    /// Returns the current rational playhead position in `254.016 GHz` ticks.
    #[must_use]
    pub const fn playhead(&self) -> Tick {
        self.playhead
    }

    /// Returns the floored integer frame index corresponding to the current playhead.
    #[must_use]
    pub fn playhead_frame(&self) -> Option<i64> {
        self.playhead.to_frame_floor(self.frame_rate)
    }

    /// Returns the configured rational [`FrameRate`].
    #[must_use]
    pub const fn frame_rate(&self) -> FrameRate {
        self.frame_rate
    }

    /// Returns the configured timeline duration in ticks.
    #[must_use]
    pub const fn timeline_duration(&self) -> Tick {
        self.timeline_duration
    }

    /// Applies a reversible `(delta_x, delta_y)` drag/nudge stroke through the coalesced
    /// undo history (respecting `clean_epoch` save barriers and `MergedToNoOp` cancellation).
    pub fn apply_stroke(&mut self, delta_x: f64, delta_y: f64) {
        self.history.push(
            &mut self.canvas_offset,
            CreativeStrokeTx::new(delta_x, delta_y),
        );
    }

    /// Applies an arrow-key nudge through the coalesced [`CreativeStrokeTx`] undo stack.
    pub fn apply_nudge(&mut self, delta_x: f64, delta_y: f64) {
        self.apply_stroke(delta_x, delta_y);
    }

    /// Undoes the most recent stroke entry.
    pub fn undo_stroke(&mut self) -> bool {
        self.history.undo(&mut self.canvas_offset)
    }

    /// Alias for [`Self::undo_stroke`].
    pub fn undo(&mut self) -> bool {
        self.undo_stroke()
    }

    /// Redoes the next undone stroke entry.
    pub fn redo_stroke(&mut self) -> bool {
        self.history.redo(&mut self.canvas_offset)
    }

    /// Alias for [`Self::redo_stroke`].
    pub fn redo(&mut self) -> bool {
        self.redo_stroke()
    }

    /// Converts a perceptual OKLCH swatch through linear sRGB into display sRGB and reports
    /// whether the source color lies within the sRGB gamut.
    #[must_use]
    pub fn proof_oklch_swatch(&self, oklch: OkLch) -> (RgbF32, bool) {
        let lin = oklch_to_linear_srgb(oklch);
        let in_gamut = lin.r.is_finite()
            && lin.g.is_finite()
            && lin.b.is_finite()
            && (-GAMUT_EPS..=1.0 + GAMUT_EPS).contains(&lin.r)
            && (-GAMUT_EPS..=1.0 + GAMUT_EPS).contains(&lin.g)
            && (-GAMUT_EPS..=1.0 + GAMUT_EPS).contains(&lin.b);
        let srgb = RgbF32::new(
            linear_to_srgb(lin.r.clamp(0.0, 1.0)),
            linear_to_srgb(lin.g.clamp(0.0, 1.0)),
            linear_to_srgb(lin.b.clamp(0.0, 1.0)),
        );
        (srgb, in_gamut)
    }

    /// Generates a perceptual OKLCH color harmony relative to `seed` against the dark studio
    /// background (`#181c26`), complete with sRGB bytes, hex strings, and WCAG 2.1 contrast ratios.
    #[must_use]
    pub fn proof_oklch_harmony(&self, seed: OkLch, scheme: HarmonyScheme) -> Vec<PaletteSwatch> {
        generate_oklch_harmony(seed, scheme, [24, 28, 38])
    }

    /// Flattens a cubic Bézier stroke into a bounded contiguous quadratic chain for Slug GPU rendering.
    #[must_use]
    pub fn flatten_cubic_stroke(&self, cubic: CubicBez, tolerance: f32) -> Vec<QuadBez> {
        cubic_to_quadratics_bounded(cubic, f64::from(tolerance))
    }

    /// Applies fail-closed PDF glyph span redaction and returns the surviving spans with their
    /// deterministic `BLAKE3` verification proof digest.
    pub fn redact_pdf_spans_fail_closed(
        &self,
        spans: &[PdfGlyphSpan],
        redactions: &[RedactionBox],
    ) -> Result<(Vec<PdfGlyphSpan>, [u8; 32]), CreativeError> {
        redact_and_verify_fail_closed(spans, redactions)
    }

    /// Parses a binary INDD container under bounded limits and emits an IDML `designmap.xml`
    /// alongside the parsed object record count.
    pub fn inspect_indd_and_emit_idml(&self, bytes: &[u8]) -> Result<(usize, String), InddError> {
        let doc = parse_indd_bytes(bytes, &InddLimits::default())?;
        let story_ids: Vec<String> = doc
            .objects
            .iter()
            .map(|obj| format!("obj_{}", obj.object_id))
            .collect();
        let story_refs: Vec<&str> = story_ids.iter().map(String::as_str).collect();
        let designmap = emit_idml_designmap(&doc, &story_refs);
        Ok((doc.objects.len(), designmap))
    }

    /// Solves a 2D parametric distance constraint from the fixed origin `(0, 0)` to a free sketch
    /// point starting at `initial_xy`, returning `(solved_x, solved_y, iterations)`.
    pub fn solve_parametric_distance_sketch(
        &self,
        initial_xy: (f64, f64),
        target_dist: f64,
    ) -> Result<(f64, f64, usize), String> {
        if !initial_xy.0.is_finite()
            || !initial_xy.1.is_finite()
            || !target_dist.is_finite()
            || target_dist < 0.0
        {
            return Err("invalid non-finite or negative CAD sketch input".to_owned());
        }
        let mut points = vec![
            SketchPoint::fixed(0.0, 0.0),
            SketchPoint::new(initial_xy.0, initial_xy.1),
        ];
        let constraints = vec![Constraint::new(
            1,
            ConstraintKind::Distance {
                a: PointId(0),
                b: PointId(1),
                dist: target_dist,
            },
        )];
        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        if !report.converged {
            return Err(format!(
                "CAD sketch failed to converge (residual={:.3e}, conflicts={})",
                report.max_residual,
                report.conflicting_ids.len()
            ));
        }
        Ok((points[1].x, points[1].y, report.iterations))
    }

    /// Feeds `samples` through a wait-free SPSC [`AudioRing`] and meters the peak finite amplitude.
    #[must_use]
    pub fn meter_audio_frame_peak(&self, samples: &[f32]) -> f32 {
        if samples.is_empty() {
            return 0.0;
        }
        let ring = AudioRing::new(samples.len());
        let pushed = ring.push_slice(samples);
        let mut drained = vec![0.0_f32; pushed];
        let popped = ring.pop_slice_or_silence(&mut drained);
        let mut peak = 0.0_f32;
        for &sample in drained.iter().take(popped) {
            if sample.is_finite() {
                peak = peak.max(sample.abs());
            }
        }
        peak
    }

    /// Returns the summary string of the most recent export artifact, if any.
    #[must_use]
    pub fn last_export_summary(&self) -> Option<&str> {
        self.last_export_summary.as_deref()
    }

    /// Rasterizes the active studio canvas (background, origin axes, and shifted cubic Bézier
    /// stroke) into a verified RGBA8 PNG artifact and records its summary digest.
    pub fn export_png_rgba(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<CreativeExportArtifact, CreativeError> {
        let bg = COLOR_VIEWPORT_BG.to_be_bytes();
        let accent = self.active_tool.accent_rgba().to_be_bytes();
        let quads = self.active_bezier_quads(width, height);
        let mut img = RgbaImage::rasterize_quads(width, height, bg, accent, &quads)?;
        self.draw_export_origin_axes(&mut img);
        let bytes = encode_png_rgba8(&img)?;
        let header = verify_png_chunks(&bytes)?;
        let blake3_hex = blake3_hex_lower(&bytes);
        let short_hash = blake3_hex.get(..8).unwrap_or(blake3_hex.as_str());
        let summary = format!(
            "PNG {}x{} ({}B, {} chunks, #{short_hash})",
            header.width,
            header.height,
            bytes.len(),
            header.chunk_count
        );
        self.last_export_summary = Some(summary.clone());
        Ok(CreativeExportArtifact {
            kind: CreativeExportKind::Png,
            bytes,
            summary,
            blake3_hex,
        })
    }

    /// Emits a canonical XML-safe SVG document for the active studio cubic Bézier stroke shifted
    /// by [`Self::canvas_offset`] and records its summary digest.
    pub fn export_svg_document(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<CreativeExportArtifact, CreativeError> {
        if width == 0 || height == 0 || width > MAX_RASTER_DIM || height > MAX_RASTER_DIM {
            return Err(CreativeError::InvalidRasterDimensions {
                width,
                height,
                max_dim: MAX_RASTER_DIM,
            });
        }
        let quads = self.active_bezier_quads(width, height);
        let stroke_hex = format!(
            "#{:06x}",
            (self.active_tool.accent_rgba() >> 8) & 0x00FF_FFFF
        );
        let svg = emit_svg_document_from_quads(width, height, &quads, &stroke_hex);
        let bytes = svg.into_bytes();
        let blake3_hex = blake3_hex_lower(&bytes);
        let short_hash = blake3_hex.get(..8).unwrap_or(blake3_hex.as_str());
        let summary = format!(
            "SVG {}x{} ({} quads, {}B, #{short_hash})",
            width,
            height,
            quads.len(),
            bytes.len()
        );
        self.last_export_summary = Some(summary.clone());
        Ok(CreativeExportArtifact {
            kind: CreativeExportKind::Svg,
            bytes,
            summary,
            blake3_hex,
        })
    }

    /// Solves a parametric distance sketch anchored at `(0, 0)` shifted by
    /// [`Self::canvas_offset`], emits an ASCII DXF R12 (`AC1009`) document with closed sketch
    /// lines and an origin circle, and records its summary digest.
    pub fn export_dxf_r12(&mut self) -> Result<CreativeExportArtifact, String> {
        let (ox, oy) = self.canvas_offset;
        if !ox.is_finite() || !oy.is_finite() {
            return Err("invalid non-finite canvas offset for DXF export".to_owned());
        }
        let mut points = vec![
            SketchPoint::fixed(ox, oy),
            SketchPoint::new(ox + 24.0, oy + 7.0),
            SketchPoint::new(ox + 36.0, oy + 33.0),
        ];
        let constraints = vec![
            Constraint::new(
                1,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                2,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 30.0,
                },
            ),
            Constraint::new(
                3,
                ConstraintKind::Perpendicular {
                    a1: PointId(0),
                    a2: PointId(1),
                    b1: PointId(1),
                    b2: PointId(2),
                },
            ),
            Constraint::new(
                4,
                ConstraintKind::Distance {
                    a: PointId(1),
                    b: PointId(2),
                    dist: 40.0,
                },
            ),
        ];
        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        if !report.converged {
            return Err(format!(
                "DXF sketch solve failed to converge (residual={:.3e})",
                report.max_residual
            ));
        }
        let mut entities =
            sketch_points_to_closed_dxf_lines("SKETCH", &points).map_err(|e| e.to_string())?;
        entities.push(DxfEntity::Circle {
            layer: "ORIGIN".to_owned(),
            cx: ox,
            cy: oy,
            radius: 5.0,
        });
        let dxf = emit_dxf_r12_document(&entities).map_err(|e| e.to_string())?;
        let bytes = dxf.into_bytes();
        let blake3_hex = blake3_hex_lower(&bytes);
        let short_hash = blake3_hex.get(..8).unwrap_or(blake3_hex.as_str());
        let summary = format!(
            "DXF R12 ({} entities, {}B, #{short_hash})",
            entities.len(),
            bytes.len()
        );
        self.last_export_summary = Some(summary.clone());
        Ok(CreativeExportArtifact {
            kind: CreativeExportKind::Dxf,
            bytes,
            summary,
            blake3_hex,
        })
    }

    /// Synthesizes a deterministic stereo PolyBLEP triad shaped by an ADSR envelope and 3-band
    /// RBJ EQ, mixes via [`mix_tracks_stereo`], encodes to canonical PCM16 RIFF WAVE, verifies
    /// the round-trip via [`decode_wav_bytes`], and records the summary digest.
    pub fn export_wav_pcm16(
        &mut self,
        sample_rate: u32,
        duration_ms: u32,
    ) -> Result<CreativeExportArtifact, String> {
        if !(8_000..=96_000).contains(&sample_rate) {
            return Err(format!(
                "invalid WAV sample_rate {sample_rate}Hz (expected 8000..=96000)"
            ));
        }
        if !(20..=2_000).contains(&duration_ms) {
            return Err(format!(
                "invalid WAV duration_ms {duration_ms}ms (expected 20..=2000)"
            ));
        }
        let frames_u64 = (u64::from(sample_rate) * u64::from(duration_ms)) / 1_000;
        let frames =
            usize::try_from(frames_u64).map_err(|_| "WAV frame count overflow".to_owned())?;

        let tracks = [
            synthesize_chord_track(
                "root",
                220.0,
                WaveShape::Saw,
                -0.5,
                0.25,
                sample_rate,
                frames,
            )?,
            synthesize_chord_track(
                "third",
                277.18,
                WaveShape::Sine,
                0.0,
                0.30,
                sample_rate,
                frames,
            )?,
            synthesize_chord_track(
                "fifth",
                329.63,
                WaveShape::Square,
                0.5,
                0.20,
                sample_rate,
                frames,
            )?,
        ];
        let mix = mix_tracks_stereo(&tracks, sample_rate).map_err(|e| e.to_string())?;
        let wav_buf = WavBuffer {
            format: WavFormat::Pcm16,
            sample_rate,
            channels: 2,
            samples: mix.interleaved_stereo,
        };
        let bytes = encode_wav_pcm16(&wav_buf).map_err(|e| e.to_string())?;
        verify_wav_round_trip(&bytes, sample_rate, frames)?;

        let blake3_hex = blake3_hex_lower(&bytes);
        let summary = format!("wav {sample_rate}Hz {duration_ms}ms {}B", bytes.len());
        self.last_export_summary = Some(summary.clone());
        Ok(CreativeExportArtifact {
            kind: CreativeExportKind::Wav,
            bytes,
            summary,
            blake3_hex,
        })
    }

    fn active_bezier_quads(&self, width: u32, height: u32) -> Vec<QuadBez> {
        let cx = f64::from(width) * 0.5 + self.canvas_offset.0;
        let cy = f64::from(height) * 0.5 + self.canvas_offset.1;
        let span = f64::from(width.min(height)) * 0.3;
        let cubic = CubicBez::new(
            Point2::new(cx - span, cy),
            Point2::new(cx - span * 0.4, cy - span),
            Point2::new(cx + span * 0.4, cy + span),
            Point2::new(cx + span, cy),
        );
        cubic_to_quadratics_bounded(cubic, 0.5)
    }

    fn draw_export_origin_axes(&self, img: &mut RgbaImage) {
        let cx = (f64::from(img.width) * 0.5 + self.canvas_offset.0).round() as i32;
        let cy = (f64::from(img.height) * 0.5 + self.canvas_offset.1).round() as i32;
        let arm = i32::try_from(img.width.min(img.height) / 6).unwrap_or(24);
        img.draw_line_bresenham(cx - arm, cy, cx + arm, cy, COLOR_GIZMO_X.to_be_bytes());
        img.draw_line_bresenham(cx, cy - arm, cx, cy + arm, COLOR_GIZMO_Y.to_be_bytes());
    }

    /// Establishes a `clean_epoch` save barrier at the current history cursor, preventing
    /// subsequent strokes from coalescing across the saved boundary.
    pub fn mark_clean(&mut self) {
        self.history.mark_clean();
    }

    /// Returns `true` when the history cursor sits at the persisted `clean_epoch`.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.history.is_clean()
    }

    /// Returns the current accumulated `(x, y)` stroke offset.
    #[must_use]
    pub const fn canvas_offset(&self) -> (f64, f64) {
        self.canvas_offset
    }

    /// Returns a read-only view of the underlying [`CoalescedHistory`].
    #[must_use]
    pub const fn history(&self) -> &CoalescedHistory<(f64, f64), CreativeStrokeTx> {
        &self.history
    }

    /// Emits alpha-blended `UberPrimitiveInstance` quads for the creative viewport:
    /// 1. Viewport background canvas quad.
    /// 2. 3D camera-origin crosshair gizmo (X red, Y green, origin cyan pivot).
    /// 3. Rational `254.016 GHz` timeline scrubber track, progress fill, and playhead needle.
    pub fn emit_creative_quads(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 12 || rh <= 12 {
            return;
        }
        let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
        out_alpha.push(creative_quad(clip, clip, COLOR_VIEWPORT_BG, z_base));
        out_alpha.push(creative_quad(
            [rx as f32, ry as f32, rw as f32, 3.0],
            clip,
            self.active_tool.accent_rgba(),
            z_base + 1,
        ));

        let reserve = if rh >= 48 { TIMELINE_BAR_RESERVE_PX } else { 0 };
        let canvas_rect = [rx, ry, rw, (rh - reserve).max(8)];
        self.paint_origin_gizmo(canvas_rect, clip, z_base + 1, out_alpha);

        if reserve > 0 {
            let timeline_rect = [rx, ry + rh - reserve, rw, reserve];
            self.paint_timeline_scrubber(timeline_rect, clip, z_base + 1, out_alpha);
        }
    }

    fn paint_origin_gizmo(
        &self,
        canvas_rect: [i32; 4],
        clip: [f32; 4],
        z_order: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [cx0, cy0, cw, ch] = canvas_rect;
        let rel = self.camera_origin.rel_f32(self.view_center);
        let scale = if self.view_span.is_finite() && self.view_span > 0.0 {
            ((cw.min(ch) as f64) * 0.25 / self.view_span) as f32
        } else {
            1.0
        };
        let raw_x =
            (cx0 as f32) + (cw as f32) * 0.5 + rel[0] * scale + (self.canvas_offset.0 as f32);
        let raw_y =
            (cy0 as f32) + (ch as f32) * 0.5 - rel[1] * scale + (self.canvas_offset.1 as f32);
        let min_x = (cx0 as f32) + 8.0;
        let max_x = ((cx0 + cw) as f32 - 8.0).max(min_x);
        let min_y = (cy0 as f32) + 8.0;
        let max_y = ((cy0 + ch) as f32 - 8.0).max(min_y);
        let gx = raw_x.clamp(min_x, max_x);
        let gy = raw_y.clamp(min_y, max_y);

        out_alpha.push(creative_quad(
            [
                gx - GIZMO_ARM_HALF_LEN_PX,
                gy - GIZMO_ARM_THICKNESS_PX * 0.5,
                GIZMO_ARM_HALF_LEN_PX * 2.0,
                GIZMO_ARM_THICKNESS_PX,
            ],
            clip,
            COLOR_GIZMO_X,
            z_order,
        ));
        out_alpha.push(creative_quad(
            [
                gx - GIZMO_ARM_THICKNESS_PX * 0.5,
                gy - GIZMO_ARM_HALF_LEN_PX,
                GIZMO_ARM_THICKNESS_PX,
                GIZMO_ARM_HALF_LEN_PX * 2.0,
            ],
            clip,
            COLOR_GIZMO_Y,
            z_order,
        ));
        out_alpha.push(creative_quad(
            [
                gx - GIZMO_PIVOT_SIZE_PX * 0.5,
                gy - GIZMO_PIVOT_SIZE_PX * 0.5,
                GIZMO_PIVOT_SIZE_PX,
                GIZMO_PIVOT_SIZE_PX,
            ],
            clip,
            COLOR_GIZMO_ORIGIN,
            z_order + 1,
        ));
    }

    fn paint_timeline_scrubber(
        &self,
        bar_rect: [i32; 4],
        clip: [f32; 4],
        z_order: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [bx, by, bw, bh] = bar_rect;
        let track_x = (bx + 8) as f32;
        let track_w = (bw - 16).max(8) as f32;
        let track_h = 8.0;
        let track_y = (by as f32) + ((bh as f32) - track_h) * 0.5;

        out_alpha.push(creative_quad(
            [track_x, track_y, track_w, track_h],
            clip,
            COLOR_TIMELINE_TRACK,
            z_order,
        ));

        let ratio = if self.timeline_duration.0 > 0 {
            ((self.playhead.0 as f64) / (self.timeline_duration.0 as f64)).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        if ratio > 0.0 {
            let fill_w = (track_w * ratio).clamp(2.0_f32.min(track_w), track_w);
            out_alpha.push(creative_quad(
                [track_x, track_y, fill_w, track_h],
                clip,
                COLOR_TIMELINE_FILL,
                z_order + 1,
            ));
        }

        let needle_w = 4.0;
        let needle_h = 16.0;
        let needle_x = (track_x + track_w * ratio - needle_w * 0.5)
            .clamp(track_x, track_x + track_w - needle_w);
        let needle_y = (by as f32) + ((bh as f32) - needle_h) * 0.5;
        out_alpha.push(creative_quad(
            [needle_x, needle_y, needle_w, needle_h],
            clip,
            COLOR_PLAYHEAD,
            z_order + 2,
        ));
    }
}

fn blake3_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = blake3_hash(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn synthesize_chord_track(
    name: &str,
    freq_hz: f32,
    shape: WaveShape,
    pan: f32,
    gain: f32,
    sample_rate: u32,
    frames: usize,
) -> Result<MixTrack, String> {
    let fs = sample_rate as f32;
    let mut osc = PolyBlepOsc::new(fs, freq_hz, shape).map_err(|e| e.to_string())?;
    let mut env = AdsrEnvelope::new(
        fs,
        AdsrParams {
            attack_ms: 5.0,
            decay_ms: 5.0,
            sustain_level: 0.65,
            release_ms: 5.0,
        },
    )
    .map_err(|e| e.to_string())?;
    let mut eq = ThreeBandEq::new(
        fs,
        ThreeBandEqParams {
            low_shelf_hz: 200.0,
            low_gain_db: 1.5,
            mid_hz: 1_000.0,
            mid_q: 1.0,
            mid_gain_db: -0.5,
            high_shelf_hz: 2_800.0,
            high_gain_db: 1.0,
        },
    )
    .map_err(|e| e.to_string())?;

    let release_frame = (frames * 3) / 4;
    let mut samples = Vec::with_capacity(frames);
    env.note_on();
    for idx in 0..frames {
        if idx == release_frame {
            env.note_off();
        }
        let raw = osc.next_sample() * env.next_sample();
        samples.push(eq.process_sample(raw));
    }
    Ok(MixTrack {
        name: name.to_owned(),
        samples,
        gain,
        pan,
    })
}

fn verify_wav_round_trip(bytes: &[u8], sample_rate: u32, frames: usize) -> Result<(), String> {
    let decoded = decode_wav_bytes(bytes).map_err(|e| e.to_string())?;
    if decoded.format != WavFormat::Pcm16 {
        return Err(format!(
            "unexpected decoded WAV format: {:?}",
            decoded.format
        ));
    }
    if decoded.sample_rate != sample_rate {
        return Err(format!(
            "WAV sample_rate mismatch: expected {sample_rate}, got {}",
            decoded.sample_rate
        ));
    }
    if decoded.channels != 2 {
        return Err(format!(
            "WAV channel mismatch: expected 2, got {}",
            decoded.channels
        ));
    }
    let expected_samples = frames.saturating_mul(2);
    if decoded.samples.len() != expected_samples {
        return Err(format!(
            "WAV sample count mismatch: expected {expected_samples}, got {}",
            decoded.samples.len()
        ));
    }
    Ok(())
}

fn creative_quad(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [2.0, 2.0, 2.0, 2.0],
        param_b: [0.0; 4],
        color_fill,
        color_alt: color_fill,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geospatial_scale_camera_origin_keeps_sub_millimeter_precision_and_hysteresis() {
        let bounds_center = DVec3::new(10_000_000.0, 10_000_000.0, 10_000_000.0);
        let mut vp = CreativeViewportState::new(bounds_center, 100_000.0, 2.0, FrameRate::FPS_24);

        let initial_origin = vp.camera_origin();
        assert_eq!(initial_origin.quant_step, 128.0);

        // Small pan inside hysteresis envelope preserves camera_origin without jitter.
        vp.pan_world(DVec3::new(0.4, 1.4, 2.4));
        assert_eq!(vp.camera_origin(), initial_origin);

        let world_point = DVec3::new(10_000_000.5, 10_000_001.5, 10_000_002.5);
        let rel = vp.rel_f32(world_point);
        let reconstructed = DVec3::new(
            initial_origin.origin.x + f64::from(rel[0]),
            initial_origin.origin.y + f64::from(rel[1]),
            initial_origin.origin.z + f64::from(rel[2]),
        );
        let err = reconstructed.sub(world_point).max_abs_component();
        assert!(err < 1e-3, "expected sub-millimeter precision, got {err}");

        // Large pan beyond MAX_ORIGIN_DRIFT_FACTOR * view_span re-anchors origin cleanly.
        vp.pan_world(DVec3::new(500.0, 0.0, 0.0));
        assert_ne!(vp.camera_origin().origin, initial_origin.origin);
        assert_eq!(vp.camera_origin().quant_step, 128.0);
    }

    #[test]
    fn rational_timeline_steps_exact_frames_at_ntsc_without_drift() {
        let mut vp = CreativeViewportState::new(DVec3::ZERO, 1_000.0, 50.0, FrameRate::FPS_23_976);
        assert_eq!(vp.playhead(), Tick::ZERO);
        assert_eq!(vp.playhead_frame(), Some(0));

        for _ in 0..1_000 {
            assert!(vp.step_frames(1).is_some());
        }
        assert_eq!(vp.playhead_frame(), Some(1_000));
        assert_eq!(
            Some(vp.playhead()),
            Tick::from_frames(1_000, FrameRate::FPS_23_976)
        );

        // Step backward 1,000 frames -> returns to exact Tick::ZERO with 0 ticks drift.
        assert_eq!(vp.step_frames(-1_000), Some(Tick::ZERO));
        assert_eq!(vp.playhead(), Tick::ZERO);
        assert_eq!(vp.playhead_frame(), Some(0));

        // Stepping below zero clamps cleanly at Tick::ZERO.
        assert_eq!(vp.step_frames(-5), Some(Tick::ZERO));
    }

    #[test]
    fn coalesced_stroke_history_merges_cancels_noop_and_honors_clean_epoch() {
        let mut vp = CreativeViewportState::default();
        assert!(vp.is_clean());

        // Consecutive strokes coalesce into a single undo entry.
        vp.apply_stroke(10.0, 5.0);
        vp.apply_stroke(4.0, -2.0);
        assert_eq!(vp.canvas_offset(), (14.0, 3.0));
        assert_eq!(vp.history().len(), 1);
        assert!(!vp.is_clean());

        // Cancelling delta triggers MergedToNoOp and auto-pops back to clean_epoch.
        vp.apply_stroke(-14.0, -3.0);
        assert_eq!(vp.canvas_offset(), (0.0, 0.0));
        assert_eq!(vp.history().len(), 0);
        assert!(vp.is_clean());

        // Save barrier (clean_epoch) blocks coalescing across persisted boundary.
        vp.apply_stroke(8.0, 0.0);
        vp.mark_clean();
        assert!(vp.is_clean());
        assert_eq!(vp.history().len(), 1);

        vp.apply_stroke(2.0, 0.0);
        assert_eq!(vp.canvas_offset(), (10.0, 0.0));
        assert_eq!(vp.history().len(), 2);
        assert!(!vp.is_clean());

        // Undo returns to saved clean_epoch; redo restores post-save stroke.
        assert!(vp.undo_stroke());
        assert_eq!(vp.canvas_offset(), (8.0, 0.0));
        assert!(vp.is_clean());
        assert!(vp.redo_stroke());
        assert_eq!(vp.canvas_offset(), (10.0, 0.0));
        assert!(!vp.is_clean());
    }

    #[test]
    fn emit_creative_quads_paints_bg_gizmo_and_moving_timeline_scrubber() {
        let mut vp = CreativeViewportState::new(
            DVec3::new(10_000_000.0, 10_000_000.0, 0.0),
            100_000.0,
            2.0,
            FrameRate::FPS_24,
        );
        assert!(vp.set_timeline_duration_frames(100).is_some());

        let mut quads_start = Vec::new();
        vp.emit_creative_quads([0, 0, 320, 200], 10, &mut quads_start);
        assert!(
            quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_VIEWPORT_BG)
        );
        assert!(quads_start.iter().any(|q| q.color_fill == COLOR_GIZMO_X));
        assert!(quads_start.iter().any(|q| q.color_fill == COLOR_GIZMO_Y));
        assert!(
            quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_GIZMO_ORIGIN)
        );
        assert!(
            quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_TIMELINE_TRACK)
        );
        assert!(
            !quads_start
                .iter()
                .any(|q| q.color_fill == COLOR_TIMELINE_FILL)
        );
        let playhead_start = quads_start
            .iter()
            .find(|q| q.color_fill == COLOR_PLAYHEAD)
            .map(|q| q.bounds_px[0]);
        assert!(playhead_start.is_some());

        // Advance playhead to 50% (50 / 100 frames) -> scrubber fill appears & playhead shifts right.
        assert!(vp.step_frames(50).is_some());
        let mut quads_mid = Vec::new();
        vp.emit_creative_quads([0, 0, 320, 200], 10, &mut quads_mid);
        assert!(
            quads_mid
                .iter()
                .any(|q| q.color_fill == COLOR_TIMELINE_FILL)
        );
        let playhead_mid = quads_mid
            .iter()
            .find(|q| q.color_fill == COLOR_PLAYHEAD)
            .map(|q| q.bounds_px[0]);
        assert!(playhead_mid > playhead_start);
    }

    #[test]
    fn studio_tool_cycle_and_nudge_aliases_work() {
        let mut vp = CreativeViewportState::default();
        assert_eq!(vp.active_tool, CreativeStudioTool::VectorBezier);
        let mut seen = vec![vp.active_tool];
        for _ in 0..5 {
            seen.push(vp.cycle_tool());
        }
        assert_eq!(seen, CreativeStudioTool::ALL);
        assert_eq!(vp.cycle_tool(), CreativeStudioTool::VectorBezier);
        for tool in CreativeStudioTool::ALL {
            assert!(!tool.label().is_empty());
        }

        vp.apply_nudge(4.0, -3.0);
        assert_eq!(vp.canvas_offset(), (4.0, -3.0));
        assert!(!vp.is_clean());
        assert!(vp.undo());
        assert_eq!(vp.canvas_offset(), (0.0, 0.0));
        assert!(vp.is_clean());
        assert!(vp.redo());
        assert_eq!(vp.canvas_offset(), (4.0, -3.0));
    }

    #[test]
    fn creative_studio_pipelines_oklch_bezier_and_pdf_redaction() -> Result<(), CreativeError> {
        use interlinked_creative_core::bezier_path::{MAX_SUBDIV_PER_CURVE, Point2};
        use interlinked_creative_core::color_cms::linear_srgb_to_oklch;

        let vp = CreativeViewportState::default();

        // 1. ColorCmsProof: in-gamut sRGB swatch and out-of-gamut high-chroma swatch.
        let src_lch = linear_srgb_to_oklch(RgbF32::new(0.25, 0.55, 0.85));
        let (srgb, in_gamut) = vp.proof_oklch_swatch(src_lch);
        assert!(in_gamut);
        assert!((0.0..=1.0).contains(&srgb.r));
        assert!((0.0..=1.0).contains(&srgb.g));
        assert!((0.0..=1.0).contains(&srgb.b));

        let (_clamped, out_gamut) = vp.proof_oklch_swatch(OkLch::new(0.75, 0.45, 0.6));
        assert!(!out_gamut);

        // 2. VectorBezier: bounded cubic-to-quadratic flattening.
        let cubic = CubicBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(0.0, 80.0),
            Point2::new(80.0, -80.0),
            Point2::new(80.0, 0.0),
        );
        let quads = vp.flatten_cubic_stroke(cubic, 0.25);
        assert!(!quads.is_empty() && quads.len() <= MAX_SUBDIV_PER_CURVE);
        assert_eq!(quads[0].p0, cubic.p0);
        assert_eq!(quads[quads.len() - 1].p2, cubic.p3);

        // 3. PdfRedaction: fail-closed redaction strips secret span & yields non-zero BLAKE3 proof.
        let spans = vec![
            PdfGlyphSpan {
                page: 1,
                bounds: [10.0, 10.0, 60.0, 22.0],
                text: "PUBLIC_HEADER".to_owned(),
            },
            PdfGlyphSpan {
                page: 1,
                bounds: [100.0, 100.0, 200.0, 114.0],
                text: "SECRET_TOKEN".to_owned(),
            },
        ];
        let redactions = vec![RedactionBox {
            page: 1,
            x0: 95.0,
            y0: 95.0,
            x1: 205.0,
            y1: 118.0,
        }];
        let (surviving, proof) = vp.redact_pdf_spans_fail_closed(&spans, &redactions)?;
        assert_eq!(surviving.len(), 1);
        assert_eq!(surviving[0].text, "PUBLIC_HEADER");
        assert_ne!(proof, [0u8; 32]);
        Ok(())
    }

    #[test]
    fn creative_studio_pipelines_indd_cad_and_audio_dsp() -> Result<(), InddError> {
        use interlinked_codec_indd::{InddEndian, InddObjectRecord, build_synthetic_indd};

        let vp = CreativeViewportState::default();

        // 4. InddLayout: parse synthetic INDD and emit IDML designmap XML.
        let objects = vec![
            InddObjectRecord {
                object_id: 11,
                class_id: 1,
                payload: b"cover".to_vec(),
            },
            InddObjectRecord {
                object_id: 22,
                class_id: 2,
                payload: b"spread".to_vec(),
            },
        ];
        let indd_bytes = build_synthetic_indd(InddEndian::Little, 1, 2, &objects)?;
        let (obj_count, idml) = vp.inspect_indd_and_emit_idml(&indd_bytes)?;
        assert_eq!(obj_count, 2);
        assert!(idml.contains("ObjectCount=\"2\""));
        assert!(idml.contains("Story_obj_11.xml"));
        assert!(idml.contains("Story_obj_22.xml"));

        // 5. CadSketch: solve radial distance constraint from (3, 4) -> target distance 10 => (6, 8).
        let solved = vp.solve_parametric_distance_sketch((3.0, 4.0), 10.0);
        assert!(solved.is_ok());
        if let Ok((sx, sy, _iters)) = solved {
            assert!((sx - 6.0).abs() < 1e-7);
            assert!((sy - 8.0).abs() < 1e-7);
        }
        assert!(
            vp.solve_parametric_distance_sketch((f64::NAN, 1.0), 5.0)
                .is_err()
        );

        // 6. AudioTimeline: wait-free AudioRing peak metering.
        let peak = vp.meter_audio_frame_peak(&[0.15, -0.82, 0.44, f32::NAN, 0.31]);
        assert!((peak - 0.82).abs() < 1e-6);
        assert_eq!(vp.meter_audio_frame_peak(&[]), 0.0);
        Ok(())
    }

    fn assert_png_svg_exports(vp: &mut CreativeViewportState) -> Result<(), CreativeError> {
        let png = vp.export_png_rgba(64, 48)?;
        assert_eq!(png.kind, CreativeExportKind::Png);
        assert_eq!(png.blake3_hex.len(), 64);
        assert!(png.bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(verify_png_chunks(&png.bytes).is_ok());
        assert_eq!(vp.last_export_summary(), Some(png.summary.as_str()));

        let svg = vp.export_svg_document(128, 96)?;
        assert_eq!(svg.kind, CreativeExportKind::Svg);
        assert_eq!(svg.blake3_hex.len(), 64);
        let svg_text = String::from_utf8_lossy(&svg.bytes);
        assert!(svg_text.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg_text.contains("</svg>"));
        assert_eq!(vp.last_export_summary(), Some(svg.summary.as_str()));
        assert!(vp.export_svg_document(0, 10).is_err());
        Ok(())
    }

    fn assert_dxf_export(vp: &mut CreativeViewportState) {
        let dxf = vp.export_dxf_r12();
        assert!(dxf.is_ok());
        if let Ok(art) = dxf {
            assert_eq!(art.kind, CreativeExportKind::Dxf);
            assert_eq!(art.blake3_hex.len(), 64);
            let dxf_text = String::from_utf8_lossy(&art.bytes);
            assert!(dxf_text.contains("AC1009"));
            assert!(dxf_text.contains("LINE"));
            assert!(dxf_text.contains("CIRCLE"));
            assert!(dxf_text.ends_with("0\nEOF\n"));
            assert_eq!(vp.last_export_summary(), Some(art.summary.as_str()));
        }
    }

    #[test]
    fn creative_exports_produce_verified_png_svg_and_dxf_artifacts() -> Result<(), CreativeError> {
        let mut vp = CreativeViewportState::default();
        assert_eq!(vp.last_export_summary(), None);
        assert_eq!(CreativeExportKind::Png.as_str(), "png");
        assert_eq!(CreativeExportKind::Svg.extension(), "svg");
        assert_eq!(CreativeExportKind::Dxf.extension(), "dxf");
        assert_eq!(CreativeExportKind::Wav.as_str(), "wav");
        assert_eq!(CreativeExportKind::Wav.extension(), "wav");

        vp.apply_nudge(8.0, -4.0);
        assert_png_svg_exports(&mut vp)?;
        assert_dxf_export(&mut vp);
        Ok(())
    }

    #[test]
    fn export_wav_pcm16_round_trips_and_validates_bounds() -> Result<(), String> {
        let mut vp = CreativeViewportState::default();

        assert!(vp.export_wav_pcm16(4_000, 100).is_err());
        assert!(vp.export_wav_pcm16(192_000, 100).is_err());
        assert!(vp.export_wav_pcm16(44_100, 10).is_err());
        assert!(vp.export_wav_pcm16(44_100, 3_000).is_err());

        let art = vp.export_wav_pcm16(44_100, 100)?;
        assert_eq!(art.kind, CreativeExportKind::Wav);
        assert_eq!(art.blake3_hex.len(), 64);
        assert!(art.bytes.starts_with(b"RIFF"));
        assert_eq!(&art.bytes[8..12], b"WAVE");
        assert_eq!(art.bytes.len(), 17_684);
        assert_eq!(art.summary, "wav 44100Hz 100ms 17684B");
        assert_eq!(vp.last_export_summary(), Some(art.summary.as_str()));

        let decoded = decode_wav_bytes(&art.bytes).map_err(|e| e.to_string())?;
        assert_eq!(decoded.format, WavFormat::Pcm16);
        assert_eq!(decoded.sample_rate, 44_100);
        assert_eq!(decoded.channels, 2);
        assert_eq!(decoded.samples.len(), 4_410 * 2);

        // Determinism check against a second fresh viewport.
        let mut vp2 = CreativeViewportState::default();
        let art2 = vp2.export_wav_pcm16(44_100, 100)?;
        assert_eq!(art.blake3_hex, art2.blake3_hex);

        // Low-rate boundary (8_000 Hz, 20 ms) succeeds cleanly.
        let min_art = vp.export_wav_pcm16(8_000, 20)?;
        assert_eq!(min_art.summary, "wav 8000Hz 20ms 684B");
        Ok(())
    }

    #[test]
    fn proof_oklch_harmony_generates_contrast_annotated_swatches() {
        let vp = CreativeViewportState::default();
        let seed = OkLch::new(0.68, 0.16, 2.2);

        let comp = vp.proof_oklch_harmony(seed, HarmonyScheme::Complementary);
        let triad = vp.proof_oklch_harmony(seed, HarmonyScheme::Triadic);
        let mono = vp.proof_oklch_harmony(seed, HarmonyScheme::Monochromatic);

        assert_eq!(comp.len(), 2);
        assert_eq!(triad.len(), 3);
        assert_eq!(mono.len(), 5);
        for swatch in comp.iter().chain(triad.iter()).chain(mono.iter()) {
            assert!(swatch.hex.starts_with('#') && swatch.hex.len() == 7);
            assert!((1.0..=21.0).contains(&swatch.contrast_vs_bg));
        }
    }
}
