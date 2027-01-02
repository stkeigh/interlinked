#![forbid(unsafe_code)]
//! `interlinked creative` — Deterministic vector SVG flattening (`svg-demo`), clean-room
//! IDML package manifest emission (`indd-demo`), RGBA8 PNG/PPM rasterization (`raster-demo`),
//! 2D parametric CAD sketch solving + ASCII DXF R12 export (`cad-dxf-demo`), multi-page PDF COS
//! incremental-update round-trip (`pdf-roundtrip-demo`), and IDML package round-trip
//! (`idml-roundtrip-demo`).

use std::collections::BTreeMap;

use interlinked_cad_solve::{
    Constraint, ConstraintKind, DxfEntity, PointId, SketchPoint, SolveConfig,
    dxf_lines_to_sketch_points, emit_dxf_r12_document, roundtrip_dxf_r12,
    sketch_points_to_closed_dxf_lines, solve_sketch,
};
use interlinked_codec_indd::{
    IDML_CLEAN_MIMETYPE, IdmlPageGeom, IdmlSpreadSpec, IdmlStyleSpec, IdmlTextFrame, InddEndian,
    InddLimits, InddObjectRecord, build_synthetic_indd, emit_idml_package_manifest,
    parse_indd_bytes, roundtrip_idml_package, verify_full_idml_roundtrip,
};
use interlinked_core::json::JsonValue;
use interlinked_creative_core::color_cms::OkLch;
use interlinked_creative_core::pdf_cos::{CosObj, append_incremental_update};
use interlinked_creative_core::{
    Affine2D, HarmonyScheme, MAX_PDF_PAGES, MAX_SVG_PATH_COMMANDS, PdfPageSpec, RgbaImage,
    build_multipage_pdf_cos, compute_quads_bounds, decode_png_rgba8, emit_svg_document_from_quads,
    emit_transformed_svg_group, encode_png_rgba8, encode_ppm_p6, flatten_svg_path_to_quads,
    generate_oklch_harmony, parse_multipage_pdf_cos, parse_svg_path_bounded, transform_quads,
    verify_png_chunks,
};
use interlinked_crypto::blake3_hash;

use super::{fail_err, fail_usage, next_flag_val};

const SAMPLE_SVG_PATH: &str = "M 10,10 L 90,10 Q 110,40 90,70 C 70,100 30,100 10,70 Z";
const SAMPLE_SVG_WIDTH: u32 = 120;
const SAMPLE_SVG_HEIGHT: u32 = 110;
const SAMPLE_SVG_STROKE: &str = "#58a6ff";
const SAMPLE_SVG_TOLERANCE: f32 = 0.25;
const RASTER_DEMO_DIM: u32 = 128;
const RASTER_DEMO_BG: [u8; 4] = [16, 20, 28, 255];
const RASTER_DEMO_STROKE: [u8; 4] = [88, 166, 255, 255];

fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreativeSubcmd {
    Svg,
    Indd,
    Raster,
    CadDxf,
    PdfRoundtrip { pages: usize },
    IdmlRoundtrip,
    PngRoundtrip,
    DxfRoundtrip,
    IdmlSpreads,
    TransformDemo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CreativeCliArgs {
    subcmd: CreativeSubcmd,
    as_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PdfRoundtripDemoReport {
    requested_pages: usize,
    parsed_pages: usize,
    base_bytes: usize,
    updated_bytes: usize,
    xref_count: usize,
    text_lines_verified: usize,
    media_box_ok: bool,
    prefix_preserved: bool,
    blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdmlRoundtripDemoReport {
    mimetype: String,
    story_count: usize,
    paragraph_count: usize,
    entry_count: usize,
    byte_identical: bool,
    manifest_bytes: usize,
    blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvgDemoReport {
    input_path: String,
    command_count: usize,
    quad_count: usize,
    svg_bytes: usize,
    svg: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InddDemoReport {
    mimetype: String,
    has_container_xml: bool,
    entries: Vec<(String, usize)>,
    total_manifest_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RasterDemoReport {
    width: u32,
    height: u32,
    quad_count: usize,
    lit_pixels: usize,
    png_bytes: usize,
    ppm_bytes: usize,
    png_chunk_count: usize,
    png_color_type: u8,
    png_bit_depth: u8,
    idat_bytes: usize,
}

#[derive(Debug, Clone, PartialEq)]
struct CadDxfDemoReport {
    converged: bool,
    max_residual: f64,
    degrees_of_freedom: usize,
    entity_count: usize,
    dxf_bytes: usize,
    has_ac1009: bool,
    has_eof: bool,
    dxf_preview: String,
}

pub(crate) fn cmd_creative(args: &[String]) -> i32 {
    let parsed = match parse_creative_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    match parsed.subcmd {
        CreativeSubcmd::Svg => execute_svg_demo(parsed.as_json),
        CreativeSubcmd::Indd => execute_indd_demo(parsed.as_json),
        CreativeSubcmd::Raster => execute_raster_demo(parsed.as_json),
        CreativeSubcmd::CadDxf => execute_cad_dxf_demo(parsed.as_json),
        CreativeSubcmd::PdfRoundtrip { pages } => execute_pdf_roundtrip_demo(pages, parsed.as_json),
        CreativeSubcmd::IdmlRoundtrip => execute_idml_roundtrip_demo(parsed.as_json),
        CreativeSubcmd::PngRoundtrip => execute_png_roundtrip_demo(parsed.as_json),
        CreativeSubcmd::DxfRoundtrip => execute_dxf_roundtrip_demo(parsed.as_json),
        CreativeSubcmd::IdmlSpreads => execute_idml_spreads_demo(parsed.as_json),
        CreativeSubcmd::TransformDemo => execute_transform_demo(parsed.as_json),
    }
}

fn parse_creative_args(args: &[String]) -> Result<CreativeCliArgs, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(
            "creative requires subcommand: svg-demo | indd-demo | raster-demo | cad-dxf-demo | pdf-roundtrip-demo | idml-roundtrip-demo | png-roundtrip-demo | dxf-roundtrip-demo | idml-spreads-demo | transform-demo"
                .to_string(),
        );
    };
    let mut pages = 3usize;
    let mut as_json = false;
    let allow_pages = sub == "pdf-roundtrip-demo";
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => as_json = true,
            "--pages" if allow_pages => {
                let raw = next_flag_val(rest, &mut i, "--pages")?;
                let parsed = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| (1..=MAX_PDF_PAGES).contains(&n))
                    .ok_or_else(|| {
                        format!("invalid --pages '{raw}' (expected 1..={MAX_PDF_PAGES})")
                    })?;
                pages = parsed;
            }
            other => return Err(format!("unknown option '{other}' for creative {sub}")),
        }
        i += 1;
    }
    let subcmd = match sub.as_str() {
        "svg-demo" => CreativeSubcmd::Svg,
        "indd-demo" => CreativeSubcmd::Indd,
        "raster-demo" => CreativeSubcmd::Raster,
        "cad-dxf-demo" => CreativeSubcmd::CadDxf,
        "pdf-roundtrip-demo" => CreativeSubcmd::PdfRoundtrip { pages },
        "idml-roundtrip-demo" => CreativeSubcmd::IdmlRoundtrip,
        "png-roundtrip-demo" => CreativeSubcmd::PngRoundtrip,
        "dxf-roundtrip-demo" => CreativeSubcmd::DxfRoundtrip,
        "idml-spreads-demo" => CreativeSubcmd::IdmlSpreads,
        "transform-demo" => CreativeSubcmd::TransformDemo,
        other => {
            return Err(format!(
                "unknown creative subcommand '{other}' (expected svg-demo | indd-demo | raster-demo | cad-dxf-demo | pdf-roundtrip-demo | idml-roundtrip-demo | png-roundtrip-demo | dxf-roundtrip-demo | idml-spreads-demo | transform-demo)"
            ));
        }
    };
    Ok(CreativeCliArgs { subcmd, as_json })
}

fn build_svg_demo_report() -> Result<SvgDemoReport, String> {
    let cmds = parse_svg_path_bounded(SAMPLE_SVG_PATH, MAX_SVG_PATH_COMMANDS)
        .map_err(|e| e.to_string())?;
    let quads = flatten_svg_path_to_quads(&cmds, SAMPLE_SVG_TOLERANCE);
    let svg = emit_svg_document_from_quads(
        SAMPLE_SVG_WIDTH,
        SAMPLE_SVG_HEIGHT,
        &quads,
        SAMPLE_SVG_STROKE,
    );
    Ok(SvgDemoReport {
        input_path: SAMPLE_SVG_PATH.to_string(),
        command_count: cmds.len(),
        quad_count: quads.len(),
        svg_bytes: svg.len(),
        svg,
    })
}

fn svg_demo_to_json(report: &SvgDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("subcommand", JsonValue::Str("svg-demo".to_string())),
        ("inputPath", JsonValue::Str(report.input_path.clone())),
        ("commandCount", j_usize(report.command_count)),
        ("quadCount", j_usize(report.quad_count)),
        ("svgBytes", j_usize(report.svg_bytes)),
        ("svg", JsonValue::Str(report.svg.clone())),
    ])
}

fn execute_svg_demo(as_json: bool) -> i32 {
    let report = match build_svg_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            svg_demo_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        let preview: String = report.svg.chars().take(120).collect();
        println!(
            "creative svg-demo: commands={} | quads={} | bytes={}\n  svg: {preview}...",
            report.command_count, report.quad_count, report.svg_bytes
        );
    }
    0
}

fn build_indd_demo_report() -> Result<InddDemoReport, String> {
    let objects = vec![
        InddObjectRecord {
            object_id: 1,
            class_id: 0x0101,
            payload: b"spread-01".to_vec(),
        },
        InddObjectRecord {
            object_id: 2,
            class_id: 0x0202,
            payload: b"story-meta".to_vec(),
        },
    ];
    let bytes =
        build_synthetic_indd(InddEndian::Little, 1, 4, &objects).map_err(|e| e.to_string())?;
    let doc = parse_indd_bytes(&bytes, &InddLimits::default()).map_err(|e| e.to_string())?;

    let intro_paragraphs = [
        "Interlinked Studio clean-room IDML package demo",
        "Zero-dependency XML layout serialization with deterministic manifest ordering",
    ];
    let colophon_paragraphs = ["Prepared by interlinked creative indd-demo"];
    let stories: [(&str, &[&str]); 2] = [
        ("u1-intro", &intro_paragraphs),
        ("u2-colophon", &colophon_paragraphs),
    ];

    let manifest = emit_idml_package_manifest(&doc, &stories);
    let mimetype = manifest
        .get("mimetype")
        .cloned()
        .unwrap_or_else(|| IDML_CLEAN_MIMETYPE.to_string());
    let has_container_xml = manifest.contains_key("META-INF/container.xml");
    let entries: Vec<(String, usize)> = manifest
        .iter()
        .map(|(path, content)| (path.clone(), content.len()))
        .collect();
    let total_manifest_bytes = entries.iter().map(|(_, len)| *len).sum();

    Ok(InddDemoReport {
        mimetype,
        has_container_xml,
        entries,
        total_manifest_bytes,
    })
}

fn indd_demo_to_json(report: &InddDemoReport) -> JsonValue {
    let entries_json: Vec<JsonValue> = report
        .entries
        .iter()
        .map(|(path, len)| {
            j_obj([
                ("path", JsonValue::Str(path.clone())),
                ("bytes", j_usize(*len)),
            ])
        })
        .collect();

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("subcommand", JsonValue::Str("indd-demo".to_string())),
        ("mimetype", JsonValue::Str(report.mimetype.clone())),
        ("hasContainerXml", JsonValue::Bool(report.has_container_xml)),
        ("entryCount", j_usize(report.entries.len())),
        ("totalManifestBytes", j_usize(report.total_manifest_bytes)),
        ("entries", JsonValue::Array(entries_json)),
    ])
}

fn execute_indd_demo(as_json: bool) -> i32 {
    let report = match build_indd_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            indd_demo_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        println!(
            "creative indd-demo: mimetype={} | container_xml={} | entries={} | total_bytes={}",
            report.mimetype,
            report.has_container_xml,
            report.entries.len(),
            report.total_manifest_bytes
        );
        for (path, len) in &report.entries {
            println!("  - {path} ({len} bytes)");
        }
    }
    0
}

fn build_raster_demo_report() -> Result<RasterDemoReport, String> {
    let cmds = parse_svg_path_bounded(SAMPLE_SVG_PATH, MAX_SVG_PATH_COMMANDS)
        .map_err(|e| e.to_string())?;
    let quads = flatten_svg_path_to_quads(&cmds, SAMPLE_SVG_TOLERANCE);
    let img = RgbaImage::rasterize_quads(
        RASTER_DEMO_DIM,
        RASTER_DEMO_DIM,
        RASTER_DEMO_BG,
        RASTER_DEMO_STROKE,
        &quads,
    )
    .map_err(|e| e.to_string())?;
    let lit_pixels = img.count_pixels_matching(RASTER_DEMO_STROKE);
    let png = encode_png_rgba8(&img).map_err(|e| e.to_string())?;
    let summary = verify_png_chunks(&png).map_err(|e| e.to_string())?;
    let ppm = encode_ppm_p6(&img);

    Ok(RasterDemoReport {
        width: summary.width,
        height: summary.height,
        quad_count: quads.len(),
        lit_pixels,
        png_bytes: png.len(),
        ppm_bytes: ppm.len(),
        png_chunk_count: summary.chunk_count,
        png_color_type: summary.color_type,
        png_bit_depth: summary.bit_depth,
        idat_bytes: summary.idat_bytes,
    })
}

fn raster_demo_to_json(report: &RasterDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("subcommand", JsonValue::Str("raster-demo".to_string())),
        ("width", JsonValue::Int(i64::from(report.width))),
        ("height", JsonValue::Int(i64::from(report.height))),
        ("quadCount", j_usize(report.quad_count)),
        ("litPixels", j_usize(report.lit_pixels)),
        ("pngBytes", j_usize(report.png_bytes)),
        ("ppmBytes", j_usize(report.ppm_bytes)),
        ("pngChunkCount", j_usize(report.png_chunk_count)),
        (
            "pngColorType",
            JsonValue::Int(i64::from(report.png_color_type)),
        ),
        (
            "pngBitDepth",
            JsonValue::Int(i64::from(report.png_bit_depth)),
        ),
        ("idatBytes", j_usize(report.idat_bytes)),
    ])
}

fn execute_raster_demo(as_json: bool) -> i32 {
    let report = match build_raster_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            raster_demo_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        println!(
            "creative raster-demo: {}x{} | quads={} | lit_pixels={} | png={} bytes ({} chunks, RGBA8={}/{}b, idat={}) | ppm={} bytes",
            report.width,
            report.height,
            report.quad_count,
            report.lit_pixels,
            report.png_bytes,
            report.png_chunk_count,
            report.png_color_type,
            report.png_bit_depth,
            report.idat_bytes,
            report.ppm_bytes
        );
    }
    0
}

fn build_cad_dxf_demo_report() -> Result<CadDxfDemoReport, String> {
    let mut points = vec![
        SketchPoint::fixed(0.0, 0.0),
        SketchPoint::new(2.4, 0.7),
        SketchPoint::new(3.6, 3.3),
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
                dist: 3.0,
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
                dist: 4.0,
            },
        ),
    ];

    let solve = solve_sketch(&mut points, &constraints, &SolveConfig::default());
    let entities =
        sketch_points_to_closed_dxf_lines("SKETCH", &points).map_err(|e| e.to_string())?;
    let dxf = emit_dxf_r12_document(&entities).map_err(|e| e.to_string())?;
    let has_ac1009 = dxf.contains("AC1009");
    let has_eof = dxf.ends_with("0\nEOF\n");
    let dxf_preview: String = dxf.chars().take(120).collect();

    Ok(CadDxfDemoReport {
        converged: solve.converged,
        max_residual: solve.max_residual,
        degrees_of_freedom: solve.degrees_of_freedom,
        entity_count: entities.len(),
        dxf_bytes: dxf.len(),
        has_ac1009,
        has_eof,
        dxf_preview,
    })
}

fn cad_dxf_demo_to_json(report: &CadDxfDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("subcommand", JsonValue::Str("cad-dxf-demo".to_string())),
        ("converged", JsonValue::Bool(report.converged)),
        ("maxResidual", JsonValue::Float(report.max_residual)),
        ("degreesOfFreedom", j_usize(report.degrees_of_freedom)),
        ("entityCount", j_usize(report.entity_count)),
        ("dxfBytes", j_usize(report.dxf_bytes)),
        ("hasAc1009", JsonValue::Bool(report.has_ac1009)),
        ("hasEof", JsonValue::Bool(report.has_eof)),
        ("dxfPreview", JsonValue::Str(report.dxf_preview.clone())),
    ])
}

fn execute_cad_dxf_demo(as_json: bool) -> i32 {
    let report = match build_cad_dxf_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            cad_dxf_demo_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        println!(
            "creative cad-dxf-demo: converged={} | residual={:.2e} | dof={} | entities={} | dxf={} bytes | ac1009={} | eof={}",
            report.converged,
            report.max_residual,
            report.degrees_of_freedom,
            report.entity_count,
            report.dxf_bytes,
            report.has_ac1009,
            report.has_eof
        );
    }
    0
}

fn build_pdf_roundtrip_demo_report(pages: usize) -> Result<PdfRoundtripDemoReport, String> {
    let specs: Vec<PdfPageSpec> = (0..pages)
        .map(|idx| {
            let num = idx + 1;
            PdfPageSpec {
                width_pt: 612.0,
                height_pt: 792.0,
                title: format!("Interlinked Page {num}"),
                text_lines: vec![
                    format!("Page {num}/{pages} (Sovereign Forge COS round-trip)"),
                    "Escaped chars: (paren) \\ backslash [ok]".to_string(),
                ],
            }
        })
        .collect();

    let base = build_multipage_pdf_cos(&specs).map_err(|e| e.to_string())?;
    let mut info_dict = BTreeMap::new();
    info_dict.insert("Producer".to_string(), CosObj::Str(b"interlinked".to_vec()));
    info_dict.insert("PagesVerified".to_string(), CosObj::Int(pages as i64));
    let updated = append_incremental_update(&base, &[(900, 0, CosObj::Dict(info_dict))]);
    let prefix_preserved = updated.starts_with(&base);

    let parsed = parse_multipage_pdf_cos(&updated).map_err(|e| e.to_string())?;
    let mut media_box_ok = parsed.pages.len() == pages;
    let mut text_lines_verified = 0usize;
    for (spec, page) in specs.iter().zip(parsed.pages.iter()) {
        if page.media_box != [0.0, 0.0, spec.width_pt, spec.height_pt] {
            media_box_ok = false;
        }
        for line in &spec.text_lines {
            if page.extracted_text.iter().any(|t| t == line) {
                text_lines_verified = text_lines_verified.saturating_add(1);
            }
        }
    }

    let digest = blake3_hash(&updated);
    let blake3_hex = hex_encode_32(&digest);
    Ok(PdfRoundtripDemoReport {
        requested_pages: pages,
        parsed_pages: parsed.page_count,
        base_bytes: base.len(),
        updated_bytes: updated.len(),
        xref_count: parsed.xref_count,
        text_lines_verified,
        media_box_ok,
        prefix_preserved,
        blake3_hex,
    })
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn pdf_roundtrip_demo_to_json(report: &PdfRoundtripDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        (
            "subcommand",
            JsonValue::Str("pdf-roundtrip-demo".to_string()),
        ),
        ("requestedPages", j_usize(report.requested_pages)),
        ("parsedPages", j_usize(report.parsed_pages)),
        ("baseBytes", j_usize(report.base_bytes)),
        ("updatedBytes", j_usize(report.updated_bytes)),
        ("xrefCount", j_usize(report.xref_count)),
        ("textLinesVerified", j_usize(report.text_lines_verified)),
        ("mediaBoxOk", JsonValue::Bool(report.media_box_ok)),
        ("prefixPreserved", JsonValue::Bool(report.prefix_preserved)),
        ("blake3", JsonValue::Str(report.blake3_hex.clone())),
    ])
}

fn execute_pdf_roundtrip_demo(pages: usize, as_json: bool) -> i32 {
    let report = match build_pdf_roundtrip_demo_report(pages) {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            pdf_roundtrip_demo_to_json(&report)
                .to_pretty_string()
                .trim_end()
        );
    } else {
        println!(
            "creative pdf-roundtrip-demo: pages={}/{} | base={} B | updated={} B | xref_count={} | text_lines={} | media_box_ok={} | prefix_preserved={} | blake3={}",
            report.parsed_pages,
            report.requested_pages,
            report.base_bytes,
            report.updated_bytes,
            report.xref_count,
            report.text_lines_verified,
            report.media_box_ok,
            report.prefix_preserved,
            report.blake3_hex
        );
    }
    0
}

fn build_idml_roundtrip_demo_report() -> Result<IdmlRoundtripDemoReport, String> {
    let objects = vec![
        InddObjectRecord {
            object_id: 1,
            class_id: 0x0101,
            payload: b"spread-01".to_vec(),
        },
        InddObjectRecord {
            object_id: 2,
            class_id: 0x0202,
            payload: b"story-02".to_vec(),
        },
    ];
    let bytes =
        build_synthetic_indd(InddEndian::Little, 2, 7, &objects).map_err(|e| e.to_string())?;
    let doc = parse_indd_bytes(&bytes, &InddLimits::default()).map_err(|e| e.to_string())?;

    let p1 = [
        "Interlinked IDML & XML <round-trip> \"parity\" 'verified'",
        "Deterministic manifest ordering across re-emission",
    ];
    let p2 = ["Colophon story for Sovereign Forge Wave V"];
    let stories: [(&str, &[&str]); 2] = [("u1-intro", &p1), ("u2-colophon", &p2)];

    let (emitted, parsed, reemitted) =
        roundtrip_idml_package(&doc, &stories).map_err(|e| e.to_string())?;
    let byte_identical = emitted == reemitted;
    let paragraph_count: usize = parsed.stories.iter().map(|s| s.paragraphs.len()).sum();
    let mut hasher_buf = Vec::new();
    let mut manifest_bytes = 0usize;
    for (k, v) in &emitted {
        manifest_bytes = manifest_bytes.saturating_add(v.len());
        hasher_buf.extend_from_slice(k.as_bytes());
        hasher_buf.push(0);
        hasher_buf.extend_from_slice(v.as_bytes());
        hasher_buf.push(0);
    }
    let blake3_hex = hex_encode_32(&blake3_hash(&hasher_buf));

    Ok(IdmlRoundtripDemoReport {
        mimetype: parsed.mimetype,
        story_count: parsed.stories.len(),
        paragraph_count,
        entry_count: emitted.len(),
        byte_identical,
        manifest_bytes,
        blake3_hex,
    })
}

fn idml_roundtrip_demo_to_json(report: &IdmlRoundtripDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        (
            "subcommand",
            JsonValue::Str("idml-roundtrip-demo".to_string()),
        ),
        ("mimetype", JsonValue::Str(report.mimetype.clone())),
        ("storyCount", j_usize(report.story_count)),
        ("paragraphCount", j_usize(report.paragraph_count)),
        ("entryCount", j_usize(report.entry_count)),
        ("byteIdentical", JsonValue::Bool(report.byte_identical)),
        ("manifestBytes", j_usize(report.manifest_bytes)),
        ("blake3", JsonValue::Str(report.blake3_hex.clone())),
    ])
}

fn execute_idml_roundtrip_demo(as_json: bool) -> i32 {
    let report = match build_idml_roundtrip_demo_report() {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if as_json {
        println!(
            "{}",
            idml_roundtrip_demo_to_json(&report)
                .to_pretty_string()
                .trim_end()
        );
    } else {
        println!(
            "creative idml-roundtrip-demo: mimetype={} | stories={} | paragraphs={} | entries={} | byte_identical={} | bytes={} | blake3={}",
            report.mimetype,
            report.story_count,
            report.paragraph_count,
            report.entry_count,
            report.byte_identical,
            report.manifest_bytes,
            report.blake3_hex
        );
    }
    0
}

fn execute_png_roundtrip_demo(as_json: bool) -> i32 {
    let seed = OkLch {
        l: 0.72,
        c: 0.14,
        h_rad: 2.3,
    };
    let bg = [16u8, 20, 28];
    let swatches = generate_oklch_harmony(seed, HarmonyScheme::Triadic, bg);
    let accent = swatches.first().map_or([88u8, 166, 255, 255], |sw| {
        [sw.srgb_u8[0], sw.srgb_u8[1], sw.srgb_u8[2], 255]
    });
    let Ok(cmds) = parse_svg_path_bounded(SAMPLE_SVG_PATH, MAX_SVG_PATH_COMMANDS) else {
        return fail_err("failed parsing sample SVG path");
    };
    let quads = flatten_svg_path_to_quads(&cmds, SAMPLE_SVG_TOLERANCE);
    let img = match RgbaImage::rasterize_quads(160, 160, [bg[0], bg[1], bg[2], 255], accent, &quads)
    {
        Ok(i) => i,
        Err(e) => return fail_err(&e.to_string()),
    };
    let png = match encode_png_rgba8(&img) {
        Ok(p) => p,
        Err(e) => return fail_err(&e.to_string()),
    };
    let decoded = match decode_png_rgba8(&png) {
        Ok(d) => d,
        Err(e) => return fail_err(&e.to_string()),
    };
    let bit_exact = img == decoded;
    let blake3_hex = hex_encode_32(&blake3_hash(&png));
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(bit_exact)),
            (
                "subcommand",
                JsonValue::Str("png-roundtrip-demo".to_string()),
            ),
            ("width", JsonValue::Int(i64::from(decoded.width))),
            ("height", JsonValue::Int(i64::from(decoded.height))),
            ("pngBytes", j_usize(png.len())),
            ("swatchCount", j_usize(swatches.len())),
            ("bitExact", JsonValue::Bool(bit_exact)),
            ("blake3", JsonValue::Str(blake3_hex)),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "creative png-roundtrip-demo: {}x{} | png={} B | swatches={} | bit_exact={} | blake3={}",
            decoded.width,
            decoded.height,
            png.len(),
            swatches.len(),
            bit_exact,
            blake3_hex
        );
    }
    if bit_exact { 0 } else { 1 }
}

fn execute_dxf_roundtrip_demo(as_json: bool) -> i32 {
    let mut points = vec![
        SketchPoint::fixed(0.0, 0.0),
        SketchPoint::new(2.4, 0.7),
        SketchPoint::new(3.6, 3.3),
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
                dist: 3.0,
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
                dist: 4.0,
            },
        ),
    ];
    let solve = solve_sketch(&mut points, &constraints, &SolveConfig::default());
    let mut entities = match sketch_points_to_closed_dxf_lines("SKETCH", &points) {
        Ok(e) => e,
        Err(e) => return fail_err(&e.to_string()),
    };
    entities.push(DxfEntity::Arc {
        layer: "FILLET".to_string(),
        cx: 0.0,
        cy: 0.0,
        radius: 1.5,
        start_angle_deg: 0.0,
        end_angle_deg: 90.0,
    });
    let (emitted, parsed, reemitted) = match roundtrip_dxf_r12(&entities) {
        Ok(t) => t,
        Err(e) => return fail_err(&e.to_string()),
    };
    let byte_identical = emitted == reemitted;
    let vertices = dxf_lines_to_sketch_points(&parsed.entities).len();
    let blake3_hex = hex_encode_32(&blake3_hash(emitted.as_bytes()));
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(solve.converged && byte_identical)),
            (
                "subcommand",
                JsonValue::Str("dxf-roundtrip-demo".to_string()),
            ),
            ("acadVersion", JsonValue::Str(parsed.acad_version)),
            ("converged", JsonValue::Bool(solve.converged)),
            ("entityCount", j_usize(parsed.entities.len())),
            ("uniqueVertices", j_usize(vertices)),
            ("dxfBytes", j_usize(emitted.len())),
            ("byteIdentical", JsonValue::Bool(byte_identical)),
            ("blake3", JsonValue::Str(blake3_hex)),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "creative dxf-roundtrip-demo: {} | entities={} | vertices={} | bytes={} | byte_identical={} | blake3={}",
            parsed.acad_version,
            parsed.entities.len(),
            vertices,
            emitted.len(),
            byte_identical,
            blake3_hex
        );
    }
    if solve.converged && byte_identical {
        0
    } else {
        1
    }
}

fn execute_idml_spreads_demo(as_json: bool) -> i32 {
    let objects = vec![InddObjectRecord {
        object_id: 1,
        class_id: 0x0101,
        payload: b"spread-meta".to_vec(),
    }];
    let bytes = match build_synthetic_indd(InddEndian::Little, 2, 11, &objects) {
        Ok(b) => b,
        Err(e) => return fail_err(&e.to_string()),
    };
    let doc = match parse_indd_bytes(&bytes, &InddLimits::default()) {
        Ok(d) => d,
        Err(e) => return fail_err(&e.to_string()),
    };
    let p1 = ["Lead story with spread & style integrity"];
    let p2 = ["Colophon content for Wave X"];
    let stories: [(&str, &[&str]); 2] = [("u1-lead", &p1), ("u2-colophon", &p2)];
    let styles = vec![
        IdmlStyleSpec {
            name: "Body".to_string(),
            font_size_pt: 11.0,
            leading_pt: 14.5,
        },
        IdmlStyleSpec {
            name: "Heading".to_string(),
            font_size_pt: 18.0,
            leading_pt: 22.0,
        },
    ];
    let spreads = vec![IdmlSpreadSpec {
        id: "spread_1".to_string(),
        pages: vec![IdmlPageGeom {
            id: "page_1".to_string(),
            bounds_pt: [0.0, 0.0, 792.0, 612.0],
        }],
        text_frames: vec![
            IdmlTextFrame {
                id: "tf_1".to_string(),
                parent_story: "u1-lead".to_string(),
                bounds_pt: [36.0, 36.0, 400.0, 576.0],
                applied_style: "Body".to_string(),
            },
            IdmlTextFrame {
                id: "tf_2".to_string(),
                parent_story: "u2-colophon".to_string(),
                bounds_pt: [420.0, 36.0, 756.0, 576.0],
                applied_style: "Heading".to_string(),
            },
        ],
    }];
    let (manifest, report) = match verify_full_idml_roundtrip(&doc, &stories, &spreads, &styles) {
        Ok(res) => res,
        Err(e) => return fail_err(&e.to_string()),
    };
    let manifest_bytes: usize = manifest.values().map(String::len).sum();
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(report.byte_identical)),
            (
                "subcommand",
                JsonValue::Str("idml-spreads-demo".to_string()),
            ),
            ("entryCount", j_usize(report.entry_count)),
            ("storyCount", j_usize(report.story_count)),
            ("spreadCount", j_usize(report.spread_count)),
            ("styleCount", j_usize(report.style_count)),
            ("textFrameCount", j_usize(report.text_frame_count)),
            ("manifestBytes", j_usize(manifest_bytes)),
            ("byteIdentical", JsonValue::Bool(report.byte_identical)),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "creative idml-spreads-demo: entries={} | stories={} | spreads={} | styles={} | frames={} | byte_identical={}",
            report.entry_count,
            report.story_count,
            report.spread_count,
            report.style_count,
            report.text_frame_count,
            report.byte_identical
        );
    }
    if report.byte_identical { 0 } else { 1 }
}

fn affine_approx_identity(m: Affine2D, eps: f64) -> bool {
    (m.a - 1.0).abs() <= eps
        && m.b.abs() <= eps
        && m.c.abs() <= eps
        && (m.d - 1.0).abs() <= eps
        && m.tx.abs() <= eps
        && m.ty.abs() <= eps
}

fn build_transform_demo_json() -> Result<(JsonValue, String, bool), String> {
    let cmds = parse_svg_path_bounded(SAMPLE_SVG_PATH, MAX_SVG_PATH_COMMANDS)
        .map_err(|e| e.to_string())?;
    let quads = flatten_svg_path_to_quads(&cmds, SAMPLE_SVG_TOLERANCE);
    let xform = Affine2D::translate(16.0, 12.0)
        .concat(Affine2D::rotate_rad(std::f64::consts::FRAC_PI_6))
        .concat(Affine2D::scale(1.25, 0.85));
    let invert_roundtrip_ok = xform
        .try_invert()
        .is_some_and(|inv| affine_approx_identity(xform.concat(inv), 1e-9));
    let transformed = transform_quads(&quads, xform).map_err(|e| e.to_string())?;
    let bounds =
        compute_quads_bounds(&transformed).ok_or_else(|| "empty transformed bounds".to_string())?;
    let svg = emit_transformed_svg_group(
        SAMPLE_SVG_WIDTH,
        SAMPLE_SVG_HEIGHT,
        &quads,
        xform,
        SAMPLE_SVG_STROKE,
    )
    .map_err(|e| e.to_string())?;
    let ok = invert_roundtrip_ok && svg.contains("matrix(");
    let summary = format!(
        "creative transform-demo: quads={} | invert_ok={invert_roundtrip_ok} | svg_bytes={} | bounds=({:.2},{:.2})-({:.2},{:.2})",
        transformed.len(),
        svg.len(),
        bounds.min_x,
        bounds.min_y,
        bounds.max_x,
        bounds.max_y
    );
    let out = j_obj([
        ("ok", JsonValue::Bool(ok)),
        ("subcommand", JsonValue::Str("transform-demo".to_string())),
        ("invertRoundtripOk", JsonValue::Bool(invert_roundtrip_ok)),
        ("quadCount", j_usize(transformed.len())),
        ("svgBytes", j_usize(svg.len())),
        ("boundsMinX", JsonValue::Float(bounds.min_x)),
        ("boundsMinY", JsonValue::Float(bounds.min_y)),
        ("boundsMaxX", JsonValue::Float(bounds.max_x)),
        ("boundsMaxY", JsonValue::Float(bounds.max_y)),
    ]);
    Ok((out, summary, ok))
}

fn execute_transform_demo(as_json: bool) -> i32 {
    let (json, summary, ok) = match build_transform_demo_json() {
        Ok(res) => res,
        Err(e) => return fail_err(&e),
    };
    if as_json {
        println!("{}", json.to_pretty_string().trim_end());
    } else {
        println!("{summary}");
    }
    if ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn creative_svg_demo_emits_quads_and_svg_in_human_and_json_modes() -> Result<(), String> {
        let report = build_svg_demo_report()?;
        assert_eq!(report.command_count, 5);
        assert!(report.quad_count >= 4);
        assert!(report.svg_bytes > 0);
        assert!(
            report
                .svg
                .starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\"")
        );
        assert!(report.svg.ends_with("</svg>"));

        let json = svg_demo_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("svg-demo")
        );
        assert_eq!(
            json.get("commandCount").and_then(JsonValue::as_i64),
            Some(5)
        );

        assert_eq!(cmd_creative(&s(&["svg-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["svg-demo", "--json"])), 0);
        Ok(())
    }

    #[test]
    fn creative_indd_demo_emits_clean_room_idml_manifest_in_human_and_json_modes()
    -> Result<(), String> {
        let report = build_indd_demo_report()?;
        assert_eq!(report.mimetype, IDML_CLEAN_MIMETYPE);
        assert!(report.has_container_xml);
        assert_eq!(report.entries.len(), 5);
        assert!(report.total_manifest_bytes > 200);
        assert!(report.entries.iter().any(|(p, _)| p == "designmap.xml"));
        assert!(
            report
                .entries
                .iter()
                .any(|(p, _)| p == "Stories/Story_u1-intro.xml")
        );

        let json = indd_demo_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("indd-demo")
        );
        assert_eq!(
            json.get("mimetype").and_then(JsonValue::as_str),
            Some(IDML_CLEAN_MIMETYPE)
        );
        assert_eq!(
            json.get("hasContainerXml").and_then(JsonValue::as_bool),
            Some(true)
        );

        assert_eq!(cmd_creative(&s(&["indd-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["indd-demo", "--json"])), 0);
        assert_eq!(cmd_creative(&[]), 2);
        assert_eq!(cmd_creative(&s(&["unknown"])), 2);
        Ok(())
    }

    #[test]
    fn creative_raster_demo_encodes_verified_png_and_ppm_in_human_and_json_modes()
    -> Result<(), String> {
        let report = build_raster_demo_report()?;
        assert_eq!(report.width, RASTER_DEMO_DIM);
        assert_eq!(report.height, RASTER_DEMO_DIM);
        assert!(report.quad_count >= 4);
        assert!(report.lit_pixels > 0);
        assert!(report.png_bytes > 0);
        assert!(report.ppm_bytes > (RASTER_DEMO_DIM as usize) * (RASTER_DEMO_DIM as usize) * 3);
        assert_eq!(report.png_chunk_count, 3);
        assert_eq!(report.png_color_type, 6);
        assert_eq!(report.png_bit_depth, 8);
        assert!(report.idat_bytes > 0);

        let json = raster_demo_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("raster-demo")
        );
        assert_eq!(json.get("width").and_then(JsonValue::as_i64), Some(128));
        assert_eq!(json.get("height").and_then(JsonValue::as_i64), Some(128));
        assert_eq!(
            json.get("pngColorType").and_then(JsonValue::as_i64),
            Some(6)
        );
        assert_eq!(json.get("pngBitDepth").and_then(JsonValue::as_i64), Some(8));

        assert_eq!(cmd_creative(&s(&["raster-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["raster-demo", "--json"])), 0);
        Ok(())
    }

    #[test]
    fn creative_cad_dxf_demo_solves_3_4_5_triangle_and_emits_r12_dxf() -> Result<(), String> {
        let report = build_cad_dxf_demo_report()?;
        assert!(report.converged);
        assert!(report.max_residual < 1e-9);
        assert_eq!(report.degrees_of_freedom, 0);
        assert_eq!(report.entity_count, 3);
        assert!(report.dxf_bytes > 0);
        assert!(report.has_ac1009);
        assert!(report.has_eof);
        assert!(report.dxf_preview.contains("AC1009"));

        let json = cad_dxf_demo_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("cad-dxf-demo")
        );
        assert_eq!(
            json.get("converged").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("degreesOfFreedom").and_then(JsonValue::as_i64),
            Some(0)
        );
        assert_eq!(json.get("entityCount").and_then(JsonValue::as_i64), Some(3));
        assert_eq!(
            json.get("hasAc1009").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(json.get("hasEof").and_then(JsonValue::as_bool), Some(true));

        assert_eq!(cmd_creative(&s(&["cad-dxf-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["cad-dxf-demo", "--json"])), 0);
        Ok(())
    }

    #[test]
    fn creative_pdf_roundtrip_demo_passes_in_human_and_json_modes() -> Result<(), String> {
        let pdf = build_pdf_roundtrip_demo_report(4)?;
        assert_eq!(pdf.requested_pages, 4);
        assert_eq!(pdf.parsed_pages, 4);
        assert!(pdf.xref_count >= 2);
        assert_eq!(pdf.text_lines_verified, 8);
        assert!(pdf.media_box_ok);
        assert!(pdf.prefix_preserved);
        assert_eq!(pdf.blake3_hex.len(), 64);

        let pdf_json = pdf_roundtrip_demo_to_json(&pdf);
        assert_eq!(pdf_json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            pdf_json.get("subcommand").and_then(JsonValue::as_str),
            Some("pdf-roundtrip-demo")
        );
        assert_eq!(
            pdf_json.get("parsedPages").and_then(JsonValue::as_i64),
            Some(4)
        );
        assert_eq!(cmd_creative(&s(&["pdf-roundtrip-demo"])), 0);
        assert_eq!(
            cmd_creative(&s(&["pdf-roundtrip-demo", "--pages", "3", "--json"])),
            0
        );
        assert_eq!(cmd_creative(&s(&["pdf-roundtrip-demo", "--pages", "0"])), 2);
        Ok(())
    }

    #[test]
    fn creative_idml_roundtrip_demo_passes_in_human_and_json_modes() -> Result<(), String> {
        let idml = build_idml_roundtrip_demo_report()?;
        assert_eq!(idml.mimetype, IDML_CLEAN_MIMETYPE);
        assert_eq!(idml.story_count, 2);
        assert_eq!(idml.paragraph_count, 3);
        assert_eq!(idml.entry_count, 5);
        assert!(idml.byte_identical);
        assert_eq!(idml.blake3_hex.len(), 64);

        let idml_json = idml_roundtrip_demo_to_json(&idml);
        assert_eq!(idml_json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            idml_json.get("byteIdentical").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(cmd_creative(&s(&["idml-roundtrip-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["idml-roundtrip-demo", "--json"])), 0);
        Ok(())
    }

    #[test]
    fn creative_png_dxf_and_idml_spreads_demos_pass() -> Result<(), String> {
        assert_eq!(cmd_creative(&s(&["png-roundtrip-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["png-roundtrip-demo", "--json"])), 0);
        assert_eq!(cmd_creative(&s(&["dxf-roundtrip-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["dxf-roundtrip-demo", "--json"])), 0);
        assert_eq!(cmd_creative(&s(&["idml-spreads-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["idml-spreads-demo", "--json"])), 0);
        Ok(())
    }

    #[test]
    fn creative_transform_demo_passes_in_human_and_json_modes() -> Result<(), String> {
        let (json, summary, ok) = build_transform_demo_json()?;
        assert!(ok);
        assert!(summary.contains("invert_ok=true"));
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("subcommand").and_then(JsonValue::as_str),
            Some("transform-demo")
        );
        assert_eq!(
            json.get("invertRoundtripOk").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(cmd_creative(&s(&["transform-demo"])), 0);
        assert_eq!(cmd_creative(&s(&["transform-demo", "--json"])), 0);
        Ok(())
    }
}
