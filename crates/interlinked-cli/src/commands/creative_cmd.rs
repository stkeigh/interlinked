#![forbid(unsafe_code)]
//! `interlinked creative` — Deterministic vector SVG flattening (`svg-demo`), clean-room
//! IDML package manifest emission (`indd-demo`), RGBA8 PNG/PPM rasterization (`raster-demo`),
//! and 2D parametric CAD sketch solving + ASCII DXF R12 export (`cad-dxf-demo`).

use std::collections::BTreeMap;

use interlinked_cad_solve::{
    Constraint, ConstraintKind, PointId, SketchPoint, SolveConfig, emit_dxf_r12_document,
    sketch_points_to_closed_dxf_lines, solve_sketch,
};
use interlinked_codec_indd::{
    IDML_CLEAN_MIMETYPE, InddEndian, InddLimits, InddObjectRecord, build_synthetic_indd,
    emit_idml_package_manifest, parse_indd_bytes,
};
use interlinked_core::json::JsonValue;
use interlinked_creative_core::{
    MAX_SVG_PATH_COMMANDS, RgbaImage, emit_svg_document_from_quads, encode_png_rgba8,
    encode_ppm_p6, flatten_svg_path_to_quads, parse_svg_path_bounded, verify_png_chunks,
};

use super::{fail_err, fail_usage};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CreativeCliArgs {
    subcmd: CreativeSubcmd,
    as_json: bool,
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
    }
}

fn parse_creative_args(args: &[String]) -> Result<CreativeCliArgs, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(
            "creative requires subcommand: svg-demo | indd-demo | raster-demo | cad-dxf-demo"
                .to_string(),
        );
    };
    let subcmd = match sub.as_str() {
        "svg-demo" => CreativeSubcmd::Svg,
        "indd-demo" => CreativeSubcmd::Indd,
        "raster-demo" => CreativeSubcmd::Raster,
        "cad-dxf-demo" => CreativeSubcmd::CadDxf,
        other => {
            return Err(format!(
                "unknown creative subcommand '{other}' (expected svg-demo | indd-demo | raster-demo | cad-dxf-demo)"
            ));
        }
    };
    let mut as_json = false;
    for flag in rest {
        match flag.as_str() {
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for creative {sub}")),
        }
    }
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
}
