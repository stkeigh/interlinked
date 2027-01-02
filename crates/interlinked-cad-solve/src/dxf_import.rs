//! Ring-1 Sans-I/O fail-closed ASCII DXF R12 (`AC1009`) parser and round-trip verifier.
//!
//! Enforces strict byte and entity bounds, ASCII-only input, `AC1009` header validation,
//! `EOF` termination, finite coordinates, strictly positive radii, and layer-name
//! validation matching [`crate::dxf_export`].

use crate::constraints::SketchPoint;
use crate::dxf_export::{
    DxfEntity, DxfError, MAX_DXF_ENTITIES, emit_dxf_r12_document, validate_dxf_layer,
};

/// Hard upper bound on ASCII DXF input bytes accepted by [`parse_dxf_r12_document`].
pub const MAX_DXF_PARSE_BYTES: usize = 4 * 1024 * 1024;

const VERTEX_DEDUP_TOLERANCE: f64 = 1e-9;

/// Parsed DXF R12 document containing the validated header version and entities.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedDxfDocument {
    pub acad_version: String,
    pub entities: Vec<DxfEntity>,
}

/// Parses an ASCII DXF R12 (`AC1009`) document into validated 2D entities.
///
/// Accepts both LF and CRLF line endings. Fails closed on inputs exceeding
/// [`MAX_DXF_PARSE_BYTES`], non-ASCII bytes, missing `$ACADVER` `AC1009` header,
/// missing `EOF`, entity counts exceeding [`MAX_DXF_ENTITIES`], unsupported entity
/// types, invalid layer names, non-finite coordinates/angles, or non-positive radii.
pub fn parse_dxf_r12_document(dxf_text: &str) -> Result<ParsedDxfDocument, DxfError> {
    if dxf_text.len() > MAX_DXF_PARSE_BYTES {
        return Err(DxfError::ParseError(format!(
            "DXF input length {} exceeds maximum {MAX_DXF_PARSE_BYTES} bytes",
            dxf_text.len()
        )));
    }
    if !dxf_text.is_ascii() {
        return Err(DxfError::ParseError(
            "DXF input must be strictly ASCII".to_string(),
        ));
    }

    let pairs = collect_pairs(dxf_text)?;
    let (acad_version, entities) = parse_sections(&pairs)?;
    Ok(ParsedDxfDocument {
        acad_version,
        entities,
    })
}

/// Extracts unique vertex coordinates from [`DxfEntity::Line`] entities in deterministic
/// order of first appearance, deduplicating vertices within `1e-9` Euclidean tolerance.
#[must_use]
pub fn dxf_lines_to_sketch_points(entities: &[DxfEntity]) -> Vec<SketchPoint> {
    let mut points = Vec::new();
    for entity in entities {
        if let DxfEntity::Line { x1, y1, x2, y2, .. } = *entity {
            push_unique_point(&mut points, x1, y1);
            push_unique_point(&mut points, x2, y2);
        }
    }
    points
}

/// Emits canonical DXF R12 text for `entities`, parses it back, re-emits canonical
/// DXF R12 text, and verifies byte-for-byte parity between both emissions.
pub fn roundtrip_dxf_r12(
    entities: &[DxfEntity],
) -> Result<(String, ParsedDxfDocument, String), DxfError> {
    let first = emit_dxf_r12_document(entities)?;
    let parsed = parse_dxf_r12_document(&first)?;
    let second = emit_dxf_r12_document(&parsed.entities)?;
    if first != second {
        return Err(DxfError::ParseError(
            "DXF R12 round-trip canonical mismatch".to_string(),
        ));
    }
    Ok((first, parsed, second))
}

fn push_unique_point(points: &mut Vec<SketchPoint>, x: f64, y: f64) {
    let exists = points
        .iter()
        .any(|p| (p.x - x).hypot(p.y - y) <= VERTEX_DEDUP_TOLERANCE);
    if !exists {
        points.push(SketchPoint::new(x, y));
    }
}

fn collect_pairs(dxf_text: &str) -> Result<Vec<(i32, &str)>, DxfError> {
    let mut lines = dxf_text.lines();
    let mut pairs = Vec::new();
    while let Some(code_line) = lines.next() {
        let val_line = lines
            .next()
            .ok_or_else(|| DxfError::ParseError("unpaired DXF group code line".to_string()))?;
        let code = code_line
            .trim()
            .parse::<i32>()
            .map_err(|_| DxfError::ParseError(format!("invalid DXF group code: {code_line:?}")))?;
        pairs.push((code, val_line));
    }
    Ok(pairs)
}

fn parse_sections(pairs: &[(i32, &str)]) -> Result<(String, Vec<DxfEntity>), DxfError> {
    let mut idx = 0;
    let mut saw_eof = false;
    let mut acad_version: Option<String> = None;
    let mut entities = Vec::new();

    while idx < pairs.len() {
        let (code, raw_val) = pairs[idx];
        let marker = raw_val.trim();
        if code != 0 {
            return Err(DxfError::ParseError(format!(
                "expected top-level group code 0, got {code}"
            )));
        }
        match marker {
            "EOF" => {
                if idx + 1 != pairs.len() {
                    return Err(DxfError::ParseError(
                        "unexpected trailing records after EOF".to_string(),
                    ));
                }
                saw_eof = true;
                break;
            }
            "SECTION" => {
                idx = dispatch_section(pairs, idx + 1, &mut acad_version, &mut entities)?;
            }
            other => {
                return Err(DxfError::ParseError(format!(
                    "unexpected top-level DXF record: {other}"
                )));
            }
        }
    }

    if !saw_eof {
        return Err(DxfError::ParseError("missing EOF marker".to_string()));
    }
    let version = validate_acad_version(acad_version)?;
    Ok((version, entities))
}

fn validate_acad_version(acad_version: Option<String>) -> Result<String, DxfError> {
    match acad_version {
        Some(v) if v == "AC1009" => Ok(v),
        Some(other) => Err(DxfError::ParseError(format!(
            "unsupported $ACADVER header: {other:?}"
        ))),
        None => Err(DxfError::ParseError("missing $ACADVER header".to_string())),
    }
}

fn dispatch_section(
    pairs: &[(i32, &str)],
    idx: usize,
    acad_version: &mut Option<String>,
    entities: &mut Vec<DxfEntity>,
) -> Result<usize, DxfError> {
    let (code, name_raw) = pairs
        .get(idx)
        .copied()
        .ok_or_else(|| DxfError::ParseError("SECTION missing group code 2 name".to_string()))?;
    if code != 2 {
        return Err(DxfError::ParseError(
            "SECTION must be followed by group code 2 name".to_string(),
        ));
    }
    match name_raw.trim() {
        "HEADER" => parse_header_section(pairs, idx + 1, acad_version),
        "ENTITIES" => parse_entities_section(pairs, idx + 1, entities),
        _ => skip_section(pairs, idx + 1),
    }
}

fn parse_header_section(
    pairs: &[(i32, &str)],
    mut idx: usize,
    acad_version: &mut Option<String>,
) -> Result<usize, DxfError> {
    while idx < pairs.len() {
        let (code, val) = pairs[idx];
        let trimmed = val.trim();
        if code == 0 {
            if trimmed == "ENDSEC" {
                return Ok(idx + 1);
            }
            return Err(DxfError::ParseError("unclosed HEADER section".to_string()));
        }
        if code == 9 && trimmed == "$ACADVER" {
            idx = read_acadver(pairs, idx + 1, acad_version)?;
            continue;
        }
        idx += 1;
    }
    Err(DxfError::ParseError(
        "unclosed HEADER section before EOF".to_string(),
    ))
}

fn read_acadver(
    pairs: &[(i32, &str)],
    idx: usize,
    acad_version: &mut Option<String>,
) -> Result<usize, DxfError> {
    if acad_version.is_some() {
        return Err(DxfError::ParseError(
            "duplicate $ACADVER header".to_string(),
        ));
    }
    let (code, val) = pairs
        .get(idx)
        .copied()
        .ok_or_else(|| DxfError::ParseError("missing $ACADVER value".to_string()))?;
    if code != 1 {
        return Err(DxfError::ParseError(
            "expected group code 1 for $ACADVER".to_string(),
        ));
    }
    *acad_version = Some(val.trim().to_string());
    Ok(idx + 1)
}

fn parse_entities_section(
    pairs: &[(i32, &str)],
    mut idx: usize,
    entities: &mut Vec<DxfEntity>,
) -> Result<usize, DxfError> {
    while idx < pairs.len() {
        let (code, val) = pairs[idx];
        let entity_type = val.trim();
        if code != 0 {
            return Err(DxfError::ParseError(format!(
                "expected group code 0 in ENTITIES section, got {code}"
            )));
        }
        if entity_type == "ENDSEC" {
            return Ok(idx + 1);
        }
        if entity_type == "SECTION" || entity_type == "EOF" {
            return Err(DxfError::ParseError(
                "unclosed ENTITIES section".to_string(),
            ));
        }
        if entities.len() >= MAX_DXF_ENTITIES {
            return Err(DxfError::TooManyEntities {
                count: entities.len() + 1,
                max: MAX_DXF_ENTITIES,
            });
        }
        let start = idx + 1;
        let mut end = start;
        while end < pairs.len() && pairs[end].0 != 0 {
            end += 1;
        }
        entities.push(parse_entity(entity_type, &pairs[start..end])?);
        idx = end;
    }
    Err(DxfError::ParseError(
        "unclosed ENTITIES section before EOF".to_string(),
    ))
}

fn skip_section(pairs: &[(i32, &str)], mut idx: usize) -> Result<usize, DxfError> {
    while idx < pairs.len() {
        let (code, val) = pairs[idx];
        if code == 0 {
            if val.trim() == "ENDSEC" {
                return Ok(idx + 1);
            }
            if val.trim() == "SECTION" || val.trim() == "EOF" {
                return Err(DxfError::ParseError("unclosed DXF section".to_string()));
            }
        }
        idx += 1;
    }
    Err(DxfError::ParseError(
        "unclosed DXF section before EOF".to_string(),
    ))
}

fn parse_entity(entity_type: &str, fields: &[(i32, &str)]) -> Result<DxfEntity, DxfError> {
    match entity_type {
        "LINE" => parse_line(fields),
        "CIRCLE" => parse_circle(fields),
        "POINT" => parse_point(fields),
        "ARC" => parse_arc(fields),
        other => Err(DxfError::ParseError(format!(
            "unsupported DXF entity type: {other:?}"
        ))),
    }
}

fn parse_line(fields: &[(i32, &str)]) -> Result<DxfEntity, DxfError> {
    let mut layer = None;
    let mut x1 = None;
    let mut y1 = None;
    let mut x2 = None;
    let mut y2 = None;

    for &(code, val) in fields {
        match code {
            8 => layer = Some(val),
            10 => x1 = Some(parse_finite_f64(val)?),
            20 => y1 = Some(parse_finite_f64(val)?),
            11 => x2 = Some(parse_finite_f64(val)?),
            21 => y2 = Some(parse_finite_f64(val)?),
            30 | 31 => {
                let _ = parse_finite_f64(val)?;
            }
            _ => {}
        }
    }

    Ok(DxfEntity::Line {
        layer: parse_layer_field(layer, "LINE")?,
        x1: require_field(x1, 10, "LINE")?,
        y1: require_field(y1, 20, "LINE")?,
        x2: require_field(x2, 11, "LINE")?,
        y2: require_field(y2, 21, "LINE")?,
    })
}

fn parse_circle(fields: &[(i32, &str)]) -> Result<DxfEntity, DxfError> {
    let mut layer = None;
    let mut cx = None;
    let mut cy = None;
    let mut radius = None;

    for &(code, val) in fields {
        match code {
            8 => layer = Some(val),
            10 => cx = Some(parse_finite_f64(val)?),
            20 => cy = Some(parse_finite_f64(val)?),
            30 => {
                let _ = parse_finite_f64(val)?;
            }
            40 => radius = Some(parse_positive_radius(val)?),
            _ => {}
        }
    }

    Ok(DxfEntity::Circle {
        layer: parse_layer_field(layer, "CIRCLE")?,
        cx: require_field(cx, 10, "CIRCLE")?,
        cy: require_field(cy, 20, "CIRCLE")?,
        radius: require_field(radius, 40, "CIRCLE")?,
    })
}

fn parse_point(fields: &[(i32, &str)]) -> Result<DxfEntity, DxfError> {
    let mut layer = None;
    let mut x = None;
    let mut y = None;

    for &(code, val) in fields {
        match code {
            8 => layer = Some(val),
            10 => x = Some(parse_finite_f64(val)?),
            20 => y = Some(parse_finite_f64(val)?),
            30 => {
                let _ = parse_finite_f64(val)?;
            }
            _ => {}
        }
    }

    Ok(DxfEntity::Point {
        layer: parse_layer_field(layer, "POINT")?,
        x: require_field(x, 10, "POINT")?,
        y: require_field(y, 20, "POINT")?,
    })
}

fn parse_arc(fields: &[(i32, &str)]) -> Result<DxfEntity, DxfError> {
    let mut layer = None;
    let mut cx = None;
    let mut cy = None;
    let mut radius = None;
    let mut start_angle_deg = None;
    let mut end_angle_deg = None;

    for &(code, val) in fields {
        match code {
            8 => layer = Some(val),
            10 => cx = Some(parse_finite_f64(val)?),
            20 => cy = Some(parse_finite_f64(val)?),
            30 => {
                let _ = parse_finite_f64(val)?;
            }
            40 => radius = Some(parse_positive_radius(val)?),
            50 => start_angle_deg = Some(parse_finite_f64(val)?),
            51 => end_angle_deg = Some(parse_finite_f64(val)?),
            _ => {}
        }
    }

    Ok(DxfEntity::Arc {
        layer: parse_layer_field(layer, "ARC")?,
        cx: require_field(cx, 10, "ARC")?,
        cy: require_field(cy, 20, "ARC")?,
        radius: require_field(radius, 40, "ARC")?,
        start_angle_deg: require_field(start_angle_deg, 50, "ARC")?,
        end_angle_deg: require_field(end_angle_deg, 51, "ARC")?,
    })
}

fn parse_layer_field(raw: Option<&str>, entity: &str) -> Result<String, DxfError> {
    let layer = require_field(raw, 8, entity)?;
    validate_dxf_layer(layer)?;
    Ok(layer.to_string())
}

fn require_field<T>(val: Option<T>, code: i32, entity: &str) -> Result<T, DxfError> {
    val.ok_or_else(|| DxfError::ParseError(format!("{entity} missing group code {code}")))
}

fn parse_finite_f64(raw: &str) -> Result<f64, DxfError> {
    let val = raw
        .trim()
        .parse::<f64>()
        .map_err(|_| DxfError::ParseError(format!("invalid DXF numeric value: {raw:?}")))?;
    if !val.is_finite() {
        return Err(DxfError::InvalidCoordinate);
    }
    if val == 0.0 { Ok(0.0) } else { Ok(val) }
}

fn parse_positive_radius(raw: &str) -> Result<f64, DxfError> {
    let val = raw
        .trim()
        .parse::<f64>()
        .map_err(|_| DxfError::ParseError(format!("invalid DXF radius value: {raw:?}")))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(DxfError::InvalidRadius);
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constraints::{Constraint, ConstraintKind, PointId, SolveConfig, solve_sketch};
    use crate::dxf_export::sketch_points_to_closed_dxf_lines;

    fn sample_header_and_entities(body: &str) -> String {
        format!(
            "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n0\nENDSEC\n\
             0\nSECTION\n2\nENTITIES\n{body}0\nENDSEC\n0\nEOF\n"
        )
    }

    #[test]
    fn roundtrip_line_circle_point_and_arc_are_byte_identical() -> Result<(), DxfError> {
        let entities = vec![
            DxfEntity::Line {
                layer: "OUTLINE".to_string(),
                x1: 0.0,
                y1: 0.0,
                x2: 10.5,
                y2: -3.25,
            },
            DxfEntity::Circle {
                layer: "HOLES".to_string(),
                cx: 5.0,
                cy: 3.0,
                radius: 1.25,
            },
            DxfEntity::Point {
                layer: "DATUM_0".to_string(),
                x: -0.0,
                y: 2.5,
            },
            DxfEntity::Arc {
                layer: "FILLETS-1".to_string(),
                cx: 2.0,
                cy: 4.0,
                radius: 0.75,
                start_angle_deg: 0.0,
                end_angle_deg: 90.0,
            },
        ];

        let (first, parsed, second) = roundtrip_dxf_r12(&entities)?;
        assert_eq!(parsed.acad_version, "AC1009");
        assert_eq!(parsed.entities.len(), 4);
        assert_eq!(first, second);
        assert!(first.contains("0\nARC\n8\nFILLETS-1\n"));
        assert!(first.contains("50\n0.000000\n51\n90.000000\n"));

        let crlf = first.replace('\n', "\r\n");
        let parsed_crlf = parse_dxf_r12_document(&crlf)?;
        assert_eq!(parsed_crlf, parsed);
        Ok(())
    }

    #[test]
    fn solved_3_4_5_triangle_roundtrip_preserves_vertex_count_and_coords() -> Result<(), DxfError> {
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

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged);

        let lines = sketch_points_to_closed_dxf_lines("SKETCH", &points)?;
        let (first, parsed, second) = roundtrip_dxf_r12(&lines)?;
        assert_eq!(first, second);
        assert_eq!(parsed.entities.len(), 3);

        let extracted = dxf_lines_to_sketch_points(&parsed.entities);
        assert_eq!(extracted.len(), points.len());
        for (orig, back) in points.iter().zip(extracted.iter()) {
            assert!((orig.x - back.x).hypot(orig.y - back.y) < 1e-6);
        }
        Ok(())
    }

    #[test]
    fn rejects_oversize_missing_eof_and_missing_or_wrong_acadver() {
        let oversize = "a".repeat(MAX_DXF_PARSE_BYTES + 1);
        assert!(matches!(
            parse_dxf_r12_document(&oversize),
            Err(DxfError::ParseError(_))
        ));

        let missing_eof = "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n0\nENDSEC\n\
                           0\nSECTION\n2\nENTITIES\n0\nENDSEC\n";
        assert!(matches!(
            parse_dxf_r12_document(missing_eof),
            Err(DxfError::ParseError(_))
        ));

        let missing_header = "0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n";
        assert!(matches!(
            parse_dxf_r12_document(missing_header),
            Err(DxfError::ParseError(_))
        ));

        let wrong_version = "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1015\n0\nENDSEC\n\
                             0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n";
        assert!(matches!(
            parse_dxf_r12_document(wrong_version),
            Err(DxfError::ParseError(_))
        ));
    }

    #[test]
    fn rejects_invalid_layers_coords_radii_and_entity_overflow() {
        let space_layer = sample_header_and_entities("0\nPOINT\n8\nBAD LAYER\n10\n0\n20\n0\n");
        assert!(matches!(
            parse_dxf_r12_document(&space_layer),
            Err(DxfError::InvalidLayerName(_))
        ));

        let newline_layer = sample_header_and_entities("0\nPOINT\n8\nBAD\nINJECT\n10\n0\n20\n0\n");
        assert!(parse_dxf_r12_document(&newline_layer).is_err());

        let nan_coord = sample_header_and_entities("0\nPOINT\n8\nOK\n10\nNaN\n20\n0\n");
        assert_eq!(
            parse_dxf_r12_document(&nan_coord),
            Err(DxfError::InvalidCoordinate)
        );

        let inf_coord = sample_header_and_entities("0\nPOINT\n8\nOK\n10\n0\n20\ninf\n");
        assert_eq!(
            parse_dxf_r12_document(&inf_coord),
            Err(DxfError::InvalidCoordinate)
        );

        let neg_radius = sample_header_and_entities("0\nCIRCLE\n8\nOK\n10\n0\n20\n0\n40\n-1.0\n");
        assert_eq!(
            parse_dxf_r12_document(&neg_radius),
            Err(DxfError::InvalidRadius)
        );

        let bad_arc_angle =
            sample_header_and_entities("0\nARC\n8\nOK\n10\n0\n20\n0\n40\n1.0\n50\n0\n51\nNaN\n");
        assert_eq!(
            parse_dxf_r12_document(&bad_arc_angle),
            Err(DxfError::InvalidCoordinate)
        );

        let one_point = "0\nPOINT\n8\nP\n10\n0\n20\n0\n";
        let too_many = sample_header_and_entities(&one_point.repeat(MAX_DXF_ENTITIES + 1));
        assert_eq!(
            parse_dxf_r12_document(&too_many),
            Err(DxfError::TooManyEntities {
                count: MAX_DXF_ENTITIES + 1,
                max: MAX_DXF_ENTITIES,
            })
        );
    }

    #[test]
    fn parse_error_display_is_non_empty() {
        let err = DxfError::ParseError("bad input".to_string());
        assert!(err.to_string().contains("bad input"));
    }

    #[test]
    fn dxf_lines_to_sketch_points_deduplicates_within_1e_9_and_ignores_non_lines() {
        let entities = vec![
            DxfEntity::Circle {
                layer: "C".to_string(),
                cx: 9.0,
                cy: 9.0,
                radius: 2.0,
            },
            DxfEntity::Line {
                layer: "L".to_string(),
                x1: 0.0,
                y1: 0.0,
                x2: 1.0,
                y2: 0.0,
            },
            DxfEntity::Line {
                layer: "L".to_string(),
                x1: 1.0 + 5e-10,
                y1: -4e-10,
                x2: 1.0,
                y2: 1.0,
            },
        ];
        let pts = dxf_lines_to_sketch_points(&entities);
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0], SketchPoint::new(0.0, 0.0));
        assert_eq!(pts[1], SketchPoint::new(1.0, 0.0));
        assert_eq!(pts[2], SketchPoint::new(1.0, 1.0));
    }
}
