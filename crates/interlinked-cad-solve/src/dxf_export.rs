//! Ring-1 Sans-I/O ASCII DXF R12 (`AC1009`) exporter for 2D parametric CAD sketches.
//!
//! Enforces strict entity bounds, finite coordinates, positive circle radii, and ASCII
//! layer-name sanitization so exported DXF documents are deterministic and injection-safe.

use std::fmt::{self, Write as _};

use crate::constraints::SketchPoint;

/// Hard upper bound on DXF entities emitted into a single document.
pub const MAX_DXF_ENTITIES: usize = 8_192;

const MAX_LAYER_NAME_BYTES: usize = 64;
const NEGATIVE_ZERO_EPSILON: f64 = 5e-7;

/// Validation and emission errors for ASCII DXF R12 export and import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DxfError {
    InvalidCoordinate,
    TooManyEntities { count: usize, max: usize },
    InvalidLayerName(String),
    InvalidRadius,
    ParseError(String),
}

impl fmt::Display for DxfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCoordinate => {
                write!(f, "DXF coordinate must be finite")
            }
            Self::TooManyEntities { count, max } => {
                write!(f, "DXF entity count {count} exceeds maximum {max}")
            }
            Self::InvalidLayerName(name) => {
                write!(f, "Invalid DXF layer name: {name:?}")
            }
            Self::InvalidRadius => {
                write!(f, "DXF radius must be finite and strictly positive")
            }
            Self::ParseError(msg) => {
                write!(f, "DXF parse error: {msg}")
            }
        }
    }
}

impl std::error::Error for DxfError {}

/// Supported 2D DXF R12 drawing entities.
#[derive(Debug, Clone, PartialEq)]
pub enum DxfEntity {
    Line {
        layer: String,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
    },
    Circle {
        layer: String,
        cx: f64,
        cy: f64,
        radius: f64,
    },
    Point {
        layer: String,
        x: f64,
        y: f64,
    },
    Arc {
        layer: String,
        cx: f64,
        cy: f64,
        radius: f64,
        start_angle_deg: f64,
        end_angle_deg: f64,
    },
}

/// Validates a DXF layer name: non-empty, `<= 64` bytes, and strictly ASCII alphanumeric,
/// `_`, or `-` (rejecting CR/LF, whitespace, and control characters).
pub fn validate_dxf_layer(layer: &str) -> Result<(), DxfError> {
    if layer.is_empty()
        || layer.len() > MAX_LAYER_NAME_BYTES
        || !layer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DxfError::InvalidLayerName(layer.to_string()));
    }
    Ok(())
}

/// Emits a canonical LF-normalized ASCII DXF R12 (`AC1009`) document for `entities`.
///
/// Fails closed if entity count exceeds [`MAX_DXF_ENTITIES`], any layer name fails
/// [`validate_dxf_layer`], any coordinate is non-finite, or any circle radius is non-finite
/// or `<= 0.0`.
pub fn emit_dxf_r12_document(entities: &[DxfEntity]) -> Result<String, DxfError> {
    if entities.len() > MAX_DXF_ENTITIES {
        return Err(DxfError::TooManyEntities {
            count: entities.len(),
            max: MAX_DXF_ENTITIES,
        });
    }

    let mut out = String::with_capacity(96 + entities.len() * 96);
    out.push_str(
        "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n0\nENDSEC\n0\nSECTION\n2\nENTITIES\n",
    );

    for entity in entities {
        emit_entity(&mut out, entity)?;
    }

    out.push_str("0\nENDSEC\n0\nEOF\n");
    Ok(out)
}

/// Converts a sequence of solved [`SketchPoint`] vertices into a closed loop of
/// [`DxfEntity::Line`] entities on `layer`.
///
/// Returns an empty `Vec` for `< 2` points, 1 segment for 2 points, and `points.len()`
/// closed-loop segments for `>= 3` points. Fails closed on invalid `layer`, non-finite
/// coordinates, or `> MAX_DXF_ENTITIES` segments.
pub fn sketch_points_to_closed_dxf_lines(
    layer: &str,
    points: &[SketchPoint],
) -> Result<Vec<DxfEntity>, DxfError> {
    validate_dxf_layer(layer)?;
    for pt in points {
        let _ = normalize_coord(pt.x)?;
        let _ = normalize_coord(pt.y)?;
    }

    if points.len() < 2 {
        return Ok(Vec::new());
    }
    if points.len() == 2 {
        return Ok(vec![DxfEntity::Line {
            layer: layer.to_string(),
            x1: points[0].x,
            y1: points[0].y,
            x2: points[1].x,
            y2: points[1].y,
        }]);
    }
    if points.len() > MAX_DXF_ENTITIES {
        return Err(DxfError::TooManyEntities {
            count: points.len(),
            max: MAX_DXF_ENTITIES,
        });
    }

    let mut lines = Vec::with_capacity(points.len());
    for i in 0..points.len() {
        let a = points[i];
        let b = points[(i + 1) % points.len()];
        lines.push(DxfEntity::Line {
            layer: layer.to_string(),
            x1: a.x,
            y1: a.y,
            x2: b.x,
            y2: b.y,
        });
    }
    Ok(lines)
}

fn emit_entity(out: &mut String, entity: &DxfEntity) -> Result<(), DxfError> {
    match entity {
        DxfEntity::Line {
            layer,
            x1,
            y1,
            x2,
            y2,
        } => {
            validate_dxf_layer(layer)?;
            let x1 = normalize_coord(*x1)?;
            let y1 = normalize_coord(*y1)?;
            let x2 = normalize_coord(*x2)?;
            let y2 = normalize_coord(*y2)?;
            let _ = write!(
                out,
                "0\nLINE\n8\n{layer}\n10\n{x1:.6}\n20\n{y1:.6}\n30\n0.000000\n\
                 11\n{x2:.6}\n21\n{y2:.6}\n31\n0.000000\n"
            );
        }
        DxfEntity::Circle {
            layer,
            cx,
            cy,
            radius,
        } => {
            validate_dxf_layer(layer)?;
            let cx = normalize_coord(*cx)?;
            let cy = normalize_coord(*cy)?;
            if !radius.is_finite() || *radius <= 0.0 {
                return Err(DxfError::InvalidRadius);
            }
            let _ = write!(
                out,
                "0\nCIRCLE\n8\n{layer}\n10\n{cx:.6}\n20\n{cy:.6}\n30\n0.000000\n40\n{radius:.6}\n"
            );
        }
        DxfEntity::Point { layer, x, y } => {
            validate_dxf_layer(layer)?;
            let x = normalize_coord(*x)?;
            let y = normalize_coord(*y)?;
            let _ = write!(
                out,
                "0\nPOINT\n8\n{layer}\n10\n{x:.6}\n20\n{y:.6}\n30\n0.000000\n"
            );
        }
        DxfEntity::Arc {
            layer,
            cx,
            cy,
            radius,
            start_angle_deg,
            end_angle_deg,
        } => {
            validate_dxf_layer(layer)?;
            let cx = normalize_coord(*cx)?;
            let cy = normalize_coord(*cy)?;
            if !radius.is_finite() || *radius <= 0.0 {
                return Err(DxfError::InvalidRadius);
            }
            let start_angle_deg = normalize_coord(*start_angle_deg)?;
            let end_angle_deg = normalize_coord(*end_angle_deg)?;
            let _ = write!(
                out,
                "0\nARC\n8\n{layer}\n10\n{cx:.6}\n20\n{cy:.6}\n30\n0.000000\n\
                 40\n{radius:.6}\n50\n{start_angle_deg:.6}\n51\n{end_angle_deg:.6}\n"
            );
        }
    }
    Ok(())
}

fn normalize_coord(v: f64) -> Result<f64, DxfError> {
    if !v.is_finite() {
        return Err(DxfError::InvalidCoordinate);
    }
    if v == 0.0 || v.abs() < NEGATIVE_ZERO_EPSILON {
        Ok(0.0)
    } else {
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constraints::{Constraint, ConstraintKind, PointId, SolveConfig, solve_sketch};

    #[test]
    fn solved_3_4_5_triangle_exports_canonical_dxf_r12() -> Result<(), DxfError> {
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
        assert_eq!(lines.len(), 3);

        let dxf = emit_dxf_r12_document(&lines)?;
        assert!(dxf.contains("AC1009"));
        assert!(dxf.contains("LINE"));
        assert!(dxf.contains("SKETCH"));
        assert!(dxf.contains("3.000000"));
        assert!(dxf.contains("4.000000"));
        assert!(!dxf.contains("-0.000000"));
        assert!(dxf.ends_with("0\nENDSEC\n0\nEOF\n"));
        Ok(())
    }

    #[test]
    fn solved_rectangle_with_circle_and_point_emits_exact_dxf() -> Result<(), DxfError> {
        let mut points = vec![
            SketchPoint::fixed(0.0, 0.0),
            SketchPoint::new(9.5, 0.8),
            SketchPoint::new(10.6, 5.7),
            SketchPoint::new(-0.4, 4.9),
        ];
        let constraints = vec![
            Constraint::new(
                10,
                ConstraintKind::Horizontal {
                    a: PointId(0),
                    b: PointId(1),
                },
            ),
            Constraint::new(
                11,
                ConstraintKind::Distance {
                    a: PointId(0),
                    b: PointId(1),
                    dist: 10.0,
                },
            ),
            Constraint::new(
                12,
                ConstraintKind::Vertical {
                    a: PointId(1),
                    b: PointId(2),
                },
            ),
            Constraint::new(
                13,
                ConstraintKind::Distance {
                    a: PointId(1),
                    b: PointId(2),
                    dist: 6.0,
                },
            ),
            Constraint::new(
                14,
                ConstraintKind::Horizontal {
                    a: PointId(2),
                    b: PointId(3),
                },
            ),
            Constraint::new(
                15,
                ConstraintKind::Vertical {
                    a: PointId(0),
                    b: PointId(3),
                },
            ),
        ];

        let report = solve_sketch(&mut points, &constraints, &SolveConfig::default());
        assert!(report.converged);

        let mut entities = sketch_points_to_closed_dxf_lines("OUTLINE", &points)?;
        assert_eq!(entities.len(), 4);
        entities.push(DxfEntity::Circle {
            layer: "HOLES".to_string(),
            cx: 5.0,
            cy: 3.0,
            radius: 1.25,
        });
        entities.push(DxfEntity::Point {
            layer: "DATUM-0".to_string(),
            x: -0.0,
            y: 0.0,
        });

        let dxf = emit_dxf_r12_document(&entities)?;
        let expected = concat!(
            "0\nSECTION\n2\nHEADER\n9\n$ACADVER\n1\nAC1009\n0\nENDSEC\n",
            "0\nSECTION\n2\nENTITIES\n",
            "0\nLINE\n8\nOUTLINE\n10\n0.000000\n20\n0.000000\n30\n0.000000\n11\n10.000000\n21\n0.000000\n31\n0.000000\n",
            "0\nLINE\n8\nOUTLINE\n10\n10.000000\n20\n0.000000\n30\n0.000000\n11\n10.000000\n21\n6.000000\n31\n0.000000\n",
            "0\nLINE\n8\nOUTLINE\n10\n10.000000\n20\n6.000000\n30\n0.000000\n11\n0.000000\n21\n6.000000\n31\n0.000000\n",
            "0\nLINE\n8\nOUTLINE\n10\n0.000000\n20\n6.000000\n30\n0.000000\n11\n0.000000\n21\n0.000000\n31\n0.000000\n",
            "0\nCIRCLE\n8\nHOLES\n10\n5.000000\n20\n3.000000\n30\n0.000000\n40\n1.250000\n",
            "0\nPOINT\n8\nDATUM-0\n10\n0.000000\n20\n0.000000\n30\n0.000000\n",
            "0\nENDSEC\n0\nEOF\n",
        );
        assert_eq!(dxf, expected);
        Ok(())
    }

    #[test]
    fn sketch_points_edge_cases_for_zero_one_and_two_points() -> Result<(), DxfError> {
        assert!(sketch_points_to_closed_dxf_lines("L0", &[])?.is_empty());
        assert!(sketch_points_to_closed_dxf_lines("L0", &[SketchPoint::new(1.0, 2.0)])?.is_empty());
        let two = sketch_points_to_closed_dxf_lines(
            "L0",
            &[SketchPoint::new(0.0, 0.0), SketchPoint::new(5.0, 0.0)],
        )?;
        assert_eq!(two.len(), 1);
        Ok(())
    }

    #[test]
    fn fail_closed_rejection_for_bad_coords_radii_layers_and_entity_cap() {
        assert_eq!(
            emit_dxf_r12_document(&[DxfEntity::Point {
                layer: "A".to_string(),
                x: f64::NAN,
                y: 0.0,
            }]),
            Err(DxfError::InvalidCoordinate)
        );
        assert_eq!(
            emit_dxf_r12_document(&[DxfEntity::Line {
                layer: "A".to_string(),
                x1: 0.0,
                y1: 0.0,
                x2: f64::INFINITY,
                y2: 1.0,
            }]),
            Err(DxfError::InvalidCoordinate)
        );
        for bad_radius in [0.0, -2.5, f64::NAN, f64::INFINITY] {
            assert_eq!(
                emit_dxf_r12_document(&[DxfEntity::Circle {
                    layer: "A".to_string(),
                    cx: 0.0,
                    cy: 0.0,
                    radius: bad_radius,
                }]),
                Err(DxfError::InvalidRadius)
            );
        }
        for bad_layer in [
            "",
            "BAD\nINJECT",
            "BAD\rLAYER",
            "HAS SPACE",
            "BAD/SLASH",
            &"A".repeat(65),
        ] {
            assert!(
                matches!(
                    validate_dxf_layer(bad_layer),
                    Err(DxfError::InvalidLayerName(_))
                ),
                "expected InvalidLayerName for {bad_layer:?}"
            );
        }

        let too_many = vec![
            DxfEntity::Point {
                layer: "P".to_string(),
                x: 0.0,
                y: 0.0,
            };
            MAX_DXF_ENTITIES + 1
        ];
        assert_eq!(
            emit_dxf_r12_document(&too_many),
            Err(DxfError::TooManyEntities {
                count: MAX_DXF_ENTITIES + 1,
                max: MAX_DXF_ENTITIES,
            })
        );
        assert!(!DxfError::InvalidCoordinate.to_string().is_empty());
        assert!(!DxfError::InvalidRadius.to_string().is_empty());
    }

    #[test]
    fn arc_emits_canonical_group_codes_and_rejects_invalid_params() -> Result<(), DxfError> {
        let dxf = emit_dxf_r12_document(&[DxfEntity::Arc {
            layer: "ARC_LAYER".to_string(),
            cx: 1.0,
            cy: -2.0,
            radius: 3.5,
            start_angle_deg: -0.0,
            end_angle_deg: 180.0,
        }])?;
        assert!(dxf.contains(
            "0\nARC\n8\nARC_LAYER\n10\n1.000000\n20\n-2.000000\n30\n0.000000\n\
             40\n3.500000\n50\n0.000000\n51\n180.000000\n"
        ));

        for bad_radius in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                emit_dxf_r12_document(&[DxfEntity::Arc {
                    layer: "A".to_string(),
                    cx: 0.0,
                    cy: 0.0,
                    radius: bad_radius,
                    start_angle_deg: 0.0,
                    end_angle_deg: 90.0,
                }]),
                Err(DxfError::InvalidRadius)
            );
        }
        assert_eq!(
            emit_dxf_r12_document(&[DxfEntity::Arc {
                layer: "A".to_string(),
                cx: 0.0,
                cy: 0.0,
                radius: 1.0,
                start_angle_deg: f64::NAN,
                end_angle_deg: 90.0,
            }]),
            Err(DxfError::InvalidCoordinate)
        );
        assert_eq!(
            emit_dxf_r12_document(&[DxfEntity::Arc {
                layer: "A".to_string(),
                cx: 0.0,
                cy: 0.0,
                radius: 1.0,
                start_angle_deg: 0.0,
                end_angle_deg: f64::NEG_INFINITY,
            }]),
            Err(DxfError::InvalidCoordinate)
        );
        assert!(matches!(
            emit_dxf_r12_document(&[DxfEntity::Arc {
                layer: "BAD LAYER".to_string(),
                cx: 0.0,
                cy: 0.0,
                radius: 1.0,
                start_angle_deg: 0.0,
                end_angle_deg: 90.0,
            }]),
            Err(DxfError::InvalidLayerName(_))
        ));
        Ok(())
    }
}
