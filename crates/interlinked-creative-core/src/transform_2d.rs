//! Ring-1 2D affine transforms, exact quadratic Bézier bounds, and transformed SVG group export.

use std::fmt::Write as _;

use crate::CreativeError;
use crate::bezier_path::{Point2, QuadBez};
use crate::svg_emit::{escape_xml_attr, format_quads_path_data, sanitize_coord};

/// Singular determinant threshold below which [`Affine2D::try_invert`] returns `None`.
const SINGULAR_DET_EPS: f64 = 1e-12;

/// Minimum quadratic curvature denominator before checking for interior extrema.
const QUAD_EXTREMUM_EPS: f64 = 1e-12;

/// Standard SVG 2D affine transform matrix `[a c tx; b d ty; 0 0 1]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Affine2D {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: f64,
    pub tx: f64,
    pub ty: f64,
}

impl Affine2D {
    /// Returns the identity transform.
    #[must_use]
    pub const fn identity() -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            tx: 0.0,
            ty: 0.0,
        }
    }

    /// Returns a translation transform by `(dx, dy)`.
    #[must_use]
    pub const fn translate(dx: f64, dy: f64) -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            tx: dx,
            ty: dy,
        }
    }

    /// Returns a scaling transform by `(sx, sy)`.
    #[must_use]
    pub const fn scale(sx: f64, sy: f64) -> Self {
        Self {
            a: sx,
            b: 0.0,
            c: 0.0,
            d: sy,
            tx: 0.0,
            ty: 0.0,
        }
    }

    /// Returns a counter-clockwise rotation transform by `theta` radians.
    #[must_use]
    pub fn rotate_rad(theta: f64) -> Self {
        let (sin, cos) = theta.sin_cos();
        Self {
            a: cos,
            b: sin,
            c: -sin,
            d: cos,
            tx: 0.0,
            ty: 0.0,
        }
    }

    /// Returns `true` if all six matrix entries are finite.
    #[must_use]
    pub fn is_finite(self) -> bool {
        self.a.is_finite()
            && self.b.is_finite()
            && self.c.is_finite()
            && self.d.is_finite()
            && self.tx.is_finite()
            && self.ty.is_finite()
    }

    /// Multiplies `self * rhs`, yielding a transform that applies `rhs` first and then `self`.
    #[must_use]
    pub fn concat(self, rhs: Self) -> Self {
        Self {
            a: self.a * rhs.a + self.c * rhs.b,
            b: self.b * rhs.a + self.d * rhs.b,
            c: self.a * rhs.c + self.c * rhs.d,
            d: self.b * rhs.c + self.d * rhs.d,
            tx: self.a * rhs.tx + self.c * rhs.ty + self.tx,
            ty: self.b * rhs.tx + self.d * rhs.ty + self.ty,
        }
    }

    /// Returns the determinant `a * d - b * c`.
    #[must_use]
    pub fn determinant(self) -> f64 {
        self.a * self.d - self.b * self.c
    }

    /// Computes the matrix inverse, returning `None` if entries are non-finite, the matrix
    /// is singular (`|det| < 1e-12`), or the inverse overflows to a non-finite value.
    #[must_use]
    pub fn try_invert(self) -> Option<Self> {
        if !self.is_finite() {
            return None;
        }
        let det = self.determinant();
        if !det.is_finite() || det.abs() < SINGULAR_DET_EPS {
            return None;
        }
        let inv_det = 1.0 / det;
        let inv = Self {
            a: self.d * inv_det,
            b: -self.b * inv_det,
            c: -self.c * inv_det,
            d: self.a * inv_det,
            tx: (self.c * self.ty - self.d * self.tx) * inv_det,
            ty: (self.b * self.tx - self.a * self.ty) * inv_det,
        };
        inv.is_finite().then_some(inv)
    }

    /// Applies this affine transform to a 2D point.
    #[must_use]
    pub fn apply_point(self, p: Point2) -> Point2 {
        Point2::new(
            self.a * p.x + self.c * p.y + self.tx,
            self.b * p.x + self.d * p.y + self.ty,
        )
    }

    /// Applies this affine transform to all three control points of a quadratic Bézier curve.
    #[must_use]
    pub fn apply_quad(self, q: QuadBez) -> QuadBez {
        QuadBez::new(
            self.apply_point(q.p0),
            self.apply_point(q.p1),
            self.apply_point(q.p2),
        )
    }

    /// Formats this transform as an SVG `matrix(a b c d tx ty)` attribute value.
    #[must_use]
    pub fn to_svg_matrix_attr(self) -> String {
        format!(
            "matrix({} {} {} {} {} {})",
            sanitize_coord(self.a),
            sanitize_coord(self.b),
            sanitize_coord(self.c),
            sanitize_coord(self.d),
            sanitize_coord(self.tx),
            sanitize_coord(self.ty),
        )
    }
}

/// Axis-aligned 2D bounding box in double precision.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds2D {
    pub min_x: f64,
    pub min_y: f64,
    pub max_x: f64,
    pub max_y: f64,
}

/// Computes the exact tight axis-aligned bounding box of `quads`, including interior
/// quadratic Bézier extrema (`0 < t < 1`). Returns `None` if `quads` is empty or contains
/// any non-finite coordinate.
#[must_use]
pub fn compute_quads_bounds(quads: &[QuadBez]) -> Option<Bounds2D> {
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut has_any = false;

    for &q in quads {
        if !quad_is_finite(q) {
            return None;
        }
        has_any = true;
        include_quad_axis(&mut min_x, &mut max_x, q.p0.x, q.p1.x, q.p2.x);
        include_quad_axis(&mut min_y, &mut max_y, q.p0.y, q.p1.y, q.p2.y);
    }

    has_any.then_some(Bounds2D {
        min_x,
        min_y,
        max_x,
        max_y,
    })
}

/// Transforms every quadratic Bézier curve in `quads` by `xform`, failing closed if `xform`
/// contains non-finite entries or produces non-finite coordinates.
pub fn transform_quads(quads: &[QuadBez], xform: Affine2D) -> Result<Vec<QuadBez>, CreativeError> {
    ensure_finite_affine(xform)?;
    let mut out = Vec::with_capacity(quads.len());
    for &q in quads {
        let transformed = xform.apply_quad(q);
        if !quad_is_finite(transformed) {
            return Err(CreativeError::InvalidSvgPath(
                "affine transform produced non-finite coordinate".to_string(),
            ));
        }
        out.push(transformed);
    }
    Ok(out)
}

/// Emits a deterministic, XML-escaped SVG document wrapping `quads` inside a
/// `<g transform="matrix(...)">` element, failing closed if `xform` has non-finite entries.
pub fn emit_transformed_svg_group(
    width: u32,
    height: u32,
    quads: &[QuadBez],
    xform: Affine2D,
    stroke: &str,
) -> Result<String, CreativeError> {
    ensure_finite_affine(xform)?;
    let d = format_quads_path_data(quads);
    let escaped_stroke = escape_xml_attr(stroke);
    let matrix_attr = xform.to_svg_matrix_attr();
    let mut out = String::with_capacity(160 + matrix_attr.len() + d.len() + escaped_stroke.len());
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" \
         viewBox=\"0 0 {width} {height}\"><g transform=\"{matrix_attr}\"><path d=\"{d}\" \
         fill=\"none\" stroke=\"{escaped_stroke}\"/></g></svg>"
    );
    Ok(out)
}

fn ensure_finite_affine(xform: Affine2D) -> Result<(), CreativeError> {
    if !xform.is_finite() {
        return Err(CreativeError::InvalidSvgPath(
            "non-finite affine transform matrix".to_string(),
        ));
    }
    Ok(())
}

fn point_is_finite(p: Point2) -> bool {
    p.x.is_finite() && p.y.is_finite()
}

fn quad_is_finite(q: QuadBez) -> bool {
    point_is_finite(q.p0) && point_is_finite(q.p1) && point_is_finite(q.p2)
}

fn include_quad_axis(min_v: &mut f64, max_v: &mut f64, a: f64, b: f64, c: f64) {
    *min_v = min_v.min(a).min(c);
    *max_v = max_v.max(a).max(c);
    let denom = a - 2.0 * b + c;
    if denom.abs() > QUAD_EXTREMUM_EPS {
        let t = (a - b) / denom;
        if t > 0.0 && t < 1.0 {
            let u = 1.0 - t;
            let extremum = u * u * a + 2.0 * u * t * b + t * t * c;
            if extremum.is_finite() {
                *min_v = min_v.min(extremum);
                *max_v = max_v.max(extremum);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::f64::consts::FRAC_PI_2;

    use super::*;

    fn assert_affine_approx(actual: Affine2D, expected: Affine2D, eps: f64) {
        assert!((actual.a - expected.a).abs() < eps);
        assert!((actual.b - expected.b).abs() < eps);
        assert!((actual.c - expected.c).abs() < eps);
        assert!((actual.d - expected.d).abs() < eps);
        assert!((actual.tx - expected.tx).abs() < eps);
        assert!((actual.ty - expected.ty).abs() < eps);
    }

    fn assert_point_approx(actual: Point2, expected: Point2, eps: f64) {
        assert!((actual.x - expected.x).abs() < eps);
        assert!((actual.y - expected.y).abs() < eps);
    }

    #[test]
    fn concat_and_primitive_transforms_match_composition() {
        let t = Affine2D::translate(10.0, -5.0);
        let s = Affine2D::scale(2.0, 3.0);
        let r = Affine2D::rotate_rad(FRAC_PI_2);
        let combined = t.concat(r).concat(s);
        let p = Point2::new(4.0, 1.0);

        let via_concat = combined.apply_point(p);
        let via_steps = t.apply_point(r.apply_point(s.apply_point(p)));
        assert_point_approx(via_concat, via_steps, 1e-12);
        assert_point_approx(via_concat, Point2::new(7.0, 3.0), 1e-12);
        assert_affine_approx(combined.concat(Affine2D::identity()), combined, 1e-12);
    }

    #[test]
    fn try_invert_roundtrip_matches_identity() -> Result<(), CreativeError> {
        let m = Affine2D {
            a: 2.0,
            b: 0.5,
            c: -1.25,
            d: 3.0,
            tx: 14.0,
            ty: -22.5,
        };
        let inv = m.try_invert().ok_or_else(|| {
            CreativeError::InvalidSvgPath("expected invertible matrix".to_string())
        })?;

        assert_affine_approx(m.concat(inv), Affine2D::identity(), 1e-12);
        assert_affine_approx(inv.concat(m), Affine2D::identity(), 1e-12);
        assert!((m.determinant() - 6.625).abs() < 1e-12);
        Ok(())
    }

    #[test]
    fn try_invert_rejects_singular_and_non_finite_matrices() {
        let singular_zero_scale = Affine2D::scale(2.0, 0.0);
        let singular_rank_one = Affine2D {
            a: 1.0,
            b: 2.0,
            c: 2.0,
            d: 4.0,
            tx: 3.0,
            ty: 4.0,
        };
        let near_singular = Affine2D::scale(1e-7, 1e-7);
        let with_nan = Affine2D::translate(f64::NAN, 0.0);
        let with_inf = Affine2D::scale(f64::INFINITY, 1.0);
        let with_neg_inf = Affine2D::translate(0.0, f64::NEG_INFINITY);

        assert_eq!(singular_zero_scale.try_invert(), None);
        assert_eq!(singular_rank_one.try_invert(), None);
        assert_eq!(near_singular.try_invert(), None);
        assert_eq!(with_nan.try_invert(), None);
        assert_eq!(with_inf.try_invert(), None);
        assert_eq!(with_neg_inf.try_invert(), None);
        assert!(!with_nan.is_finite());
        assert!(!with_inf.is_finite());
    }

    #[test]
    fn transform_quads_preserves_curve_and_fails_closed() -> Result<(), CreativeError> {
        let q = QuadBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(5.0, 10.0),
            Point2::new(10.0, 0.0),
        );
        let xform = Affine2D::translate(3.0, -2.0).concat(Affine2D::scale(2.0, 0.5));
        let transformed = transform_quads(&[q], xform)?;
        assert_eq!(transformed.len(), 1);
        assert_point_approx(
            transformed[0].eval(0.5),
            xform.apply_point(q.eval(0.5)),
            1e-12,
        );
        assert_point_approx(transformed[0].p1, Point2::new(13.0, 3.0), 1e-12);

        let bad_xform = Affine2D::scale(f64::NAN, 1.0);
        assert!(matches!(
            transform_quads(&[q], bad_xform),
            Err(CreativeError::InvalidSvgPath(_))
        ));

        let overflow_xform = Affine2D::scale(1e308, 1.0);
        let big_q = QuadBez::new(
            Point2::new(10.0, 0.0),
            Point2::new(20.0, 0.0),
            Point2::new(30.0, 0.0),
        );
        assert!(matches!(
            transform_quads(&[big_q], overflow_xform),
            Err(CreativeError::InvalidSvgPath(_))
        ));
        Ok(())
    }

    #[test]
    fn compute_quads_bounds_computes_exact_extrema_and_rejects_invalid() {
        assert_eq!(compute_quads_bounds(&[]), None);

        let non_finite = [QuadBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(f64::NAN, 1.0),
            Point2::new(2.0, 0.0),
        )];
        assert_eq!(compute_quads_bounds(&non_finite), None);

        let arch = QuadBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(5.0, 10.0),
            Point2::new(10.0, 0.0),
        );
        let line = QuadBez::new(
            Point2::new(-4.0, -3.0),
            Point2::new(-2.0, -1.5),
            Point2::new(0.0, 0.0),
        );
        let bounds = compute_quads_bounds(&[arch, line]);
        assert_eq!(
            bounds,
            Some(Bounds2D {
                min_x: -4.0,
                min_y: -3.0,
                max_x: 10.0,
                max_y: 5.0,
            })
        );
    }

    #[test]
    fn emit_transformed_svg_group_wraps_escaped_path_and_rejects_nan() -> Result<(), CreativeError>
    {
        let quads = [QuadBez::new(
            Point2::new(0.0, 0.0),
            Point2::new(5.0, 5.0),
            Point2::new(10.0, 0.0),
        )];
        let xform = Affine2D {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            tx: 12.0,
            ty: -0.0,
        };
        assert_eq!(xform.to_svg_matrix_attr(), "matrix(1 0 0 1 12 0)");

        let svg =
            emit_transformed_svg_group(120, 80, &quads, xform, "\"/><script>alert(1)</script>")?;
        assert!(svg.starts_with(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"120\" height=\"80\" viewBox=\"0 0 120 80\"><g transform=\"matrix(1 0 0 1 12 0)\"><path d=\"M 0 0 Q 5 5 10 0\" fill=\"none\" stroke=\"&quot;/&gt;&lt;script&gt;alert(1)&lt;/script&gt;\"/></g></svg>"
        ));
        assert!(!svg.contains("<script>"));

        assert!(matches!(
            emit_transformed_svg_group(
                10,
                10,
                &quads,
                Affine2D::translate(f64::INFINITY, 0.0),
                "#000"
            ),
            Err(CreativeError::InvalidSvgPath(_))
        ));
        Ok(())
    }
}
