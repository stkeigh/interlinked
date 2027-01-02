//! Ring-1 Sans-I/O perceptual OKLCH palette harmony generator and WCAG 2.1 contrast calculator.
//!
//! Reuses [`crate::color_cms`] exact IEC 61966-2-1 sRGB transfer and Björn Ottosson OKLCH
//! transforms with zero third-party dependencies and zero host I/O.

use std::f32::consts::TAU;

use crate::color_cms::{OkLch, linear_to_srgb, oklch_to_linear_srgb, srgb_to_linear};

/// Color harmony scheme generated relative to a seed [`OkLch`] color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarmonyScheme {
    Complementary,
    Analogous,
    Triadic,
    Monochromatic,
}

/// A single generated swatch with perceptual coordinates, sRGB bytes, hex string, and contrast.
#[derive(Debug, Clone, PartialEq)]
pub struct PaletteSwatch {
    pub name: String,
    pub oklch: OkLch,
    pub srgb_u8: [u8; 3],
    pub hex: String,
    pub contrast_vs_bg: f32,
}

struct SwatchSpec {
    name: &'static str,
    hue_deg_offset: f32,
    lightness_offset: f32,
    chroma_scale: f32,
}

const COMPLEMENTARY_SPECS: &[SwatchSpec] = &[
    SwatchSpec {
        name: "seed",
        hue_deg_offset: 0.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
    SwatchSpec {
        name: "complement",
        hue_deg_offset: 180.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
];

const ANALOGOUS_SPECS: &[SwatchSpec] = &[
    SwatchSpec {
        name: "analogous-low",
        hue_deg_offset: -30.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
    SwatchSpec {
        name: "seed",
        hue_deg_offset: 0.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
    SwatchSpec {
        name: "analogous-high",
        hue_deg_offset: 30.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
];

const TRIADIC_SPECS: &[SwatchSpec] = &[
    SwatchSpec {
        name: "seed",
        hue_deg_offset: 0.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
    SwatchSpec {
        name: "triadic-120",
        hue_deg_offset: 120.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
    SwatchSpec {
        name: "triadic-240",
        hue_deg_offset: 240.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
];

const MONOCHROMATIC_SPECS: &[SwatchSpec] = &[
    SwatchSpec {
        name: "mono-darkest",
        hue_deg_offset: 0.0,
        lightness_offset: -0.24,
        chroma_scale: 0.70,
    },
    SwatchSpec {
        name: "mono-dark",
        hue_deg_offset: 0.0,
        lightness_offset: -0.12,
        chroma_scale: 0.85,
    },
    SwatchSpec {
        name: "seed",
        hue_deg_offset: 0.0,
        lightness_offset: 0.0,
        chroma_scale: 1.0,
    },
    SwatchSpec {
        name: "mono-light",
        hue_deg_offset: 0.0,
        lightness_offset: 0.12,
        chroma_scale: 0.85,
    },
    SwatchSpec {
        name: "mono-lightest",
        hue_deg_offset: 0.0,
        lightness_offset: 0.24,
        chroma_scale: 0.70,
    },
];

/// Computes the WCAG 2.1 contrast ratio between two 8-bit sRGB colors (`1.0..=21.0`).
#[must_use]
pub fn wcag_contrast_ratio_srgb(fg: [u8; 3], bg: [u8; 3]) -> f32 {
    let l1 = relative_luminance_srgb(fg);
    let l2 = relative_luminance_srgb(bg);
    let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    ((lighter + 0.05) / (darker + 0.05)).clamp(1.0, 21.0)
}

/// Generates a deterministic OKLCH color harmony relative to `seed`, annotated with clamped
/// sRGB bytes, lowercase `#rrggbb` hex strings, and WCAG 2.1 contrast ratios against `bg_srgb`.
#[must_use]
pub fn generate_oklch_harmony(
    seed: OkLch,
    scheme: HarmonyScheme,
    bg_srgb: [u8; 3],
) -> Vec<PaletteSwatch> {
    let base = sanitize_oklch(seed);
    let specs = scheme_specs(scheme);
    specs
        .iter()
        .map(|spec| build_swatch(base, spec, bg_srgb))
        .collect()
}

fn relative_luminance_srgb(rgb: [u8; 3]) -> f32 {
    let r = srgb_to_linear(f32::from(rgb[0]) / 255.0);
    let g = srgb_to_linear(f32::from(rgb[1]) / 255.0);
    let b = srgb_to_linear(f32::from(rgb[2]) / 255.0);
    (0.2126 * r + 0.7152 * g + 0.0722 * b).clamp(0.0, 1.0)
}

fn sanitize_oklch(seed: OkLch) -> OkLch {
    let l = if seed.l.is_finite() {
        seed.l.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let c = if seed.c.is_finite() {
        seed.c.max(0.0)
    } else {
        0.0
    };
    let h_rad = if seed.h_rad.is_finite() {
        seed.h_rad.rem_euclid(TAU)
    } else {
        0.0
    };
    OkLch::new(l, c, h_rad)
}

fn scheme_specs(scheme: HarmonyScheme) -> &'static [SwatchSpec] {
    match scheme {
        HarmonyScheme::Complementary => COMPLEMENTARY_SPECS,
        HarmonyScheme::Analogous => ANALOGOUS_SPECS,
        HarmonyScheme::Triadic => TRIADIC_SPECS,
        HarmonyScheme::Monochromatic => MONOCHROMATIC_SPECS,
    }
}

fn build_swatch(base: OkLch, spec: &SwatchSpec, bg_srgb: [u8; 3]) -> PaletteSwatch {
    let oklch = OkLch::new(
        (base.l + spec.lightness_offset).clamp(0.0, 1.0),
        (base.c * spec.chroma_scale).max(0.0),
        (base.h_rad + spec.hue_deg_offset.to_radians()).rem_euclid(TAU),
    );
    let srgb_u8 = oklch_to_srgb_u8(oklch);
    let hex = format!("#{:02x}{:02x}{:02x}", srgb_u8[0], srgb_u8[1], srgb_u8[2]);
    let contrast_vs_bg = wcag_contrast_ratio_srgb(srgb_u8, bg_srgb);
    PaletteSwatch {
        name: spec.name.to_string(),
        oklch,
        srgb_u8,
        hex,
        contrast_vs_bg,
    }
}

fn oklch_to_srgb_u8(lch: OkLch) -> [u8; 3] {
    let lin = oklch_to_linear_srgb(lch);
    [
        linear_channel_to_u8(lin.r),
        linear_channel_to_u8(lin.g),
        linear_channel_to_u8(lin.b),
    ]
}

fn linear_channel_to_u8(linear: f32) -> u8 {
    let encoded = if linear.is_finite() {
        linear_to_srgb(linear).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (encoded * 255.0).round() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_valid_hex(hex: &str) -> bool {
        hex.len() == 7
            && hex.starts_with('#')
            && hex.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
    }

    #[test]
    fn wcag_contrast_endpoints_and_symmetry() {
        let bw = wcag_contrast_ratio_srgb([0, 0, 0], [255, 255, 255]);
        let wb = wcag_contrast_ratio_srgb([255, 255, 255], [0, 0, 0]);
        assert!((bw - 21.0).abs() < 1e-4);
        assert!((bw - wb).abs() < 1e-6);

        let same = wcag_contrast_ratio_srgb([120, 45, 200], [120, 45, 200]);
        assert!((same - 1.0).abs() < 1e-6);
    }

    #[test]
    fn harmony_schemes_emit_expected_counts_hex_and_contrast_bounds() {
        let seed = OkLch::new(0.62, 0.16, 1.25);
        let bg = [18, 22, 30];

        let cases = [
            (HarmonyScheme::Complementary, 2usize),
            (HarmonyScheme::Analogous, 3usize),
            (HarmonyScheme::Triadic, 3usize),
            (HarmonyScheme::Monochromatic, 5usize),
        ];

        for (scheme, expected_len) in cases {
            let swatches = generate_oklch_harmony(seed, scheme, bg);
            assert_eq!(swatches.len(), expected_len);
            for swatch in &swatches {
                assert!(!swatch.name.is_empty());
                assert!(is_valid_hex(&swatch.hex), "invalid hex: {}", swatch.hex);
                assert!(swatch.contrast_vs_bg.is_finite());
                assert!((1.0..=21.0).contains(&swatch.contrast_vs_bg));
                let expected_hex = format!(
                    "#{:02x}{:02x}{:02x}",
                    swatch.srgb_u8[0], swatch.srgb_u8[1], swatch.srgb_u8[2]
                );
                assert_eq!(swatch.hex, expected_hex);
            }
        }
    }

    #[test]
    fn monochromatic_is_strictly_increasing_in_lightness_and_handles_non_finite_seed() {
        let swatches = generate_oklch_harmony(
            OkLch::new(0.5, 0.12, 2.0),
            HarmonyScheme::Monochromatic,
            [255, 255, 255],
        );
        for pair in swatches.windows(2) {
            assert!(pair[0].oklch.l < pair[1].oklch.l);
        }

        let sanitized = generate_oklch_harmony(
            OkLch::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            HarmonyScheme::Complementary,
            [0, 0, 0],
        );
        assert_eq!(sanitized.len(), 2);
        for swatch in sanitized {
            assert!(swatch.oklch.l.is_finite());
            assert!(swatch.oklch.c.is_finite());
            assert!(swatch.oklch.h_rad.is_finite());
            assert!(swatch.contrast_vs_bg.is_finite());
        }
    }
}
