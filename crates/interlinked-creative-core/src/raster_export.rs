//! Ring-1 Sans-I/O software rasterizer, PPM (P6), and RFC 1950/1951 PNG (RGBA8) encoder/verifier.
//!
//! Zero third-party dependencies and zero host I/O: all rasterization, IEEE 802.3 CRC-32,
//! RFC 1950 Adler-32, RFC 1951 stored deflate framing, and PNG chunk verification execute
//! deterministically in memory (including on `wasm32-wasip1`).

use crate::CreativeError;
use crate::bezier_path::{Point2, QuadBez};

/// Maximum supported width or height in pixels for [`RgbaImage`].
pub const MAX_RASTER_DIM: u32 = 1024;

/// Standard 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
pub const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

const QUAD_SAMPLE_SEGMENTS: usize = 16;
const MAX_BRESENHAM_STEPS: usize = (MAX_RASTER_DIM as usize) * 8;
const MAX_DEFLATE_STORED_BLOCK: usize = 65_535;
const MOD_ADLER: u32 = 65_521;
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;
const CRC32_TABLE: [u32; 256] = build_crc32_table();

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Owned 8-bit-per-channel RGBA raster image buffer (`width * height * 4` bytes, row-major).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl RgbaImage {
    /// Allocates a new `width x height` image filled with `rgba`.
    ///
    /// Rejects zero dimensions or dimensions exceeding [`MAX_RASTER_DIM`].
    pub fn new_solid(width: u32, height: u32, rgba: [u8; 4]) -> Result<Self, CreativeError> {
        validate_dimensions(width, height)?;
        let pixel_count = (width as usize).saturating_mul(height as usize);
        let mut pixels = Vec::with_capacity(pixel_count.saturating_mul(4));
        for _ in 0..pixel_count {
            pixels.extend_from_slice(&rgba);
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// Sets pixel `(x, y)` to `rgba`, safely ignoring any out-of-bounds coordinate without panicking.
    pub fn set_pixel_clamped(&mut self, x: i32, y: i32, rgba: [u8; 4]) {
        if x < 0 || y < 0 {
            return;
        }
        let ux = x as u32;
        let uy = y as u32;
        if ux >= self.width || uy >= self.height {
            return;
        }
        let idx = ((uy as usize) * (self.width as usize) + (ux as usize)) * 4;
        if let Some(slot) = self.pixels.get_mut(idx..idx + 4) {
            slot.copy_from_slice(&rgba);
        }
    }

    /// Rasterizes a line segment from `(x0, y0)` to `(x1, y1)` using integer Bresenham stepping
    /// with a strict upper iteration cap so malformed coordinates never loop infinitely.
    pub fn draw_line_bresenham(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, rgba: [u8; 4]) {
        let mut cx = i64::from(x0);
        let mut cy = i64::from(y0);
        let tx = i64::from(x1);
        let ty = i64::from(y1);
        let dx = (tx - cx).abs();
        let dy = -(ty - cy).abs();
        let sx: i64 = if cx < tx { 1 } else { -1 };
        let sy: i64 = if cy < ty { 1 } else { -1 };
        let mut err = dx + dy;

        for _ in 0..MAX_BRESENHAM_STEPS {
            if let (Ok(px), Ok(py)) = (i32::try_from(cx), i32::try_from(cy)) {
                self.set_pixel_clamped(px, py, rgba);
            }
            if cx == tx && cy == ty {
                break;
            }
            let e2 = err.saturating_mul(2);
            if e2 >= dy {
                if cx == tx {
                    break;
                }
                err += dy;
                cx += sx;
            }
            if e2 <= dx {
                if cy == ty {
                    break;
                }
                err += dx;
                cy += sy;
            }
        }
    }

    /// Counts how many RGBA pixels in the image exactly match `rgba`.
    #[must_use]
    pub fn count_pixels_matching(&self, rgba: [u8; 4]) -> usize {
        self.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| **px == rgba)
            .count()
    }

    /// Creates a `width x height` image filled with `bg_rgba` and deterministically strokes each
    /// finite quadratic Bézier curve in `quads` using `stroke_rgba`.
    pub fn rasterize_quads(
        width: u32,
        height: u32,
        bg_rgba: [u8; 4],
        stroke_rgba: [u8; 4],
        quads: &[QuadBez],
    ) -> Result<Self, CreativeError> {
        let mut img = Self::new_solid(width, height, bg_rgba)?;
        for quad in quads {
            if !quad_is_finite(quad) {
                continue;
            }
            let Some(mut prev) = point_to_pixel(quad.p0) else {
                continue;
            };
            for step in 1..=QUAD_SAMPLE_SEGMENTS {
                let sample = if step == QUAD_SAMPLE_SEGMENTS {
                    quad.p2
                } else {
                    let t = (step as f64) / (QUAD_SAMPLE_SEGMENTS as f64);
                    quad.eval(t)
                };
                if let Some(curr) = point_to_pixel(sample) {
                    img.draw_line_bresenham(prev.0, prev.1, curr.0, curr.1, stroke_rgba);
                    prev = curr;
                }
            }
        }
        Ok(img)
    }
}

/// Summary extracted and verified from a PNG byte stream by [`verify_png_chunks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PngHeaderSummary {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub idat_bytes: usize,
    pub chunk_count: usize,
}

/// Encodes `img` as a binary Netpbm PPM (`P6`) byte stream (`P6\n<w> <h>\n255\n` + RGB bytes).
#[must_use]
pub fn encode_ppm_p6(img: &RgbaImage) -> Vec<u8> {
    let header = format!("P6\n{} {}\n255\n", img.width, img.height);
    let pixel_count = (img.width as usize).saturating_mul(img.height as usize);
    let mut out = Vec::with_capacity(header.len().saturating_add(pixel_count.saturating_mul(3)));
    out.extend_from_slice(header.as_bytes());
    for px in img.pixels.as_chunks::<4>().0.iter().take(pixel_count) {
        out.extend_from_slice(&px[..3]);
    }
    out
}

/// Computes the standard IEEE 802.3 CRC-32 (`0xEDB8_8320` reflected polynomial).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Computes the standard RFC 1950 Adler-32 checksum (`MOD_ADLER = 65521`).
#[must_use]
pub fn adler32_rfc1950(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &byte in data {
        s1 = (s1 + u32::from(byte)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

/// Encodes `img` as a valid RGBA8 PNG (`bit_depth = 8`, `color_type = 6`) using an RFC 1950 +
/// RFC 1951 stored-block zlib stream.
pub fn encode_png_rgba8(img: &RgbaImage) -> Result<Vec<u8>, CreativeError> {
    validate_dimensions(img.width, img.height)?;
    let row_bytes = (img.width as usize).saturating_mul(4);
    let expected_len = row_bytes.saturating_mul(img.height as usize);
    if img.pixels.len() != expected_len {
        return Err(CreativeError::InvalidPng(format!(
            "pixel buffer length {} does not match {}x{}x4 ({expected_len})",
            img.pixels.len(),
            img.width,
            img.height
        )));
    }

    let mut raw_scanlines = Vec::with_capacity((row_bytes + 1).saturating_mul(img.height as usize));
    for row in 0..(img.height as usize) {
        let start = row * row_bytes;
        raw_scanlines.push(0x00);
        raw_scanlines.extend_from_slice(&img.pixels[start..start + row_bytes]);
    }

    let zlib_stream = encode_zlib_stored(&raw_scanlines);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&img.width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&img.height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA color type
    ihdr[10] = 0; // deflate compression
    ihdr[11] = 0; // adaptive filter method 0
    ihdr[12] = 0; // no interlace

    let mut out = Vec::with_capacity(PNG_SIGNATURE.len() + 25 + 12 + zlib_stream.len() + 12);
    out.extend_from_slice(&PNG_SIGNATURE);
    append_png_chunk(&mut out, *b"IHDR", &ihdr)?;
    append_png_chunk(&mut out, *b"IDAT", &zlib_stream)?;
    append_png_chunk(&mut out, *b"IEND", &[])?;
    Ok(out)
}

/// Verifies a PNG byte stream's signature, chunk framing, exact bounds, IEEE CRC-32 checksums,
/// leading `IHDR` (13 bytes), and trailing `IEND` (0 bytes).
pub fn verify_png_chunks(bytes: &[u8]) -> Result<PngHeaderSummary, CreativeError> {
    if bytes.len() < PNG_SIGNATURE.len() || bytes[..8] != PNG_SIGNATURE {
        return Err(CreativeError::InvalidPng(
            "missing or invalid 8-byte PNG signature".to_string(),
        ));
    }

    let mut pos = PNG_SIGNATURE.len();
    let mut chunk_count = 0usize;
    let mut idat_bytes = 0usize;
    let mut ihdr: Option<(u32, u32, u8, u8)> = None;
    let mut saw_iend = false;

    while pos < bytes.len() {
        if saw_iend {
            return Err(CreativeError::InvalidPng(
                "trailing bytes after IEND chunk".to_string(),
            ));
        }
        let (chunk_type, chunk_data, next_pos) = read_verified_chunk(bytes, pos)?;
        if chunk_count == 0 {
            ihdr = Some(parse_ihdr_chunk(chunk_type, chunk_data)?);
        } else if chunk_type == *b"IHDR" {
            return Err(CreativeError::InvalidPng(
                "duplicate IHDR chunk".to_string(),
            ));
        }
        if chunk_type == *b"IDAT" {
            idat_bytes = idat_bytes.saturating_add(chunk_data.len());
        }
        if chunk_type == *b"IEND" {
            if !chunk_data.is_empty() {
                return Err(CreativeError::InvalidPng(format!(
                    "IEND chunk must be 0 bytes, got {}",
                    chunk_data.len()
                )));
            }
            saw_iend = true;
        }
        chunk_count += 1;
        pos = next_pos;
    }

    let Some((width, height, bit_depth, color_type)) = ihdr else {
        return Err(CreativeError::InvalidPng(
            "PNG stream contains no chunks".to_string(),
        ));
    };
    if !saw_iend {
        return Err(CreativeError::InvalidPng(
            "PNG stream missing terminating IEND chunk".to_string(),
        ));
    }

    Ok(PngHeaderSummary {
        width,
        height,
        bit_depth,
        color_type,
        idat_bytes,
        chunk_count,
    })
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), CreativeError> {
    if width == 0 || height == 0 || width > MAX_RASTER_DIM || height > MAX_RASTER_DIM {
        return Err(CreativeError::InvalidRasterDimensions {
            width,
            height,
            max_dim: MAX_RASTER_DIM,
        });
    }
    Ok(())
}

fn quad_is_finite(quad: &QuadBez) -> bool {
    quad.p0.x.is_finite()
        && quad.p0.y.is_finite()
        && quad.p1.x.is_finite()
        && quad.p1.y.is_finite()
        && quad.p2.x.is_finite()
        && quad.p2.y.is_finite()
}

fn point_to_pixel(pt: Point2) -> Option<(i32, i32)> {
    if !pt.x.is_finite() || !pt.y.is_finite() {
        return None;
    }
    let min_coord = f64::from(i32::MIN);
    let max_coord = f64::from(i32::MAX);
    let rx = pt.x.round().clamp(min_coord, max_coord) as i32;
    let ry = pt.y.round().clamp(min_coord, max_coord) as i32;
    Some((rx, ry))
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    crc
}

pub(crate) fn encode_zlib_stored(raw: &[u8]) -> Vec<u8> {
    let block_count = if raw.is_empty() {
        1
    } else {
        raw.len().div_ceil(MAX_DEFLATE_STORED_BLOCK)
    };
    let mut out = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    // RFC 1950 header: CMF=0x78 (deflate, 32K window), FLG=0x01 ((0x78*256 + 0x01) % 31 == 0).
    out.push(0x78);
    out.push(0x01);

    if raw.is_empty() {
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        for (idx, chunk) in raw.chunks(MAX_DEFLATE_STORED_BLOCK).enumerate() {
            let bfinal = u8::from(idx + 1 == block_count);
            let len = chunk.len() as u16;
            let nlen = !len;
            out.push(bfinal);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }

    let adler = adler32_rfc1950(raw);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

pub(crate) fn append_png_chunk(
    out: &mut Vec<u8>,
    chunk_type: [u8; 4],
    data: &[u8],
) -> Result<(), CreativeError> {
    let len = u32::try_from(data.len()).map_err(|_| {
        CreativeError::InvalidPng(format!("PNG chunk length {} exceeds u32::MAX", data.len()))
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_update(crc32_update(0xFFFF_FFFF, &chunk_type), data) ^ 0xFFFF_FFFF;
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(())
}

pub(crate) fn read_verified_chunk(
    bytes: &[u8],
    pos: usize,
) -> Result<([u8; 4], &[u8], usize), CreativeError> {
    let header_end = pos
        .checked_add(8)
        .ok_or_else(|| CreativeError::InvalidPng("chunk header offset overflow".to_string()))?;
    if header_end > bytes.len() {
        return Err(CreativeError::InvalidPng(format!(
            "truncated chunk header at byte offset {pos}"
        )));
    }
    let len =
        u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
    let chunk_type = [
        bytes[pos + 4],
        bytes[pos + 5],
        bytes[pos + 6],
        bytes[pos + 7],
    ];
    let data_end = header_end
        .checked_add(len)
        .ok_or_else(|| CreativeError::InvalidPng("chunk data length overflow".to_string()))?;
    let crc_end = data_end
        .checked_add(4)
        .ok_or_else(|| CreativeError::InvalidPng("chunk CRC offset overflow".to_string()))?;
    if crc_end > bytes.len() {
        return Err(CreativeError::InvalidPng(format!(
            "truncated chunk payload or CRC at byte offset {pos}"
        )));
    }

    let expected_crc = u32::from_be_bytes([
        bytes[data_end],
        bytes[data_end + 1],
        bytes[data_end + 2],
        bytes[data_end + 3],
    ]);
    let actual_crc = crc32_ieee(&bytes[pos + 4..data_end]);
    if actual_crc != expected_crc {
        return Err(CreativeError::InvalidPng(format!(
            "CRC mismatch at offset {pos}: expected 0x{expected_crc:08X}, computed 0x{actual_crc:08X}"
        )));
    }

    Ok((chunk_type, &bytes[header_end..data_end], crc_end))
}

fn parse_ihdr_chunk(chunk_type: [u8; 4], data: &[u8]) -> Result<(u32, u32, u8, u8), CreativeError> {
    if chunk_type != *b"IHDR" {
        return Err(CreativeError::InvalidPng(
            "first PNG chunk must be IHDR".to_string(),
        ));
    }
    if data.len() != 13 {
        return Err(CreativeError::InvalidPng(format!(
            "IHDR chunk must be 13 bytes, got {}",
            data.len()
        )));
    }
    let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    Ok((width, height, data[8], data[9]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::svg_emit::{
        MAX_SVG_PATH_COMMANDS, flatten_svg_path_to_quads, parse_svg_path_bounded,
    };

    #[test]
    fn crc32_and_adler32_match_standard_test_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32_rfc1950(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn svg_to_quads_raster_png_roundtrip_and_crc_tamper_detection() -> Result<(), CreativeError> {
        let cmds = parse_svg_path_bounded(
            "M 4,4 L 60,4 Q 60,32 32,60 C 16,60 4,48 4,32 Z",
            MAX_SVG_PATH_COMMANDS,
        )?;
        let quads = flatten_svg_path_to_quads(&cmds, 0.25);
        let bg = [10, 20, 30, 255];
        let stroke = [240, 180, 40, 255];
        let img = RgbaImage::rasterize_quads(64, 64, bg, stroke, &quads)?;

        assert!(img.count_pixels_matching(stroke) > 0);
        assert!(img.count_pixels_matching(bg) > 0);

        let mut png = encode_png_rgba8(&img)?;
        assert!(png.starts_with(&PNG_SIGNATURE));

        let summary = verify_png_chunks(&png)?;
        assert_eq!(
            summary,
            PngHeaderSummary {
                width: 64,
                height: 64,
                bit_depth: 8,
                color_type: 6,
                idat_bytes: summary.idat_bytes,
                chunk_count: 3,
            }
        );
        assert!(summary.idat_bytes > 64 * 64 * 4);

        // Flip a payload bit inside IDAT and confirm CRC verification fails closed.
        let flip_idx = PNG_SIGNATURE.len() + 25 + 12;
        png[flip_idx] ^= 0x01;
        assert!(matches!(
            verify_png_chunks(&png),
            Err(CreativeError::InvalidPng(_))
        ));
        Ok(())
    }

    #[test]
    fn multi_block_zlib_png_verifies_above_64kib_raw_scanlines() -> Result<(), CreativeError> {
        // 200x100 RGBA8 has 200*4 + 1 = 801 bytes/row => 80,100 bytes (> 65,535 stored block max).
        let img = RgbaImage::new_solid(200, 100, [12, 34, 56, 255])?;
        let png = encode_png_rgba8(&img)?;
        let summary = verify_png_chunks(&png)?;
        assert_eq!(summary.width, 200);
        assert_eq!(summary.height, 100);
        assert_eq!(summary.bit_depth, 8);
        assert_eq!(summary.color_type, 6);
        assert_eq!(summary.chunk_count, 3);
        Ok(())
    }

    #[test]
    fn ppm_p6_emits_exact_header_and_rgb_byte_length() -> Result<(), CreativeError> {
        let mut img = RgbaImage::new_solid(4, 3, [1, 2, 3, 255])?;
        img.set_pixel_clamped(2, 1, [200, 150, 100, 128]);
        let ppm = encode_ppm_p6(&img);
        let expected_header = b"P6\n4 3\n255\n";
        assert!(ppm.starts_with(expected_header));
        assert_eq!(ppm.len(), expected_header.len() + 4 * 3 * 3);
        let px_offset = expected_header.len() + (4 + 2) * 3;
        assert_eq!(&ppm[px_offset..px_offset + 3], &[200, 150, 100]);
        Ok(())
    }

    #[test]
    fn invalid_dimensions_and_malformed_lines_are_handled_safely() -> Result<(), CreativeError> {
        for (w, h) in [
            (0, 10),
            (10, 0),
            (MAX_RASTER_DIM + 1, 10),
            (10, MAX_RASTER_DIM + 1),
        ] {
            assert_eq!(
                RgbaImage::new_solid(w, h, [0, 0, 0, 255]),
                Err(CreativeError::InvalidRasterDimensions {
                    width: w,
                    height: h,
                    max_dim: MAX_RASTER_DIM,
                })
            );
        }

        // Malformed extreme Bresenham coordinates terminate cleanly without panic or infinite loop.
        let mut img = RgbaImage::new_solid(8, 8, [0, 0, 0, 255])?;
        img.draw_line_bresenham(i32::MIN, i32::MIN, i32::MAX, i32::MAX, [255, 255, 255, 255]);

        // Non-finite quads are skipped without panicking.
        let bad_quad = QuadBez::new(
            Point2::new(f64::NAN, 0.0),
            Point2::new(1.0, f64::INFINITY),
            Point2::new(2.0, 2.0),
        );
        let clean =
            RgbaImage::rasterize_quads(8, 8, [0, 0, 0, 255], [255, 0, 0, 255], &[bad_quad])?;
        assert_eq!(clean.count_pixels_matching([255, 0, 0, 255]), 0);
        Ok(())
    }
}
