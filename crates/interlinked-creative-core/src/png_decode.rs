//! Ring-1 Sans-I/O strict PNG (RGBA8) decoder using RFC 1950/1951 stored-block zlib inflate
//! and full 5-filter PNG scanline reconstruction.
//!
//! Zero third-party dependencies and zero host I/O: all chunk bounds checks, IEEE 802.3 CRC-32
//! verification, zlib framing checks, Adler-32 validation, and scanline unfiltering execute
//! deterministically and fail-closed in memory (including on `wasm32-wasip1`).

use crate::CreativeError;
use crate::raster_export::{
    MAX_RASTER_DIM, PNG_SIGNATURE, RgbaImage, adler32_rfc1950, read_verified_chunk,
};

const RGBA8_BYTES_PER_PIXEL: usize = 4;
const ZLIB_HEADER_LEN: usize = 2;
const ZLIB_TRAILER_LEN: usize = 4;
const STORED_BLOCK_HEADER_LEN: usize = 5;
const MAX_IDAT_OVERHEAD_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct IhdrInfo {
    width: u32,
    height: u32,
}

impl IhdrInfo {
    fn row_stride(self) -> Result<usize, CreativeError> {
        (self.width as usize)
            .checked_mul(RGBA8_BYTES_PER_PIXEL)
            .ok_or_else(|| CreativeError::InvalidPng("row stride overflow".to_string()))
    }

    fn expected_raw_len(self) -> Result<usize, CreativeError> {
        let row_stride = self.row_stride()?;
        let scanline_len = row_stride
            .checked_add(1)
            .ok_or_else(|| CreativeError::InvalidPng("scanline length overflow".to_string()))?;
        scanline_len
            .checked_mul(self.height as usize)
            .ok_or_else(|| CreativeError::InvalidPng("raw scanline buffer overflow".to_string()))
    }
}

/// Decodes an RGBA8 PNG (`bit_depth = 8`, `color_type = 6`, non-interlaced, RFC 1951 stored
/// deflate blocks) into an [`RgbaImage`].
///
/// Validates the 8-byte signature, IEEE 802.3 CRC-32 on every chunk, leading `IHDR` fields and
/// dimension bounds (`1..=MAX_RASTER_DIM`), bounded `IDAT` concatenation up to `IEND`, RFC 1950
/// zlib header/Adler-32, RFC 1951 stored-block `LEN == !NLEN`, and all five PNG scanline filters
/// (`None`, `Sub`, `Up`, `Average`, `Paeth`). Fails closed with [`CreativeError::InvalidPng`].
pub fn decode_png_rgba8(bytes: &[u8]) -> Result<RgbaImage, CreativeError> {
    if bytes.len() < PNG_SIGNATURE.len() || bytes[..PNG_SIGNATURE.len()] != PNG_SIGNATURE {
        return Err(CreativeError::InvalidPng(
            "missing or invalid 8-byte PNG signature".to_string(),
        ));
    }

    let (ihdr, idat) = parse_png_chunks(bytes)?;
    let expected_raw_len = ihdr.expected_raw_len()?;
    let raw_scanlines = inflate_zlib_stored(&idat, expected_raw_len)?;
    reconstruct_rgba8_scanlines(ihdr, &raw_scanlines)
}

fn parse_png_chunks(bytes: &[u8]) -> Result<(IhdrInfo, Vec<u8>), CreativeError> {
    let mut pos = PNG_SIGNATURE.len();
    let mut chunk_index = 0usize;
    let mut ihdr: Option<IhdrInfo> = None;
    let mut idat = Vec::new();
    let mut max_idat_len = 0usize;
    let mut saw_iend = false;

    while pos < bytes.len() {
        if saw_iend {
            return Err(CreativeError::InvalidPng(
                "trailing bytes after IEND chunk".to_string(),
            ));
        }
        let (chunk_type, chunk_data, next_pos) = read_verified_chunk(bytes, pos)?;
        match (chunk_index, &chunk_type) {
            (0, _) => {
                let parsed = parse_strict_ihdr(chunk_type, chunk_data)?;
                let raw_len = parsed.expected_raw_len()?;
                max_idat_len = raw_len
                    .saturating_mul(2)
                    .saturating_add(MAX_IDAT_OVERHEAD_BYTES);
                ihdr = Some(parsed);
            }
            (_, b"IHDR") => {
                return Err(CreativeError::InvalidPng(
                    "duplicate IHDR chunk".to_string(),
                ));
            }
            (_, b"IDAT") => append_idat_bounded(&mut idat, chunk_data, max_idat_len)?,
            (_, b"IEND") => {
                validate_iend(chunk_data)?;
                saw_iend = true;
            }
            _ => {}
        }
        chunk_index += 1;
        pos = next_pos;
    }

    let Some(parsed_ihdr) = ihdr else {
        return Err(CreativeError::InvalidPng(
            "PNG stream contains no chunks".to_string(),
        ));
    };
    if !saw_iend {
        return Err(CreativeError::InvalidPng(
            "PNG stream missing terminating IEND chunk".to_string(),
        ));
    }
    if idat.is_empty() {
        return Err(CreativeError::InvalidPng(
            "PNG stream contains no IDAT payload".to_string(),
        ));
    }
    Ok((parsed_ihdr, idat))
}

fn append_idat_bounded(
    idat: &mut Vec<u8>,
    chunk_data: &[u8],
    max_len: usize,
) -> Result<(), CreativeError> {
    let next_len = idat
        .len()
        .checked_add(chunk_data.len())
        .ok_or_else(|| CreativeError::InvalidPng("IDAT length overflow".to_string()))?;
    if next_len > max_len {
        return Err(CreativeError::InvalidPng(format!(
            "IDAT payload exceeds safety bound ({next_len} > {max_len} bytes)"
        )));
    }
    idat.extend_from_slice(chunk_data);
    Ok(())
}

fn validate_iend(chunk_data: &[u8]) -> Result<(), CreativeError> {
    if !chunk_data.is_empty() {
        return Err(CreativeError::InvalidPng(format!(
            "IEND chunk must be 0 bytes, got {}",
            chunk_data.len()
        )));
    }
    Ok(())
}

fn parse_strict_ihdr(chunk_type: [u8; 4], data: &[u8]) -> Result<IhdrInfo, CreativeError> {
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
    if width == 0 || height == 0 || width > MAX_RASTER_DIM || height > MAX_RASTER_DIM {
        return Err(CreativeError::InvalidPng(format!(
            "IHDR dimensions {width}x{height} out of bounds (1..={MAX_RASTER_DIM})"
        )));
    }
    validate_ihdr_format(data[8], data[9], data[10], data[11], data[12])?;
    Ok(IhdrInfo { width, height })
}

fn validate_ihdr_format(
    bit_depth: u8,
    color_type: u8,
    compression: u8,
    filter: u8,
    interlace: u8,
) -> Result<(), CreativeError> {
    if bit_depth != 8 || color_type != 6 {
        return Err(CreativeError::InvalidPng(format!(
            "unsupported PNG format: bit_depth={bit_depth}, color_type={color_type} (expected 8, 6)"
        )));
    }
    if compression != 0 || filter != 0 || interlace != 0 {
        return Err(CreativeError::InvalidPng(format!(
            "unsupported IHDR flags: compression={compression}, filter={filter}, interlace={interlace}"
        )));
    }
    Ok(())
}

fn validate_zlib_header(cmf: u8, flg: u8) -> Result<(), CreativeError> {
    let cm = cmf & 0x0F;
    let cinfo = cmf >> 4;
    if cm != 8 || cinfo > 7 {
        return Err(CreativeError::InvalidPng(format!(
            "unsupported zlib compression header: CM={cm}, CINFO={cinfo}"
        )));
    }
    let fcheck = (u16::from(cmf) << 8) | u16::from(flg);
    if !fcheck.is_multiple_of(31) {
        return Err(CreativeError::InvalidPng(
            "invalid zlib header FCHECK checksum".to_string(),
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(CreativeError::InvalidPng(
            "unsupported zlib preset dictionary (FDICT=1)".to_string(),
        ));
    }
    Ok(())
}

fn inflate_zlib_stored(zlib: &[u8], expected_raw_len: usize) -> Result<Vec<u8>, CreativeError> {
    if zlib.len() < ZLIB_HEADER_LEN + STORED_BLOCK_HEADER_LEN + ZLIB_TRAILER_LEN {
        return Err(CreativeError::InvalidPng(
            "zlib stream is truncated".to_string(),
        ));
    }
    validate_zlib_header(zlib[0], zlib[1])?;

    let payload_end = zlib.len() - ZLIB_TRAILER_LEN;
    let payload = &zlib[ZLIB_HEADER_LEN..payload_end];
    let expected_adler = u32::from_be_bytes([
        zlib[payload_end],
        zlib[payload_end + 1],
        zlib[payload_end + 2],
        zlib[payload_end + 3],
    ]);

    let out = inflate_stored_blocks(payload, expected_raw_len)?;
    let actual_adler = adler32_rfc1950(&out);
    if actual_adler != expected_adler {
        return Err(CreativeError::InvalidPng(format!(
            "Adler-32 mismatch: expected 0x{expected_adler:08X}, computed 0x{actual_adler:08X}"
        )));
    }
    Ok(out)
}

fn inflate_stored_blocks(
    payload: &[u8],
    expected_raw_len: usize,
) -> Result<Vec<u8>, CreativeError> {
    let mut out = Vec::with_capacity(expected_raw_len);
    let mut pos = 0usize;
    let mut saw_final = false;

    while pos < payload.len() {
        let header_end = pos.checked_add(STORED_BLOCK_HEADER_LEN).ok_or_else(|| {
            CreativeError::InvalidPng("deflate block offset overflow".to_string())
        })?;
        if header_end > payload.len() {
            return Err(CreativeError::InvalidPng(
                "truncated RFC 1951 stored block header".to_string(),
            ));
        }

        let bhdr = payload[pos];
        let bfinal = (bhdr & 0x01) != 0;
        let btype = (bhdr >> 1) & 0x03;
        if btype != 0 {
            return Err(CreativeError::InvalidPng(format!(
                "unsupported RFC 1951 block type {btype} (expected 0 stored)"
            )));
        }

        let len = u16::from_le_bytes([payload[pos + 1], payload[pos + 2]]);
        let nlen = u16::from_le_bytes([payload[pos + 3], payload[pos + 4]]);
        if len != !nlen {
            return Err(CreativeError::InvalidPng(format!(
                "RFC 1951 stored block LEN/NLEN mismatch: len=0x{len:04X}, nlen=0x{nlen:04X}"
            )));
        }

        let data_end = header_end.checked_add(usize::from(len)).ok_or_else(|| {
            CreativeError::InvalidPng("deflate block length overflow".to_string())
        })?;
        if data_end > payload.len() {
            return Err(CreativeError::InvalidPng(
                "truncated RFC 1951 stored block payload".to_string(),
            ));
        }
        let next_out_len = out.len().checked_add(usize::from(len)).ok_or_else(|| {
            CreativeError::InvalidPng("inflated buffer size overflow".to_string())
        })?;
        if next_out_len > expected_raw_len {
            return Err(CreativeError::InvalidPng(format!(
                "inflated stream exceeds expected size ({next_out_len} > {expected_raw_len} bytes)"
            )));
        }

        out.extend_from_slice(&payload[header_end..data_end]);
        pos = data_end;
        if bfinal {
            saw_final = true;
            break;
        }
    }

    if !saw_final {
        return Err(CreativeError::InvalidPng(
            "zlib stream missing final deflate block (BFINAL=1)".to_string(),
        ));
    }
    if pos != payload.len() {
        return Err(CreativeError::InvalidPng(
            "trailing bytes after final deflate block".to_string(),
        ));
    }
    if out.len() != expected_raw_len {
        return Err(CreativeError::InvalidPng(format!(
            "inflated length {} does not match expected {expected_raw_len}",
            out.len()
        )));
    }
    Ok(out)
}

fn reconstruct_rgba8_scanlines(ihdr: IhdrInfo, raw: &[u8]) -> Result<RgbaImage, CreativeError> {
    let row_stride = ihdr.row_stride()?;
    let scanline_len = row_stride + 1;
    let total_pixels = row_stride
        .checked_mul(ihdr.height as usize)
        .ok_or_else(|| CreativeError::InvalidPng("pixel buffer size overflow".to_string()))?;
    let mut pixels = vec![0u8; total_pixels];

    for row in 0..(ihdr.height as usize) {
        let raw_start = row * scanline_len;
        let filter = raw[raw_start];
        let filtered = &raw[raw_start + 1..raw_start + scanline_len];
        let dst_start = row * row_stride;
        let (prev_all, curr_all) = pixels.split_at_mut(dst_start);
        let prev_row = if row == 0 {
            &[]
        } else {
            &prev_all[dst_start - row_stride..dst_start]
        };
        let curr_row = &mut curr_all[..row_stride];
        unfilter_scanline(filter, row, filtered, prev_row, curr_row)?;
    }

    Ok(RgbaImage {
        width: ihdr.width,
        height: ihdr.height,
        pixels,
    })
}

fn unfilter_scanline(
    filter: u8,
    row: usize,
    filtered: &[u8],
    prev_row: &[u8],
    curr_row: &mut [u8],
) -> Result<(), CreativeError> {
    for (i, &x) in filtered.iter().enumerate() {
        let a = if i >= RGBA8_BYTES_PER_PIXEL {
            curr_row[i - RGBA8_BYTES_PER_PIXEL]
        } else {
            0
        };
        let b = prev_row.get(i).copied().unwrap_or(0);
        let c = if i >= RGBA8_BYTES_PER_PIXEL {
            prev_row
                .get(i - RGBA8_BYTES_PER_PIXEL)
                .copied()
                .unwrap_or(0)
        } else {
            0
        };
        curr_row[i] = match filter {
            0 => x,
            1 => x.wrapping_add(a),
            2 => x.wrapping_add(b),
            3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
            4 => x.wrapping_add(paeth_predictor(a, b, c)),
            _ => {
                return Err(CreativeError::InvalidPng(format!(
                    "unknown PNG filter type {filter} on row {row}"
                )));
            }
        };
    }
    Ok(())
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ia = i32::from(a);
    let ib = i32::from(b);
    let ic = i32::from(c);
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raster_export::{append_png_chunk, encode_png_rgba8, encode_zlib_stored};

    fn build_ihdr(width: u32, height: u32, bit_depth: u8, color_type: u8) -> [u8; 13] {
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&height.to_be_bytes());
        ihdr[8] = bit_depth;
        ihdr[9] = color_type;
        ihdr
    }

    fn build_filtered_png(
        width: u32,
        height: u32,
        raw_scanlines: &[u8],
    ) -> Result<Vec<u8>, CreativeError> {
        let ihdr = build_ihdr(width, height, 8, 6);
        let zlib = encode_zlib_stored(raw_scanlines);
        let mut out = Vec::new();
        out.extend_from_slice(&PNG_SIGNATURE);
        append_png_chunk(&mut out, *b"IHDR", &ihdr)?;
        append_png_chunk(&mut out, *b"IDAT", &zlib)?;
        append_png_chunk(&mut out, *b"IEND", &[])?;
        Ok(out)
    }

    fn encode_scanline_filter(filter: u8, curr: &[u8], prev: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + curr.len());
        out.push(filter);
        for (i, &x) in curr.iter().enumerate() {
            let a = if i >= RGBA8_BYTES_PER_PIXEL {
                curr[i - RGBA8_BYTES_PER_PIXEL]
            } else {
                0
            };
            let b = prev.get(i).copied().unwrap_or(0);
            let c = if i >= RGBA8_BYTES_PER_PIXEL {
                prev.get(i - RGBA8_BYTES_PER_PIXEL).copied().unwrap_or(0)
            } else {
                0
            };
            let encoded = match filter {
                0 => x,
                1 => x.wrapping_sub(a),
                2 => x.wrapping_sub(b),
                3 => x.wrapping_sub(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => x.wrapping_sub(paeth_predictor(a, b, c)),
                _ => x,
            };
            out.push(encoded);
        }
        out
    }

    #[test]
    fn roundtrip_small_and_multiblock_rgba8() -> Result<(), CreativeError> {
        let mut small = RgbaImage::new_solid(5, 4, [10, 20, 30, 255])?;
        small.set_pixel_clamped(0, 0, [255, 0, 128, 64]);
        small.set_pixel_clamped(4, 3, [1, 2, 3, 4]);
        let small_png = encode_png_rgba8(&small)?;
        assert_eq!(decode_png_rgba8(&small_png)?, small);

        // 160x160 RGBA8 => 160 * (160*4 + 1) = 102,560 bytes (> 65,535 stored deflate max).
        let mut large = RgbaImage::new_solid(160, 160, [0, 0, 0, 255])?;
        for y in 0..160u32 {
            for x in 0..160u32 {
                large.set_pixel_clamped(
                    x as i32,
                    y as i32,
                    [
                        (x.wrapping_mul(3) & 0xFF) as u8,
                        (y.wrapping_mul(5) & 0xFF) as u8,
                        ((x ^ y) & 0xFF) as u8,
                        ((x + y) & 0xFF) as u8,
                    ],
                );
            }
        }
        let large_png = encode_png_rgba8(&large)?;
        assert_eq!(decode_png_rgba8(&large_png)?, large);
        Ok(())
    }

    #[test]
    fn decodes_all_five_png_scanline_filters_exact() -> Result<(), CreativeError> {
        let width = 4u32;
        let height = 5u32;
        let stride = (width as usize) * RGBA8_BYTES_PER_PIXEL;
        let mut pixels = Vec::with_capacity(stride * (height as usize));
        for y in 0..(height as usize) {
            for x in 0..(width as usize) {
                pixels.push(((y * 41 + x * 17 + 13) & 0xFF) as u8);
                pixels.push(((y * 23 + x * 59 + 7) & 0xFF) as u8);
                pixels.push(((y * 71 + x * 11 + 200) & 0xFF) as u8);
                pixels.push(((y * 19 + x * 31 + 128) & 0xFF) as u8);
            }
        }

        let mut raw_scanlines = Vec::new();
        for row in 0..(height as usize) {
            let curr = &pixels[row * stride..(row + 1) * stride];
            let prev = if row == 0 {
                &[]
            } else {
                &pixels[(row - 1) * stride..row * stride]
            };
            raw_scanlines.extend_from_slice(&encode_scanline_filter(row as u8, curr, prev));
        }

        let png = build_filtered_png(width, height, &raw_scanlines)?;
        let decoded = decode_png_rgba8(&png)?;
        assert_eq!(
            decoded,
            RgbaImage {
                width,
                height,
                pixels,
            }
        );
        Ok(())
    }

    #[test]
    fn decodes_split_idat_chunks_with_ancillary_chunk() -> Result<(), CreativeError> {
        let img = RgbaImage::new_solid(6, 6, [12, 34, 56, 200])?;
        let row_stride = 6 * 4;
        let mut raw = Vec::with_capacity((row_stride + 1) * 6);
        for row in 0..6 {
            raw.push(0);
            raw.extend_from_slice(&img.pixels[row * row_stride..(row + 1) * row_stride]);
        }
        let zlib = encode_zlib_stored(&raw);
        let mid = zlib.len() / 2;

        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        append_png_chunk(&mut png, *b"IHDR", &build_ihdr(6, 6, 8, 6))?;
        append_png_chunk(&mut png, *b"tEXt", b"Software\0interlinked")?;
        append_png_chunk(&mut png, *b"IDAT", &zlib[..mid])?;
        append_png_chunk(&mut png, *b"IDAT", &zlib[mid..])?;
        append_png_chunk(&mut png, *b"IEND", &[])?;

        assert_eq!(decode_png_rgba8(&png)?, img);
        Ok(())
    }

    #[test]
    fn rejects_hostile_signature_crc_and_missing_iend() -> Result<(), CreativeError> {
        let valid = encode_png_rgba8(&RgbaImage::new_solid(2, 2, [9, 8, 7, 255])?)?;

        let mut bad_sig = valid.clone();
        bad_sig[0] ^= 0xFF;
        assert!(matches!(
            decode_png_rgba8(&bad_sig),
            Err(CreativeError::InvalidPng(_))
        ));

        let mut bad_crc = valid.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0x01;
        assert!(matches!(
            decode_png_rgba8(&bad_crc),
            Err(CreativeError::InvalidPng(_))
        ));

        // Drop the 12-byte IEND chunk.
        let missing_iend = &valid[..valid.len() - 12];
        assert!(matches!(
            decode_png_rgba8(missing_iend),
            Err(CreativeError::InvalidPng(_))
        ));

        // Truncated IDAT chunk.
        let truncated = &valid[..valid.len() - 18];
        assert!(matches!(
            decode_png_rgba8(truncated),
            Err(CreativeError::InvalidPng(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_bad_ihdr_adler_nlen_and_unknown_filter() -> Result<(), CreativeError> {
        // Oversized dimensions.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&PNG_SIGNATURE);
        append_png_chunk(
            &mut oversized,
            *b"IHDR",
            &build_ihdr(MAX_RASTER_DIM + 1, 1, 8, 6),
        )?;
        append_png_chunk(&mut oversized, *b"IDAT", &encode_zlib_stored(&[]))?;
        append_png_chunk(&mut oversized, *b"IEND", &[])?;
        assert!(matches!(
            decode_png_rgba8(&oversized),
            Err(CreativeError::InvalidPng(_))
        ));

        // Unsupported color type (RGB = 2 instead of RGBA = 6).
        let mut bad_color = Vec::new();
        bad_color.extend_from_slice(&PNG_SIGNATURE);
        append_png_chunk(&mut bad_color, *b"IHDR", &build_ihdr(1, 1, 8, 2))?;
        append_png_chunk(&mut bad_color, *b"IDAT", &encode_zlib_stored(&[0, 0, 0, 0]))?;
        append_png_chunk(&mut bad_color, *b"IEND", &[])?;
        assert!(matches!(
            decode_png_rgba8(&bad_color),
            Err(CreativeError::InvalidPng(_))
        ));

        // Corrupted Adler-32 trailer.
        let mut bad_adler_zlib = encode_zlib_stored(&[0, 1, 2, 3, 255]);
        if let Some(last) = bad_adler_zlib.last_mut() {
            *last ^= 0x5A;
        }
        let mut bad_adler_png = Vec::new();
        bad_adler_png.extend_from_slice(&PNG_SIGNATURE);
        append_png_chunk(&mut bad_adler_png, *b"IHDR", &build_ihdr(1, 1, 8, 6))?;
        append_png_chunk(&mut bad_adler_png, *b"IDAT", &bad_adler_zlib)?;
        append_png_chunk(&mut bad_adler_png, *b"IEND", &[])?;
        assert!(matches!(
            decode_png_rgba8(&bad_adler_png),
            Err(CreativeError::InvalidPng(_))
        ));

        // Bad NLEN inside stored deflate block.
        let mut bad_nlen_zlib = encode_zlib_stored(&[0, 1, 2, 3, 255]);
        bad_nlen_zlib[5] ^= 0x01;
        let mut bad_nlen_png = Vec::new();
        bad_nlen_png.extend_from_slice(&PNG_SIGNATURE);
        append_png_chunk(&mut bad_nlen_png, *b"IHDR", &build_ihdr(1, 1, 8, 6))?;
        append_png_chunk(&mut bad_nlen_png, *b"IDAT", &bad_nlen_zlib)?;
        append_png_chunk(&mut bad_nlen_png, *b"IEND", &[])?;
        assert!(matches!(
            decode_png_rgba8(&bad_nlen_png),
            Err(CreativeError::InvalidPng(_))
        ));

        // Unknown scanline filter type (5).
        let bad_filter = build_filtered_png(1, 1, &[5, 10, 20, 30, 255])?;
        assert!(matches!(
            decode_png_rgba8(&bad_filter),
            Err(CreativeError::InvalidPng(_))
        ));
        Ok(())
    }
}
