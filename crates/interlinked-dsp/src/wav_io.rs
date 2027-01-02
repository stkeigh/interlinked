//! Pure-Rust RIFF WAVE (`PCM16` and `IEEE_FLOAT` 32-bit) encoder and fail-closed decoder.
//!
//! Operates strictly on byte slices (`Sans-I/O`) with checked arithmetic so hostile headers
//! and chunk lengths cannot panic or overflow on 32-bit (`wasm32-wasip1`) or 64-bit targets.

use crate::DspError;

/// Maximum number of frames permitted when encoding or decoding a WAV buffer.
pub const MAX_WAV_FRAMES: usize = 480_000;
/// Maximum number of interleaved channels permitted when encoding or decoding a WAV buffer.
pub const MAX_WAV_CHANNELS: u16 = 8;

/// RIFF WAVE audio format tag for integer linear PCM.
const WAVE_FORMAT_PCM: u16 = 1;
/// RIFF WAVE audio format tag for IEEE 754 floating-point PCM.
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
/// Byte length of the top-level `RIFF` + size + `WAVE` envelope header.
const RIFF_HEADER_BYTES: usize = 12;
/// Byte length of each chunk's ID + size header.
const CHUNK_HEADER_BYTES: usize = 8;
/// Byte length of the canonical PCM / IEEE float `fmt ` chunk payload.
const FMT_CHUNK_MIN_BYTES: usize = 16;

/// Supported RIFF WAVE sample encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WavFormat {
    /// 16-bit signed little-endian integer PCM (format tag `1`).
    Pcm16,
    /// 32-bit IEEE 754 little-endian floating-point PCM (format tag `3`).
    Float32,
}

impl WavFormat {
    const fn audio_format_tag(self) -> u16 {
        match self {
            Self::Pcm16 => WAVE_FORMAT_PCM,
            Self::Float32 => WAVE_FORMAT_IEEE_FLOAT,
        }
    }

    const fn bits_per_sample(self) -> u16 {
        match self {
            Self::Pcm16 => 16,
            Self::Float32 => 32,
        }
    }

    const fn bytes_per_sample(self) -> usize {
        match self {
            Self::Pcm16 => 2,
            Self::Float32 => 4,
        }
    }
}

/// Decoded or to-be-encoded interleaved floating-point WAV audio buffer.
#[derive(Debug, Clone, PartialEq)]
pub struct WavBuffer {
    /// Sample format recorded in (or decoded from) the WAV header.
    pub format: WavFormat,
    /// Sample rate in frames per second (Hz).
    pub sample_rate: u32,
    /// Number of interleaved channels (`1..=MAX_WAV_CHANNELS`).
    pub channels: u16,
    /// Interleaved normalized samples (`[-1.0, 1.0]` for PCM16).
    pub samples: Vec<f32>,
}

#[derive(Debug, Clone, Copy)]
struct WavFormatInfo {
    format: WavFormat,
    sample_rate: u32,
    channels: u16,
}

/// Encodes `buf` as a canonical RIFF WAVE 16-bit signed PCM byte vector.
///
/// Samples are clamped to `[-1.0, 1.0]` after rejecting any non-finite value.
pub fn encode_wav_pcm16(buf: &WavBuffer) -> Result<Vec<u8>, DspError> {
    let _frames = validate_wav_buffer(buf)?;
    let data_len = compute_data_len(buf.samples.len(), WavFormat::Pcm16)?;
    let mut out = begin_wav_output(WavFormat::Pcm16, buf.sample_rate, buf.channels, data_len)?;
    for &sample in &buf.samples {
        out.extend_from_slice(&f32_to_pcm16(sample).to_le_bytes());
    }
    Ok(out)
}

/// Encodes `buf` as a canonical RIFF WAVE 32-bit IEEE float byte vector.
///
/// Rejects any non-finite sample value before writing bytes.
pub fn encode_wav_f32(buf: &WavBuffer) -> Result<Vec<u8>, DspError> {
    let _frames = validate_wav_buffer(buf)?;
    let data_len = compute_data_len(buf.samples.len(), WavFormat::Float32)?;
    let mut out = begin_wav_output(WavFormat::Float32, buf.sample_rate, buf.channels, data_len)?;
    for &sample in &buf.samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    Ok(out)
}

/// Decodes a RIFF WAVE (`PCM16` or `IEEE_FLOAT` 32-bit) byte slice with fail-closed validation.
///
/// Unknown chunks inside the RIFF envelope are skipped safely with bounds checking and
/// even-byte pad handling.
pub fn decode_wav_bytes(bytes: &[u8]) -> Result<WavBuffer, DspError> {
    validate_riff_envelope(bytes)?;
    let (info, data) = scan_wav_chunks(bytes)?;
    let samples = decode_wav_samples(info, data)?;
    Ok(WavBuffer {
        format: info.format,
        sample_rate: info.sample_rate,
        channels: info.channels,
        samples,
    })
}

fn validate_wav_buffer(buf: &WavBuffer) -> Result<usize, DspError> {
    if buf.sample_rate == 0 {
        return Err(DspError::InvalidSampleRate(0.0));
    }
    if buf.channels == 0 || buf.channels > MAX_WAV_CHANNELS {
        return Err(DspError::InvalidChannelCount(buf.channels));
    }
    let ch = usize::from(buf.channels);
    if !buf.samples.len().is_multiple_of(ch) {
        return Err(DspError::UnalignedSampleBuffer {
            samples: buf.samples.len(),
            channels: buf.channels,
        });
    }
    let frames = buf.samples.len() / ch;
    if frames > MAX_WAV_FRAMES {
        return Err(DspError::FrameLimitExceeded(frames));
    }
    if buf.samples.iter().any(|s| !s.is_finite()) {
        return Err(DspError::NonFiniteAudioValue("wav sample"));
    }
    Ok(frames)
}

fn compute_data_len(sample_count: usize, format: WavFormat) -> Result<u32, DspError> {
    let bytes = sample_count
        .checked_mul(format.bytes_per_sample())
        .ok_or(DspError::InvalidWavHeader("data chunk size overflow"))?;
    u32::try_from(bytes).map_err(|_| DspError::InvalidWavHeader("data chunk exceeds u32 max"))
}

fn begin_wav_output(
    format: WavFormat,
    sample_rate: u32,
    channels: u16,
    data_size: u32,
) -> Result<Vec<u8>, DspError> {
    let bytes_per_sample = u32::try_from(format.bytes_per_sample())
        .map_err(|_| DspError::InvalidWavHeader("invalid sample width"))?;
    let block_align = channels
        .checked_mul(
            u16::try_from(bytes_per_sample)
                .map_err(|_| DspError::InvalidWavHeader("invalid sample width"))?,
        )
        .ok_or(DspError::InvalidWavHeader("block align overflow"))?;
    let byte_rate = sample_rate
        .checked_mul(u32::from(block_align))
        .ok_or(DspError::InvalidWavHeader("byte rate overflow"))?;
    let riff_size = data_size
        .checked_add(36)
        .ok_or(DspError::InvalidWavHeader("RIFF size overflow"))?;
    let total_bytes = usize::try_from(riff_size)
        .ok()
        .and_then(|s| s.checked_add(CHUNK_HEADER_BYTES))
        .ok_or(DspError::InvalidWavHeader("total WAV size overflow"))?;

    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&format.audio_format_tag().to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&format.bits_per_sample().to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_size.to_le_bytes());
    Ok(out)
}

#[inline]
fn f32_to_pcm16(sample: f32) -> i16 {
    let clamped = sample.clamp(-1.0, 1.0);
    if clamped < 0.0 {
        (clamped * 32_768.0).round().clamp(-32_768.0, 32_767.0) as i16
    } else {
        (clamped * 32_767.0).round().clamp(-32_768.0, 32_767.0) as i16
    }
}

#[inline]
fn pcm16_to_f32(sample: i16) -> f32 {
    if sample < 0 {
        f32::from(sample) / 32_768.0
    } else {
        f32::from(sample) / 32_767.0
    }
}

fn validate_riff_envelope(bytes: &[u8]) -> Result<(), DspError> {
    if bytes.len() < RIFF_HEADER_BYTES {
        return Err(DspError::InvalidWavHeader("truncated RIFF header"));
    }
    if bytes.get(0..4) != Some(b"RIFF".as_slice()) {
        return Err(DspError::InvalidWavHeader("missing RIFF magic"));
    }
    if bytes.get(8..12) != Some(b"WAVE".as_slice()) {
        return Err(DspError::InvalidWavHeader("missing WAVE tag"));
    }
    let riff_size = read_u32_le(bytes, 4)?;
    if riff_size < 4 {
        return Err(DspError::InvalidWavHeader(
            "RIFF size smaller than WAVE tag",
        ));
    }
    let declared_total = usize::try_from(riff_size)
        .ok()
        .and_then(|s| s.checked_add(CHUNK_HEADER_BYTES))
        .ok_or(DspError::InvalidWavHeader("RIFF size overflow"))?;
    if declared_total > bytes.len() {
        return Err(DspError::InvalidWavHeader("truncated RIFF payload"));
    }
    if declared_total < bytes.len() {
        return Err(DspError::InvalidWavHeader(
            "trailing bytes after RIFF payload",
        ));
    }
    Ok(())
}

fn scan_wav_chunks(bytes: &[u8]) -> Result<(WavFormatInfo, &[u8]), DspError> {
    let mut offset = RIFF_HEADER_BYTES;
    let mut fmt_info: Option<WavFormatInfo> = None;
    let mut data_slice: Option<&[u8]> = None;

    while offset < bytes.len() {
        let (chunk_id, payload, next_offset) = read_chunk(bytes, offset)?;
        match chunk_id {
            b"fmt " => {
                if fmt_info.is_some() {
                    return Err(DspError::InvalidWavHeader("duplicate fmt chunk"));
                }
                fmt_info = Some(parse_fmt_chunk(payload)?);
            }
            b"data" => {
                if data_slice.is_some() {
                    return Err(DspError::InvalidWavHeader("duplicate data chunk"));
                }
                data_slice = Some(payload);
            }
            _ => {}
        }
        offset = next_offset;
    }

    let info = fmt_info.ok_or(DspError::InvalidWavHeader("missing fmt chunk"))?;
    let data = data_slice.ok_or(DspError::InvalidWavHeader("missing data chunk"))?;
    Ok((info, data))
}

fn read_chunk(bytes: &[u8], offset: usize) -> Result<(&[u8], &[u8], usize), DspError> {
    let payload_start = offset
        .checked_add(CHUNK_HEADER_BYTES)
        .ok_or(DspError::InvalidWavHeader("chunk offset overflow"))?;
    if payload_start > bytes.len() {
        return Err(DspError::InvalidWavHeader("truncated chunk header"));
    }
    let chunk_id = bytes
        .get(offset..offset + 4)
        .ok_or(DspError::InvalidWavHeader("truncated chunk id"))?;
    let chunk_size_u32 = read_u32_le(bytes, offset + 4)?;
    let chunk_size = usize::try_from(chunk_size_u32)
        .map_err(|_| DspError::InvalidWavHeader("chunk too large"))?;
    let payload_end = payload_start
        .checked_add(chunk_size)
        .ok_or(DspError::InvalidWavHeader("chunk payload overflow"))?;
    if payload_end > bytes.len() {
        return Err(DspError::InvalidWavHeader("truncated chunk payload"));
    }
    let next_offset = payload_end
        .checked_add(chunk_size & 1)
        .ok_or(DspError::InvalidWavHeader("chunk pad overflow"))?;
    if next_offset > bytes.len() {
        return Err(DspError::InvalidWavHeader("missing chunk pad byte"));
    }
    let payload = bytes
        .get(payload_start..payload_end)
        .ok_or(DspError::InvalidWavHeader("truncated chunk payload"))?;
    Ok((chunk_id, payload, next_offset))
}

fn parse_fmt_chunk(payload: &[u8]) -> Result<WavFormatInfo, DspError> {
    if payload.len() < FMT_CHUNK_MIN_BYTES {
        return Err(DspError::InvalidWavHeader(
            "fmt chunk shorter than 16 bytes",
        ));
    }
    let audio_format = read_u16_le(payload, 0)?;
    let channels = read_u16_le(payload, 2)?;
    let sample_rate = read_u32_le(payload, 4)?;
    let byte_rate = read_u32_le(payload, 8)?;
    let block_align = read_u16_le(payload, 12)?;
    let bits_per_sample = read_u16_le(payload, 14)?;

    validate_fmt_extension(payload)?;
    validate_fmt_geometry(
        audio_format,
        bits_per_sample,
        channels,
        sample_rate,
        byte_rate,
        block_align,
    )
}

fn validate_fmt_extension(payload: &[u8]) -> Result<(), DspError> {
    if payload.len() == FMT_CHUNK_MIN_BYTES {
        return Ok(());
    }
    if payload.len() < FMT_CHUNK_MIN_BYTES + 2 {
        return Err(DspError::InvalidWavHeader("truncated fmt extension size"));
    }
    let cb_size = usize::from(read_u16_le(payload, FMT_CHUNK_MIN_BYTES)?);
    let required = FMT_CHUNK_MIN_BYTES
        .checked_add(2)
        .and_then(|n| n.checked_add(cb_size))
        .ok_or(DspError::InvalidWavHeader("fmt extension overflow"))?;
    if required > payload.len() {
        return Err(DspError::InvalidWavHeader("truncated fmt extension body"));
    }
    Ok(())
}

fn validate_fmt_geometry(
    audio_format: u16,
    bits_per_sample: u16,
    channels: u16,
    sample_rate: u32,
    byte_rate: u32,
    block_align: u16,
) -> Result<WavFormatInfo, DspError> {
    let format = match (audio_format, bits_per_sample) {
        (WAVE_FORMAT_PCM, 16) => WavFormat::Pcm16,
        (WAVE_FORMAT_IEEE_FLOAT, 32) => WavFormat::Float32,
        _ => {
            return Err(DspError::UnsupportedWavFormat {
                audio_format,
                bits_per_sample,
            });
        }
    };
    if sample_rate == 0 {
        return Err(DspError::InvalidSampleRate(0.0));
    }
    if channels == 0 || channels > MAX_WAV_CHANNELS {
        return Err(DspError::InvalidChannelCount(channels));
    }
    let expected_align = channels
        .checked_mul(bits_per_sample / 8)
        .ok_or(DspError::InvalidWavHeader("block align overflow"))?;
    if block_align != expected_align {
        return Err(DspError::InvalidWavHeader("block align mismatch"));
    }
    let expected_byte_rate = sample_rate
        .checked_mul(u32::from(expected_align))
        .ok_or(DspError::InvalidWavHeader("byte rate overflow"))?;
    if byte_rate != expected_byte_rate {
        return Err(DspError::InvalidWavHeader("byte rate mismatch"));
    }
    Ok(WavFormatInfo {
        format,
        sample_rate,
        channels,
    })
}

fn decode_wav_samples(info: WavFormatInfo, data: &[u8]) -> Result<Vec<f32>, DspError> {
    let bytes_per_sample = info.format.bytes_per_sample();
    let frame_bytes = usize::from(info.channels)
        .checked_mul(bytes_per_sample)
        .ok_or(DspError::InvalidWavHeader("frame byte size overflow"))?;
    if frame_bytes == 0 || !data.len().is_multiple_of(frame_bytes) {
        return Err(DspError::InvalidWavHeader(
            "data chunk size is not aligned to frame size",
        ));
    }
    let frames = data.len() / frame_bytes;
    if frames > MAX_WAV_FRAMES {
        return Err(DspError::FrameLimitExceeded(frames));
    }
    match info.format {
        WavFormat::Pcm16 => Ok(decode_pcm16_samples(data)),
        WavFormat::Float32 => decode_f32_samples(data),
    }
}

fn decode_pcm16_samples(data: &[u8]) -> Vec<f32> {
    let mut out = Vec::with_capacity(data.len() / 2);
    for &arr in data.as_chunks::<2>().0 {
        out.push(pcm16_to_f32(i16::from_le_bytes(arr)));
    }
    out
}

fn decode_f32_samples(data: &[u8]) -> Result<Vec<f32>, DspError> {
    let mut out = Vec::with_capacity(data.len() / 4);
    for &arr in data.as_chunks::<4>().0 {
        let sample = f32::from_le_bytes(arr);
        if !sample.is_finite() {
            return Err(DspError::NonFiniteAudioValue("wav float32 sample"));
        }
        out.push(sample);
    }
    Ok(out)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, DspError> {
    let end = offset
        .checked_add(2)
        .ok_or(DspError::InvalidWavHeader("u16 offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(DspError::InvalidWavHeader("truncated u16 field"))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| DspError::InvalidWavHeader("truncated u16 field"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, DspError> {
    let end = offset
        .checked_add(4)
        .ok_or(DspError::InvalidWavHeader("u32 offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(DspError::InvalidWavHeader("truncated u32 field"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| DspError::InvalidWavHeader("truncated u32 field"))?;
    Ok(u32::from_le_bytes(arr))
}
