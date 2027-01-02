//! Deterministic multi-track stereo audio mixer with rational soft limiting and BS.1770 telemetry.

use std::f64::consts::FRAC_PI_4;

use crate::{DspError, LoudnessMeter};

/// Knee threshold above which [`soft_limit_sample`] applies rational asymptotic compression.
const SOFT_LIMIT_THRESHOLD: f32 = 0.8;
/// Available headroom between [`SOFT_LIMIT_THRESHOLD`] and full scale (`1.0`).
const SOFT_LIMIT_HEADROOM: f32 = 1.0 - SOFT_LIMIT_THRESHOLD;

/// A single mono track input for [`mix_tracks_stereo`].
#[derive(Debug, Clone, PartialEq)]
pub struct MixTrack {
    /// Human-readable track identifier.
    pub name: String,
    /// Mono floating-point PCM sample buffer.
    pub samples: Vec<f32>,
    /// Linear amplitude gain multiplier (must be finite; negative values invert phase).
    pub gain: f32,
    /// Stereo pan position in `[-1.0, 1.0]` (`-1.0` hard left, `0.0` center, `1.0` hard right).
    ///
    /// Uses constant-power panning: `angle = (pan + 1.0) * (PI / 4.0)`,
    /// `left_gain = gain * cos(angle)`, `right_gain = gain * sin(angle)`.
    pub pan: f32,
}

/// Output buffer and metering telemetry produced by [`mix_tracks_stereo`].
#[derive(Debug, Clone, PartialEq)]
pub struct MixReport {
    /// Total number of stereo frames in [`Self::interleaved_stereo`].
    pub frame_count: usize,
    /// Output sample rate in Hz.
    pub sample_rate: u32,
    /// Maximum absolute sample amplitude across both output channels after soft limiting.
    pub peak_abs: f32,
    /// Root-mean-square amplitude across all interleaved output samples.
    pub rms: f32,
    /// Number of individual channel samples attenuated by [`soft_limit_sample`].
    pub clipped_samples_softened: usize,
    /// Momentary ITU-R BS.1770 loudness in LUFS at the end of the mix (`-inf` for silence).
    pub loudness_lufs: f32,
    /// Interleaved stereo samples `[L0, R0, L1, R1, ...]`.
    pub interleaved_stereo: Vec<f32>,
}

/// Applies a C1-continuous rational `tanh`-style soft limiter bounded to `[-1.0, 1.0]`.
///
/// Signals within `[-0.8, 0.8]` pass through untouched and return `false`. Above the knee,
/// `threshold + headroom * (excess / (excess + headroom))` smoothly approaches `1.0` and
/// returns `true`. Non-finite inputs are clamped safely to `[-1.0, 1.0]` (NaN maps to `0.0`)
/// and return `true`.
#[inline]
#[must_use]
pub fn soft_limit_sample(x: f32) -> (f32, bool) {
    if !x.is_finite() {
        let clamped = if x.is_nan() { 0.0 } else { x.signum() };
        return (clamped, true);
    }
    let abs_x = x.abs();
    if abs_x <= SOFT_LIMIT_THRESHOLD {
        return (x, false);
    }
    let excess = abs_x - SOFT_LIMIT_THRESHOLD;
    let shaped =
        SOFT_LIMIT_THRESHOLD + SOFT_LIMIT_HEADROOM * (excess / (excess + SOFT_LIMIT_HEADROOM));
    let bounded = shaped.clamp(0.0, 1.0).copysign(x);
    (bounded, true)
}

/// Mixes `tracks` into a stereo interleaved buffer with constant-power panning, soft limiting,
/// peak/RMS analysis, and BS.1770 momentary loudness metering.
///
/// `sample_rate` must be greater than `4_000` Hz (the minimum required by [`LoudnessMeter`]).
pub fn mix_tracks_stereo(tracks: &[MixTrack], sample_rate: u32) -> Result<MixReport, DspError> {
    if sample_rate == 0 {
        return Err(DspError::InvalidSampleRate(0.0));
    }
    let mut meter = LoudnessMeter::new(sample_rate as f32)?;
    let gains = validate_tracks(tracks)?;
    let frame_count = tracks.iter().map(|t| t.samples.len()).max().unwrap_or(0);

    let mut interleaved = vec![0.0_f32; frame_count * 2];
    accumulate_tracks(tracks, &gains, &mut interleaved);
    let (peak_abs, rms, clipped_samples_softened) =
        finalize_and_meter(&mut interleaved, &mut meter);

    Ok(MixReport {
        frame_count,
        sample_rate,
        peak_abs,
        rms,
        clipped_samples_softened,
        loudness_lufs: meter.momentary_lufs(),
        interleaved_stereo: interleaved,
    })
}

fn validate_tracks(tracks: &[MixTrack]) -> Result<Vec<(f32, f32)>, DspError> {
    let mut gains = Vec::with_capacity(tracks.len());
    for track in tracks {
        if !track.gain.is_finite() {
            return Err(DspError::NonFiniteAudioValue("track gain"));
        }
        if !track.pan.is_finite() {
            return Err(DspError::NonFiniteAudioValue("track pan"));
        }
        if !(-1.0..=1.0).contains(&track.pan) {
            return Err(DspError::InvalidPan(track.pan));
        }
        if track.samples.iter().any(|s| !s.is_finite()) {
            return Err(DspError::NonFiniteAudioValue("track sample"));
        }
        gains.push(constant_power_gains(track.gain, track.pan));
    }
    Ok(gains)
}

#[inline]
fn constant_power_gains(gain: f32, pan: f32) -> (f32, f32) {
    if pan <= -1.0 {
        return (gain, 0.0);
    }
    if pan >= 1.0 {
        return (0.0, gain);
    }
    let angle = (f64::from(pan) + 1.0) * FRAC_PI_4;
    let (sin_a, cos_a) = angle.sin_cos();
    (gain * (cos_a as f32), gain * (sin_a as f32))
}

fn accumulate_tracks(tracks: &[MixTrack], gains: &[(f32, f32)], interleaved: &mut [f32]) {
    for (track, &(left_gain, right_gain)) in tracks.iter().zip(gains.iter()) {
        for (frame_idx, &sample) in track.samples.iter().enumerate() {
            let base = frame_idx * 2;
            interleaved[base] += sample * left_gain;
            interleaved[base + 1] += sample * right_gain;
        }
    }
}

fn finalize_and_meter(interleaved: &mut [f32], meter: &mut LoudnessMeter) -> (f32, f32, usize) {
    let mut peak_abs = 0.0_f32;
    let mut sum_sq = 0.0_f64;
    let mut softened = 0usize;

    for pair in interleaved.as_chunks_mut::<2>().0 {
        let (l, l_hit) = soft_limit_sample(pair[0]);
        let (r, r_hit) = soft_limit_sample(pair[1]);
        pair[0] = l;
        pair[1] = r;
        softened += usize::from(l_hit) + usize::from(r_hit);
        peak_abs = peak_abs.max(l.abs()).max(r.abs());
        sum_sq += f64::from(l) * f64::from(l) + f64::from(r) * f64::from(r);
        meter.push_stereo(l, r);
    }

    let rms = if interleaved.is_empty() {
        0.0
    } else {
        (sum_sq / (interleaved.len() as f64)).sqrt() as f32
    };
    (peak_abs, rms, softened)
}
