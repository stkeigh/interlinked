//! Ring-1 Sans-I/O pure-Rust DSP primitives and wait-free audio synchronization for Interlinked.
//!
//! - [`ring`]: FilmCraft `#![forbid(unsafe_code)]` wait-free SPSC `AtomicU32` audio ring.
//! - [`clock`]: Universal rational-tick (`254.016 GHz`) [`PlaybackClock`] with 1-second
//!   stall failover and click-free [`GainRamp`].
//! - [`envelope_eq`]: Click-free [`AdsrEnvelope`] generator and 3-band RBJ [`ThreeBandEq`].
//! - [`synth_filter`]: Zero-dependency [`PolyBlepOsc`], Cytomic [`TptSvf`], RBJ [`Biquad`],
//!   iterative Cooley-Tukey [`fft_radix2_in_place`], and BS.1770 [`LoudnessMeter`].
//! - [`wav_io`]: Pure-Rust RIFF WAVE (`PCM16` and `IEEE_FLOAT` 32-bit) encoder and fail-closed
//!   decoder.
//! - [`mixer`]: Deterministic multi-track stereo mixer with rational soft limiting and BS.1770
//!   telemetry.

#![forbid(unsafe_code)]

pub mod clock;
pub mod envelope_eq;
pub mod mixer;
pub mod ring;
pub mod synth_filter;
pub mod wav_io;

pub use clock::{
    AUDIO_STALL_FAILOVER_MS, ClockSource, DEFAULT_GAIN_RAMP_SAMPLES, GainRamp, PlaybackClock,
};
pub use envelope_eq::{AdsrEnvelope, AdsrParams, AdsrStage, ThreeBandEq, ThreeBandEqParams};
pub use mixer::{MixReport, MixTrack, mix_tracks_stereo, soft_limit_sample};
pub use ring::AudioRing;
pub use synth_filter::{
    Biquad, DspError, LoudnessMeter, PolyBlepOsc, TptSvf, WaveShape, fft_radix2_in_place,
};
pub use wav_io::{
    MAX_WAV_CHANNELS, MAX_WAV_FRAMES, WavBuffer, WavFormat, decode_wav_bytes, encode_wav_f32,
    encode_wav_pcm16,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-dsp"
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;

    use interlinked_model::{TICKS_PER_SECOND, Tick};

    use super::*;

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-dsp");
    }

    #[test]
    fn audio_ring_spsc_wraparound_and_underrun_phase_lock() {
        let ring = AudioRing::new(5);
        assert_eq!(ring.capacity(), 8);
        assert_eq!(ring.available_read(), 0);
        assert_eq!(ring.available_write(), 8);

        // Push 6 samples, pop 4, then push 6 more to force index wraparound across boundary.
        let batch1 = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0];
        assert_eq!(ring.push_slice(&batch1), 6);
        assert_eq!(ring.available_read(), 6);
        assert_eq!(ring.available_write(), 2);

        let mut out = [0.0f32; 4];
        assert_eq!(ring.pop_slice_or_silence(&mut out), 4);
        assert_eq!(out, [1.0, 2.0, 3.0, 4.0]);
        assert_eq!(ring.take_missing_frames(), 0);

        let batch2 = [7.0f32, 8.0, 9.0, 10.0, 11.0, 12.0];
        assert_eq!(ring.push_slice(&batch2), 6);
        assert_eq!(ring.available_read(), 8);
        assert_eq!(ring.available_write(), 0);
        // Full ring rejects extra writes without overwriting.
        assert_eq!(ring.push_slice(&[99.0]), 0);

        // Pop 10 samples from 8 available: tail zero-filled, missing_frames incremented by 2.
        let mut underrun_out = [42.0f32; 10];
        let read_count = ring.pop_slice_or_silence(&mut underrun_out);
        assert_eq!(read_count, 8);
        assert_eq!(
            underrun_out,
            [5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 0.0, 0.0]
        );
        assert_eq!(ring.take_missing_frames(), 2);
        assert_eq!(ring.take_missing_frames(), 0);
    }

    #[test]
    fn playback_clock_stall_failover_and_recovery() {
        let mut clock = PlaybackClock::new(48_000);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), Tick::ZERO);

        // Initial external sync at 1.0 s (48_000 samples).
        clock.sync_external(48_000, 1_000);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), Tick(TICKS_PER_SECOND));

        // 500 ms without audio progress stays on AudioExternal.
        clock.advance_wall(1_500);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), Tick(TICKS_PER_SECOND));

        // At exactly 1_000 ms stall, failover switches smoothly without jumping.
        clock.advance_wall(2_000);
        assert_eq!(clock.source(), ClockSource::WallFallback);
        assert_eq!(clock.current_tick(), Tick(TICKS_PER_SECOND));

        // Further wall time advances smoothly at 1.0x from the last audio tick (+250 ms).
        clock.advance_wall(2_250);
        assert_eq!(clock.source(), ClockSource::WallFallback);
        let expected_fallback = Tick(TICKS_PER_SECOND + TICKS_PER_SECOND / 4);
        assert_eq!(clock.current_tick(), expected_fallback);

        // Audio resumes at 60_000 samples (1.25 s): seamlessly recovers to AudioExternal.
        clock.sync_external(60_000, 2_300);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), expected_fallback);
    }

    #[test]
    fn gain_ramp_click_free_linear_transition() {
        let mut ramp = GainRamp::new(0.0, DEFAULT_GAIN_RAMP_SAMPLES);
        assert!(!ramp.is_ramping());
        ramp.set_target(1.0);
        assert!(ramp.is_ramping());

        let mut buf = [1.0f32; 260];
        ramp.apply_in_place(&mut buf);
        assert!(!ramp.is_ramping());
        assert!((ramp.current() - 1.0).abs() <= f32::EPSILON);

        let expected_step = 1.0 / (DEFAULT_GAIN_RAMP_SAMPLES as f32);
        let mut prev = 0.0f32;
        for &s in &buf[..256] {
            let delta = (s - prev).abs();
            assert!(delta <= expected_step + 1e-5);
            assert!(s >= prev - 1e-6);
            prev = s;
        }
        for &s in &buf[256..] {
            assert!((s - 1.0).abs() <= f32::EPSILON);
        }
    }

    #[test]
    fn poly_blep_osc_bounded_and_finite() -> Result<(), DspError> {
        for shape in [WaveShape::Sine, WaveShape::Saw, WaveShape::Square] {
            let mut osc = PolyBlepOsc::new(48_000.0, 440.0, shape)?;
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            for _ in 0..4_800 {
                let s = osc.next_sample();
                assert!(s.is_finite());
                assert!((-1.05..=1.05).contains(&s));
                min_v = min_v.min(s);
                max_v = max_v.max(s);
            }
            assert!(min_v < -0.9);
            assert!(max_v > 0.9);

            osc.set_freq(8_000.0);
            for _ in 0..512 {
                let s = osc.next_sample();
                assert!(s.is_finite());
                assert!((-1.15..=1.15).contains(&s));
            }
        }
        assert!(matches!(
            PolyBlepOsc::new(0.0, 440.0, WaveShape::Sine),
            Err(DspError::InvalidSampleRate(_))
        ));
        assert!(matches!(
            PolyBlepOsc::new(48_000.0, 24_000.0, WaveShape::Saw),
            Err(DspError::InvalidCutoff(_))
        ));
        Ok(())
    }

    #[test]
    fn tpt_svf_and_biquad_stability_and_response() -> Result<(), DspError> {
        // TPT SVF DC steady state: lp -> 1.0, bp -> 0.0, hp -> 0.0.
        let mut svf = TptSvf::new(48_000.0, 1_000.0, 0.707_106_77)?;
        let mut last = (0.0, 0.0, 0.0);
        for _ in 0..2_000 {
            last = svf.process(1.0);
            assert!(last.0.is_finite() && last.1.is_finite() && last.2.is_finite());
        }
        assert!((last.0 - 1.0).abs() < 1e-3);
        assert!(last.1.abs() < 1e-3);
        assert!(last.2.abs() < 1e-3);

        // RBJ Biquad: lowpass passes DC, highpass blocks DC, peaking at 0 dB is unity.
        let mut lp = Biquad::lowpass(48_000.0, 1_000.0, 0.707_106_77)?;
        let mut hp = Biquad::highpass(48_000.0, 1_000.0, 0.707_106_77)?;
        let mut pk = Biquad::peaking(48_000.0, 1_000.0, 1.0, 0.0)?;
        let mut lp_out = 0.0;
        let mut hp_out = 0.0;
        for _ in 0..2_000 {
            lp_out = lp.process(1.0);
            hp_out = hp.process(1.0);
            let pk_out = pk.process(0.75);
            assert!((pk_out - 0.75).abs() < 1e-5);
        }
        assert!((lp_out - 1.0).abs() < 1e-3);
        assert!(hp_out.abs() < 1e-3);

        assert!(matches!(
            Biquad::lowpass(48_000.0, 30_000.0, 0.707),
            Err(DspError::InvalidCutoff(_))
        ));
        Ok(())
    }

    #[test]
    fn fft_round_trip_and_parseval_energy() -> Result<(), DspError> {
        let n = 256usize;
        let mut original = Vec::with_capacity(n);
        for i in 0..n {
            let t = (i as f32) / (n as f32);
            let re = (TAU * 5.0 * t).sin() + 0.5 * (TAU * 19.0 * t).cos();
            let im = 0.25 * (TAU * 11.0 * t).sin();
            original.push((re, im));
        }

        let time_energy: f64 = original
            .iter()
            .map(|&(r, i)| f64::from(r) * f64::from(r) + f64::from(i) * f64::from(i))
            .sum();

        let mut buf = original.clone();
        fft_radix2_in_place(&mut buf, false)?;

        let freq_energy: f64 = buf
            .iter()
            .map(|&(r, i)| f64::from(r) * f64::from(r) + f64::from(i) * f64::from(i))
            .sum::<f64>()
            / (n as f64);
        assert!((time_energy - freq_energy).abs() < 1e-3);

        fft_radix2_in_place(&mut buf, true)?;
        for (a, b) in original.iter().zip(buf.iter()) {
            assert!((a.0 - b.0).abs() < 1e-4);
            assert!((a.1 - b.1).abs() < 1e-4);
        }

        let mut bad = [(0.0f32, 0.0f32); 6];
        assert_eq!(
            fft_radix2_in_place(&mut bad, false),
            Err(DspError::NonPowerOfTwoFftLen(6))
        );
        let mut empty: [(f32, f32); 0] = [];
        assert_eq!(
            fft_radix2_in_place(&mut empty, false),
            Err(DspError::NonPowerOfTwoFftLen(0))
        );
        Ok(())
    }

    #[test]
    fn loudness_meter_full_scale_sine_lufs() -> Result<(), DspError> {
        let sr = 48_000.0f32;
        let mut stereo_meter = LoudnessMeter::new(sr)?;
        assert!(stereo_meter.momentary_lufs().is_infinite());

        let mut mono_meter = LoudnessMeter::new(sr)?;
        // Feed 1.0 second of full-scale 1 kHz sine (covers the 400 ms BS.1770 window).
        for n in 0..48_000usize {
            let s = (TAU * 1_000.0 * (n as f32) / sr).sin();
            stereo_meter.push_stereo(s, s);
            mono_meter.push_stereo(s, 0.0);
        }

        // EBU Tech 3341 calibration:
        // 0 dBFS peak 1 kHz stereo sine -> ~0.0 LUFS; single-channel -> ~-3.01 LUFS.
        let stereo_lufs = stereo_meter.momentary_lufs();
        let mono_lufs = mono_meter.momentary_lufs();
        assert!(
            stereo_lufs.abs() < 0.15,
            "expected ~0.0 LUFS for full-scale stereo 1 kHz sine, got {stereo_lufs}"
        );
        assert!(
            (mono_lufs - (-3.010_3)).abs() < 0.15,
            "expected ~-3.01 LUFS for full-scale mono 1 kHz sine, got {mono_lufs}"
        );

        assert!(matches!(
            LoudnessMeter::new(1_000.0),
            Err(DspError::InvalidSampleRate(_))
        ));
        Ok(())
    }

    fn render_osc(
        sr: f32,
        freq: f32,
        shape: WaveShape,
        frames: usize,
    ) -> Result<Vec<f32>, DspError> {
        let mut osc = PolyBlepOsc::new(sr, freq, shape)?;
        let mut out = Vec::with_capacity(frames);
        for _ in 0..frames {
            out.push(osc.next_sample());
        }
        Ok(out)
    }

    fn inject_unknown_chunk(wav: &[u8], id: &[u8; 4], payload: &[u8]) -> Result<Vec<u8>, DspError> {
        let pad = payload.len() & 1;
        let extra = 8 + payload.len() + pad;
        let mut out = Vec::with_capacity(wav.len() + extra);
        out.extend_from_slice(&wav[..4]);
        let old_riff = u32::from_le_bytes(
            wav[4..8]
                .try_into()
                .map_err(|_| DspError::InvalidWavHeader("test riff size"))?,
        );
        out.extend_from_slice(&(old_riff + extra as u32).to_le_bytes());
        out.extend_from_slice(&wav[8..36]);
        out.extend_from_slice(id);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if pad == 1 {
            out.push(0);
        }
        out.extend_from_slice(&wav[36..]);
        Ok(out)
    }

    #[test]
    fn wav_pcm16_and_f32_round_trip_mono_and_stereo() -> Result<(), DspError> {
        let mono = WavBuffer {
            format: WavFormat::Pcm16,
            sample_rate: 48_000,
            channels: 1,
            samples: vec![-1.0, -0.5, 0.0, 0.5, 1.0],
        };
        let pcm_mono_bytes = encode_wav_pcm16(&mono)?;
        let pcm_mono_dec = decode_wav_bytes(&pcm_mono_bytes)?;
        assert_eq!(pcm_mono_dec.format, WavFormat::Pcm16);
        assert_eq!(pcm_mono_dec.sample_rate, 48_000);
        assert_eq!(pcm_mono_dec.channels, 1);
        for (&a, &b) in mono.samples.iter().zip(pcm_mono_dec.samples.iter()) {
            assert!((a - b).abs() < 1e-4, "expected {a}, got {b}");
        }

        let stereo = WavBuffer {
            format: WavFormat::Float32,
            sample_rate: 44_100,
            channels: 2,
            samples: vec![-0.75, 0.25, 0.0, 0.99, -0.125, 0.625],
        };
        let pcm_stereo = decode_wav_bytes(&encode_wav_pcm16(&stereo)?)?;
        assert_eq!(pcm_stereo.channels, 2);
        assert_eq!(pcm_stereo.format, WavFormat::Pcm16);
        for (&a, &b) in stereo.samples.iter().zip(pcm_stereo.samples.iter()) {
            assert!((a - b).abs() < 1e-4);
        }

        let f32_bytes = encode_wav_f32(&stereo)?;
        let f32_dec = decode_wav_bytes(&f32_bytes)?;
        assert_eq!(f32_dec, stereo);

        // Odd-length unknown chunk with RIFF pad byte must be skipped cleanly.
        let with_junk = inject_unknown_chunk(&f32_bytes, b"JUNK", b"abc")?;
        let dec_junk = decode_wav_bytes(&with_junk)?;
        assert_eq!(dec_junk, stereo);
        Ok(())
    }

    #[test]
    fn wav_rejects_malformed_headers_and_bad_formats() -> Result<(), DspError> {
        let valid = encode_wav_pcm16(&WavBuffer {
            format: WavFormat::Pcm16,
            sample_rate: 48_000,
            channels: 1,
            samples: vec![0.0, 0.25],
        })?;

        let mut bad_magic = valid.clone();
        bad_magic[0..4].copy_from_slice(b"RIFX");
        assert!(matches!(
            decode_wav_bytes(&bad_magic),
            Err(DspError::InvalidWavHeader(_))
        ));

        assert!(matches!(
            decode_wav_bytes(&valid[..10]),
            Err(DspError::InvalidWavHeader(_))
        ));
        assert!(matches!(
            decode_wav_bytes(&valid[..valid.len() - 1]),
            Err(DspError::InvalidWavHeader(_))
        ));

        let mut trailing = valid.clone();
        trailing.push(0xAA);
        assert!(matches!(
            decode_wav_bytes(&trailing),
            Err(DspError::InvalidWavHeader(_))
        ));

        // Change PCM bit depth from 16 to 24 (unsupported).
        let mut bad_bits = valid.clone();
        bad_bits[34..36].copy_from_slice(&24u16.to_le_bytes());
        assert_eq!(
            decode_wav_bytes(&bad_bits),
            Err(DspError::UnsupportedWavFormat {
                audio_format: 1,
                bits_per_sample: 24,
            })
        );

        // Overflowing unknown chunk size must fail closed without panic.
        let mut huge_chunk = valid;
        let riff_len = (huge_chunk.len() as u32) - 8 + 8;
        huge_chunk[4..8].copy_from_slice(&riff_len.to_le_bytes());
        huge_chunk.extend_from_slice(b"LIST");
        huge_chunk.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode_wav_bytes(&huge_chunk),
            Err(DspError::InvalidWavHeader(_))
        ));
        Ok(())
    }

    #[test]
    fn wav_rejects_limits_alignment_and_non_finite_samples() -> Result<(), DspError> {
        let too_many_ch = WavBuffer {
            format: WavFormat::Float32,
            sample_rate: 48_000,
            channels: MAX_WAV_CHANNELS + 1,
            samples: Vec::new(),
        };
        assert_eq!(
            encode_wav_f32(&too_many_ch),
            Err(DspError::InvalidChannelCount(MAX_WAV_CHANNELS + 1))
        );

        let too_many_frames = WavBuffer {
            format: WavFormat::Pcm16,
            sample_rate: 48_000,
            channels: 1,
            samples: vec![0.0; MAX_WAV_FRAMES + 1],
        };
        assert_eq!(
            encode_wav_pcm16(&too_many_frames),
            Err(DspError::FrameLimitExceeded(MAX_WAV_FRAMES + 1))
        );

        let unaligned = WavBuffer {
            format: WavFormat::Pcm16,
            sample_rate: 48_000,
            channels: 2,
            samples: vec![0.0, 0.1, 0.2],
        };
        assert_eq!(
            encode_wav_pcm16(&unaligned),
            Err(DspError::UnalignedSampleBuffer {
                samples: 3,
                channels: 2,
            })
        );

        let nan_buf = WavBuffer {
            format: WavFormat::Float32,
            sample_rate: 48_000,
            channels: 1,
            samples: vec![0.0, f32::NAN],
        };
        assert!(matches!(
            encode_wav_f32(&nan_buf),
            Err(DspError::NonFiniteAudioValue(_))
        ));

        // Corrupt a valid F32 WAV payload with +inf to verify decode fails closed.
        let mut f32_bytes = encode_wav_f32(&WavBuffer {
            format: WavFormat::Float32,
            sample_rate: 48_000,
            channels: 1,
            samples: vec![0.25],
        })?;
        f32_bytes[44..48].copy_from_slice(&f32::INFINITY.to_le_bytes());
        assert!(matches!(
            decode_wav_bytes(&f32_bytes),
            Err(DspError::NonFiniteAudioValue(_))
        ));
        Ok(())
    }

    #[test]
    fn mixer_soft_limiter_bounds_and_passthrough() {
        assert_eq!(soft_limit_sample(0.0), (0.0, false));
        assert_eq!(soft_limit_sample(0.75), (0.75, false));
        assert_eq!(soft_limit_sample(-0.8), (-0.8, false));

        let (pos, hit_pos) = soft_limit_sample(2.5);
        let (neg, hit_neg) = soft_limit_sample(-100.0);
        assert!(hit_pos && pos > 0.8 && pos <= 1.0);
        assert!(hit_neg && (-1.0..-0.8).contains(&neg));
        assert_eq!(soft_limit_sample(f32::INFINITY), (1.0, true));
        assert_eq!(soft_limit_sample(f32::NEG_INFINITY), (-1.0, true));
        assert_eq!(soft_limit_sample(f32::NAN), (0.0, true));
    }

    #[test]
    fn mixer_poly_blep_chord_soft_limit_and_loudness() -> Result<(), DspError> {
        let sr = 48_000u32;
        let frames = 24_000usize; // 500 ms covers the 400 ms BS.1770 window.
        let tracks = vec![
            MixTrack {
                name: "root_c4".to_string(),
                samples: render_osc(sr as f32, 261.63, WaveShape::Saw, frames)?,
                gain: 0.7,
                pan: -0.6,
            },
            MixTrack {
                name: "third_e4".to_string(),
                samples: render_osc(sr as f32, 329.63, WaveShape::Square, frames)?,
                gain: 0.7,
                pan: 0.0,
            },
            MixTrack {
                name: "fifth_g4".to_string(),
                samples: render_osc(sr as f32, 392.00, WaveShape::Sine, frames)?,
                gain: 0.7,
                pan: 0.6,
            },
        ];

        let report = mix_tracks_stereo(&tracks, sr)?;
        assert_eq!(report.frame_count, frames);
        assert_eq!(report.sample_rate, sr);
        assert_eq!(report.interleaved_stereo.len(), frames * 2);
        assert!(report.peak_abs <= 1.0);
        assert!(report.clipped_samples_softened > 0);
        assert!(report.rms > 0.2 && report.rms < 1.0);
        assert!(report.loudness_lufs.is_finite());
        assert!(report.loudness_lufs > -15.0 && report.loudness_lufs < 5.0);
        for &s in &report.interleaved_stereo {
            assert!(s.is_finite() && (-1.0..=1.0).contains(&s));
        }

        // Validation errors and empty mix.
        let empty = mix_tracks_stereo(&[], sr)?;
        assert_eq!(empty.frame_count, 0);
        assert_eq!(empty.rms, 0.0);
        assert!(empty.loudness_lufs.is_infinite());

        let bad_pan = [MixTrack {
            name: "bad".to_string(),
            samples: vec![0.1],
            gain: 1.0,
            pan: 1.5,
        }];
        assert_eq!(
            mix_tracks_stereo(&bad_pan, sr),
            Err(DspError::InvalidPan(1.5))
        );

        let bad_gain = [MixTrack {
            name: "bad".to_string(),
            samples: vec![0.1],
            gain: f32::NAN,
            pan: 0.0,
        }];
        assert!(matches!(
            mix_tracks_stereo(&bad_gain, sr),
            Err(DspError::NonFiniteAudioValue(_))
        ));
        Ok(())
    }
}
