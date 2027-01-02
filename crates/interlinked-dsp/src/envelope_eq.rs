//! Click-free sample-by-sample ADSR envelope generator and 3-band RBJ parametric EQ.

use crate::{Biquad, DspError};

/// Default Butterworth Q factor used for the low- and high-shelf bands (`1 / sqrt(2)`).
const SHELF_Q: f32 = std::f32::consts::FRAC_1_SQRT_2;
/// Maximum allowed EQ band frequency as a fraction of the sample rate.
const MAX_EQ_FREQ_RATIO: f32 = 0.49;

/// Active stage of an [`AdsrEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdsrStage {
    /// Envelope is inactive and outputs `0.0`.
    Idle,
    /// Envelope is ramping upward toward `1.0`.
    Attack,
    /// Envelope is ramping downward from `1.0` to `sustain_level`.
    Decay,
    /// Envelope is holding steady at `sustain_level`.
    Sustain,
    /// Envelope is ramping downward to `0.0` after [`AdsrEnvelope::note_off`].
    Release,
}

/// Configuration parameters for [`AdsrEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdsrParams {
    /// Attack duration in milliseconds (finite, `>= 0.0`).
    pub attack_ms: f32,
    /// Decay duration in milliseconds (finite, `>= 0.0`).
    pub decay_ms: f32,
    /// Sustain amplitude level in `[0.0, 1.0]`.
    pub sustain_level: f32,
    /// Release duration in milliseconds (finite, `>= 0.0`).
    pub release_ms: f32,
}

/// Click-free sample-by-sample linear ADSR envelope generator.
///
/// Output values are strictly finite and bounded to `[0.0, 1.0]`. Retriggering via
/// [`Self::note_on`] or releasing via [`Self::note_off`] continues smoothly from the
/// current envelope value to prevent discontinuities.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdsrEnvelope {
    stage: AdsrStage,
    value: f64,
    sustain_level: f64,
    attack_step: f64,
    decay_step: f64,
    release_samples: f64,
    release_step: f64,
}

impl AdsrEnvelope {
    /// Creates a new ADSR envelope for `sample_rate` (Hz) and `params`.
    ///
    /// Returns [`DspError::InvalidSampleRate`] if `sample_rate` is non-finite or `<= 0.0`,
    /// [`DspError::NonFiniteAudioValue`] if any parameter is non-finite, or
    /// [`DspError::InvalidParameter`] if any time is negative or `sustain_level` is outside
    /// `[0.0, 1.0]`.
    pub fn new(sample_rate: f32, params: AdsrParams) -> Result<Self, DspError> {
        let fs = validate_positive_sample_rate(sample_rate)?;
        let attack_ms = validate_non_negative_ms(params.attack_ms, "attack_ms")?;
        let decay_ms = validate_non_negative_ms(params.decay_ms, "decay_ms")?;
        let release_ms = validate_non_negative_ms(params.release_ms, "release_ms")?;
        let sustain_level = validate_sustain_level(params.sustain_level)?;

        let attack_step = ramp_step(fs, attack_ms, 1.0);
        let decay_step = ramp_step(fs, decay_ms, 1.0 - sustain_level);
        let release_samples = fs * release_ms * 0.001;

        Ok(Self {
            stage: AdsrStage::Idle,
            value: 0.0,
            sustain_level,
            attack_step,
            decay_step,
            release_samples,
            release_step: 0.0,
        })
    }

    /// Triggers or retriggers the envelope into [`AdsrStage::Attack`] from its current value.
    pub fn note_on(&mut self) {
        self.stage = AdsrStage::Attack;
    }

    /// Transitions an active envelope into [`AdsrStage::Release`] from its current value.
    ///
    /// Calling this while [`AdsrStage::Idle`] is a no-op. If the current value is already
    /// `0.0`, the envelope returns directly to [`AdsrStage::Idle`].
    pub fn note_off(&mut self) {
        if self.stage == AdsrStage::Idle {
            return;
        }
        if self.value <= 0.0 {
            self.value = 0.0;
            self.stage = AdsrStage::Idle;
            return;
        }
        self.release_step = if self.release_samples <= 1.0 {
            self.value
        } else {
            self.value / self.release_samples
        };
        self.stage = AdsrStage::Release;
    }

    /// Advances the envelope by one sample and returns the new amplitude in `[0.0, 1.0]`.
    pub fn next_sample(&mut self) -> f32 {
        match self.stage {
            AdsrStage::Idle => {
                self.value = 0.0;
            }
            AdsrStage::Attack => self.step_attack(),
            AdsrStage::Decay => self.step_decay(),
            AdsrStage::Sustain => {
                self.value = self.sustain_level;
            }
            AdsrStage::Release => self.step_release(),
        }
        self.value = self.value.clamp(0.0, 1.0);
        self.value as f32
    }

    /// Returns the current envelope stage.
    #[inline]
    #[must_use]
    pub const fn stage(&self) -> AdsrStage {
        self.stage
    }

    /// Returns the current envelope amplitude in `[0.0, 1.0]`.
    #[inline]
    #[must_use]
    pub fn value(&self) -> f32 {
        self.value.clamp(0.0, 1.0) as f32
    }

    fn step_attack(&mut self) {
        self.value += self.attack_step;
        if self.value >= 1.0 {
            self.value = 1.0;
            self.stage = AdsrStage::Decay;
        }
    }

    fn step_decay(&mut self) {
        self.value -= self.decay_step;
        if self.value <= self.sustain_level {
            self.value = self.sustain_level;
            self.stage = AdsrStage::Sustain;
        }
    }

    fn step_release(&mut self) {
        self.value -= self.release_step;
        if self.value <= 0.0 {
            self.value = 0.0;
            self.stage = AdsrStage::Idle;
        }
    }
}

/// Configuration parameters for [`ThreeBandEq`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreeBandEqParams {
    /// Low-shelf corner frequency in Hz, strictly in `(0.0, sample_rate * 0.49)`.
    pub low_shelf_hz: f32,
    /// Low-shelf gain in dB (finite).
    pub low_gain_db: f32,
    /// Mid peaking center frequency in Hz, strictly in `(0.0, sample_rate * 0.49)`.
    pub mid_hz: f32,
    /// Mid peaking Q factor (finite, `> 0.0`).
    pub mid_q: f32,
    /// Mid peaking gain in dB (finite).
    pub mid_gain_db: f32,
    /// High-shelf corner frequency in Hz, strictly in `(0.0, sample_rate * 0.49)`.
    pub high_shelf_hz: f32,
    /// High-shelf gain in dB (finite).
    pub high_gain_db: f32,
}

/// Three-band RBJ biquad equalizer (low shelf, peaking mid, high shelf).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreeBandEq {
    low: Biquad,
    mid: Biquad,
    high: Biquad,
}

impl ThreeBandEq {
    /// Creates a new 3-band EQ chain for `sample_rate` (Hz) and `params`.
    ///
    /// Validates finite positive `sample_rate`, finite band frequencies strictly inside
    /// `(0.0, sample_rate * 0.49)`, finite `mid_q > 0.0`, and finite gains in dB.
    pub fn new(sample_rate: f32, params: ThreeBandEqParams) -> Result<Self, DspError> {
        let _ = validate_positive_sample_rate(sample_rate)?;
        validate_eq_freq(params.low_shelf_hz, sample_rate)?;
        validate_eq_freq(params.mid_hz, sample_rate)?;
        validate_eq_freq(params.high_shelf_hz, sample_rate)?;
        validate_positive_finite(params.mid_q, "mid_q", "mid_q must be > 0.0")?;
        validate_finite(params.low_gain_db, "low_gain_db")?;
        validate_finite(params.mid_gain_db, "mid_gain_db")?;
        validate_finite(params.high_gain_db, "high_gain_db")?;

        let low = Biquad::low_shelf(
            sample_rate,
            params.low_shelf_hz,
            SHELF_Q,
            params.low_gain_db,
        )?;
        let mid = Biquad::peaking(sample_rate, params.mid_hz, params.mid_q, params.mid_gain_db)?;
        let high = Biquad::high_shelf(
            sample_rate,
            params.high_shelf_hz,
            SHELF_Q,
            params.high_gain_db,
        )?;
        Ok(Self { low, mid, high })
    }

    /// Processes a single sample through low-shelf, mid-peaking, and high-shelf bands in series.
    #[inline]
    pub fn process_sample(&mut self, x: f32) -> f32 {
        let y_low = self.low.process(x);
        let y_mid = self.mid.process(y_low);
        self.high.process(y_mid)
    }

    /// Processes a mutable slice of samples in place.
    pub fn process_block(&mut self, buf: &mut [f32]) {
        for sample in buf.iter_mut() {
            *sample = self.process_sample(*sample);
        }
    }

    /// Clears internal filter delay state across all three bands.
    pub fn reset(&mut self) {
        self.low.reset();
        self.mid.reset();
        self.high.reset();
    }
}

fn validate_positive_sample_rate(sample_rate: f32) -> Result<f64, DspError> {
    if !sample_rate.is_finite() || sample_rate <= 0.0 {
        return Err(DspError::InvalidSampleRate(sample_rate));
    }
    Ok(f64::from(sample_rate))
}

fn validate_finite(value: f32, name: &'static str) -> Result<f64, DspError> {
    if !value.is_finite() {
        return Err(DspError::NonFiniteAudioValue(name));
    }
    Ok(f64::from(value))
}

fn validate_non_negative_ms(time_ms: f32, name: &'static str) -> Result<f64, DspError> {
    let val = validate_finite(time_ms, name)?;
    if val < 0.0 {
        return Err(DspError::InvalidParameter(
            "ADSR time parameter must be >= 0.0 ms",
        ));
    }
    Ok(val)
}

fn validate_sustain_level(level: f32) -> Result<f64, DspError> {
    let val = validate_finite(level, "sustain_level")?;
    if !(0.0..=1.0).contains(&val) {
        return Err(DspError::InvalidParameter(
            "sustain_level must be in [0.0, 1.0]",
        ));
    }
    Ok(val)
}

fn validate_positive_finite(
    value: f32,
    name: &'static str,
    err_msg: &'static str,
) -> Result<f64, DspError> {
    let val = validate_finite(value, name)?;
    if val <= 0.0 {
        return Err(DspError::InvalidParameter(err_msg));
    }
    Ok(val)
}

fn validate_eq_freq(freq_hz: f32, sample_rate: f32) -> Result<(), DspError> {
    let max_hz = sample_rate * MAX_EQ_FREQ_RATIO;
    if !freq_hz.is_finite() || freq_hz <= 0.0 || freq_hz >= max_hz {
        return Err(DspError::InvalidCutoff(freq_hz));
    }
    Ok(())
}

fn ramp_step(sample_rate: f64, time_ms: f64, delta: f64) -> f64 {
    let samples = sample_rate * time_ms * 0.001;
    if samples <= 1.0 { 1.0 } else { delta / samples }
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;

    use super::*;

    fn default_adsr_params() -> AdsrParams {
        AdsrParams {
            attack_ms: 10.0,
            decay_ms: 20.0,
            sustain_level: 0.5,
            release_ms: 15.0,
        }
    }

    fn default_eq_params() -> ThreeBandEqParams {
        ThreeBandEqParams {
            low_shelf_hz: 200.0,
            low_gain_db: 0.0,
            mid_hz: 1_000.0,
            mid_q: 1.0,
            mid_gain_db: 0.0,
            high_shelf_hz: 4_000.0,
            high_gain_db: 0.0,
        }
    }

    fn measure_sine_rms(eq: &mut ThreeBandEq, sample_rate: f32, freq_hz: f32) -> f32 {
        let total = 9_600usize;
        let settle = 4_800usize;
        let mut buf = Vec::with_capacity(total);
        for i in 0..total {
            buf.push((TAU * freq_hz * (i as f32) / sample_rate).sin());
        }
        eq.process_block(&mut buf);
        let sum_sq: f64 = buf[settle..]
            .iter()
            .map(|&s| f64::from(s) * f64::from(s))
            .sum();
        (sum_sq / ((total - settle) as f64)).sqrt() as f32
    }

    fn advance_until_stage(env: &mut AdsrEnvelope, target: AdsrStage, max_steps: usize) -> bool {
        for _ in 0..max_steps {
            let s = env.next_sample();
            assert!(s.is_finite() && (0.0..=1.0).contains(&s));
            assert_eq!(s, env.value());
            if env.stage() == target {
                return true;
            }
        }
        false
    }

    #[test]
    fn adsr_full_lifecycle_and_bounds() -> Result<(), DspError> {
        let mut env = AdsrEnvelope::new(48_000.0, default_adsr_params())?;
        assert_eq!(env.stage(), AdsrStage::Idle);
        assert_eq!(env.value(), 0.0);
        assert_eq!(env.next_sample(), 0.0);

        env.note_on();
        assert_eq!(env.stage(), AdsrStage::Attack);
        assert!(advance_until_stage(&mut env, AdsrStage::Decay, 1_000));
        assert!((env.value() - 1.0).abs() <= 1e-6);

        assert!(advance_until_stage(&mut env, AdsrStage::Sustain, 2_000));
        assert!((env.value() - 0.5).abs() <= 1e-6);
        for _ in 0..64 {
            assert!((env.next_sample() - 0.5).abs() <= 1e-6);
            assert_eq!(env.stage(), AdsrStage::Sustain);
        }

        env.note_off();
        assert_eq!(env.stage(), AdsrStage::Release);
        assert!(advance_until_stage(&mut env, AdsrStage::Idle, 2_000));
        assert_eq!(env.value(), 0.0);
        assert_eq!(env.next_sample(), 0.0);
        Ok(())
    }

    #[test]
    fn adsr_retrigger_and_early_release_are_click_free() -> Result<(), DspError> {
        let params = AdsrParams {
            attack_ms: 10.0,
            decay_ms: 20.0,
            sustain_level: 0.6,
            release_ms: 10.0,
        };
        let mut env = AdsrEnvelope::new(48_000.0, params)?;
        env.note_on();
        let mut prev = 0.0f32;
        for _ in 0..240 {
            let s = env.next_sample();
            assert!((s - prev).abs() < 0.01);
            prev = s;
        }
        assert!(prev > 0.4 && prev < 0.6);

        // Retrigger mid-attack should continue smoothly from prev without dropping to 0.
        env.note_on();
        let retriggered = env.next_sample();
        assert!(retriggered >= prev && (retriggered - prev).abs() < 0.01);

        // Early release mid-attack should ramp smoothly downward from retriggered level.
        env.note_off();
        let released = env.next_sample();
        assert!(released <= retriggered && (retriggered - released).abs() < 0.01);
        assert!(advance_until_stage(&mut env, AdsrStage::Idle, 1_000));
        Ok(())
    }

    #[test]
    fn adsr_zero_times_stay_bounded() -> Result<(), DspError> {
        let params = AdsrParams {
            attack_ms: 0.0,
            decay_ms: 0.0,
            sustain_level: 0.25,
            release_ms: 0.0,
        };
        let mut env = AdsrEnvelope::new(48_000.0, params)?;
        env.note_on();
        assert_eq!(env.next_sample(), 1.0);
        assert_eq!(env.stage(), AdsrStage::Decay);
        assert_eq!(env.next_sample(), 0.25);
        assert_eq!(env.stage(), AdsrStage::Sustain);
        env.note_off();
        assert_eq!(env.stage(), AdsrStage::Release);
        assert_eq!(env.next_sample(), 0.0);
        assert_eq!(env.stage(), AdsrStage::Idle);
        Ok(())
    }

    #[test]
    fn adsr_rejects_invalid_params() {
        let valid = default_adsr_params();
        assert!(matches!(
            AdsrEnvelope::new(0.0, valid),
            Err(DspError::InvalidSampleRate(_))
        ));
        assert!(matches!(
            AdsrEnvelope::new(f32::NAN, valid),
            Err(DspError::InvalidSampleRate(_))
        ));
        let neg_attack = AdsrParams {
            attack_ms: -1.0,
            ..valid
        };
        assert!(matches!(
            AdsrEnvelope::new(48_000.0, neg_attack),
            Err(DspError::InvalidParameter(_))
        ));
        let inf_release = AdsrParams {
            release_ms: f32::INFINITY,
            ..valid
        };
        assert!(matches!(
            AdsrEnvelope::new(48_000.0, inf_release),
            Err(DspError::NonFiniteAudioValue(_))
        ));
        let bad_sustain = AdsrParams {
            sustain_level: 1.01,
            ..valid
        };
        assert!(matches!(
            AdsrEnvelope::new(48_000.0, bad_sustain),
            Err(DspError::InvalidParameter(_))
        ));
        let neg_sustain = AdsrParams {
            sustain_level: -0.01,
            ..valid
        };
        assert!(matches!(
            AdsrEnvelope::new(48_000.0, neg_sustain),
            Err(DspError::InvalidParameter(_))
        ));
    }

    #[test]
    fn eq_flat_zero_db_is_near_unity() -> Result<(), DspError> {
        let sr = 48_000.0;
        let mut eq = ThreeBandEq::new(sr, default_eq_params())?;
        let mut input = Vec::with_capacity(512);
        for i in 0..512 {
            let t = (i as f32) / sr;
            input.push(0.5 * (TAU * 120.0 * t).sin() + 0.3 * (TAU * 6_000.0 * t).cos());
        }
        let mut output = input.clone();
        eq.process_block(&mut output);
        for (&a, &b) in input.iter().zip(output.iter()) {
            assert!((a - b).abs() < 1e-5, "expected {a}, got {b}");
        }
        eq.reset();
        let single = eq.process_sample(0.42);
        assert!((single - 0.42).abs() < 1e-5);
        Ok(())
    }

    #[test]
    fn eq_low_shelf_boost_and_high_shelf_attenuation() -> Result<(), DspError> {
        let sr = 48_000.0;
        let params = ThreeBandEqParams {
            low_shelf_hz: 300.0,
            low_gain_db: 12.0,
            mid_hz: 1_000.0,
            mid_q: 1.0,
            mid_gain_db: 0.0,
            high_shelf_hz: 3_000.0,
            high_gain_db: -12.0,
        };
        let mut eq = ThreeBandEq::new(sr, params)?;
        let low_rms = measure_sine_rms(&mut eq, sr, 60.0);
        eq.reset();
        let mid_rms = measure_sine_rms(&mut eq, sr, 1_000.0);
        eq.reset();
        let high_rms = measure_sine_rms(&mut eq, sr, 12_000.0);

        let unity_rms = std::f32::consts::FRAC_1_SQRT_2;
        assert!(
            low_rms > unity_rms * 3.0,
            "expected low boost, got {low_rms}"
        );
        assert!(
            (mid_rms - unity_rms).abs() < 0.15,
            "expected mid near unity, got {mid_rms}"
        );
        assert!(
            high_rms < unity_rms * 0.35,
            "expected high cut, got {high_rms}"
        );
        Ok(())
    }

    #[test]
    fn eq_rejects_invalid_params() {
        let sr = 48_000.0;
        let valid = default_eq_params();
        assert!(matches!(
            ThreeBandEq::new(-48_000.0, valid),
            Err(DspError::InvalidSampleRate(_))
        ));
        let high_freq = ThreeBandEqParams {
            high_shelf_hz: sr * 0.49,
            ..valid
        };
        assert!(matches!(
            ThreeBandEq::new(sr, high_freq),
            Err(DspError::InvalidCutoff(_))
        ));
        let zero_freq = ThreeBandEqParams {
            low_shelf_hz: 0.0,
            ..valid
        };
        assert!(matches!(
            ThreeBandEq::new(sr, zero_freq),
            Err(DspError::InvalidCutoff(_))
        ));
        let bad_q = ThreeBandEqParams {
            mid_q: 0.0,
            ..valid
        };
        assert!(matches!(
            ThreeBandEq::new(sr, bad_q),
            Err(DspError::InvalidParameter(_))
        ));
        let nan_gain = ThreeBandEqParams {
            mid_gain_db: f32::NAN,
            ..valid
        };
        assert!(matches!(
            ThreeBandEq::new(sr, nan_gain),
            Err(DspError::NonFiniteAudioValue(_))
        ));
    }
}
