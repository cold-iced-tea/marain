//! Decision-theoretic calibration: the mathematical engine behind `Header.wager`,
//! `@tremor`, and `@strain`.
//!
//! * [`ThresholdBrierRule`] — a strictly proper scoring rule for `wager=<f>` with an
//!   exact zero-forfeit abstention floor: asserting pays off in expectation iff the
//!   true probability exceeds the risk threshold `tau`.
//! * [`EValueMonitor`] — an anytime-valid test martingale (Ville's inequality) and an
//!   e-CUSUM change-point detector over a tremor stream, mapped deterministically
//!   into a wire-valid [`Strain`].
//! * [`ConformalRiskGate`] / [`split_conformal_quantile`] — distribution-free,
//!   finite-sample conformal risk control for an auto-settle vs. escalate gate.
//!
//! Everything here is IR-level arithmetic over `f64`: it introduces no wire or binary
//! syntax, and every constructor and update validates its inputs fail-closed with
//! [`MarainError::InvalidCalibration`] (`E_INVALID_CALIBRATION`).

use crate::error::MarainError;
use crate::limits::{MAX_STRAIN_WINDOW, MAX_TREMOR_FIELD_BYTES};
use crate::model::{Frame, Header, Illocution, Strain, StrainTrend, Tremor, TremorKind};

fn invalid<T>(field: &'static str, reason: impl Into<String>) -> Result<T, MarainError> {
    Err(MarainError::InvalidCalibration {
        field,
        reason: reason.into(),
    })
}

/// Require `v` finite and strictly inside `(0.0, 1.0)`.
fn require_open_unit(field: &'static str, v: f64) -> Result<(), MarainError> {
    if !v.is_finite() || v <= 0.0 || v >= 1.0 {
        return invalid(
            field,
            format!("must be finite and strictly in (0.0, 1.0), got {v}"),
        );
    }
    Ok(())
}

/// Require `v` finite and inside `[0.0, 1.0]`.
fn require_closed_unit(field: &'static str, v: f64) -> Result<(), MarainError> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return invalid(field, format!("must be finite and in [0.0, 1.0], got {v}"));
    }
    Ok(())
}

// --- Part A: strictly proper scoring with zero-forfeit abstention ---------------------------

/// A wager decision: abstain, or assert with a stated probability of being correct.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WagerAction {
    /// `UNKNOWN` / abstain: `wager = 0.0`, zero stake, zero forfeit.
    Abstain,
    /// Assert the claim with calibrated confidence `wager` in `[0.0, 1.0]`.
    Assert { wager: f64 },
}

impl WagerAction {
    /// A validated assertion (`wager` finite and in `[0.0, 1.0]`).
    pub fn assert(wager: f64) -> Result<Self, MarainError> {
        require_closed_unit("wager", wager)?;
        Ok(Self::Assert { wager })
    }

    /// The action a header's `wager=` field denotes.
    ///
    /// * `wager` absent or `0.0` → [`WagerAction::Abstain`].
    /// * `wager` non-finite or outside `[0.0, 1.0]` → error.
    /// * A header that itself marks an abstention (`act=PETITION`, or a verified
    ///   non-zero `quarantined` count) must carry zero wager: a positive wager there
    ///   is a contradiction and an error, never silently scored.
    /// * Otherwise → `Assert { wager }`.
    pub fn from_header(header: &Header) -> Result<Self, MarainError> {
        let Some(wager) = header.wager else {
            return Ok(Self::Abstain);
        };
        require_closed_unit("header.wager", wager)?;
        if wager == 0.0 {
            return Ok(Self::Abstain);
        }
        if header.illocution == Some(Illocution::Petition)
            || header.quarantined.is_some_and(|q| q > 0)
        {
            return invalid(
                "header.wager",
                "abstaining header (PETITION or quarantined) must carry zero wager",
            );
        }
        Ok(Self::Assert { wager })
    }

    /// The action a whole frame denotes: as [`WagerAction::from_header`], with the
    /// abstention test widened to [`Frame::is_unknown_abstain`] (markers and body).
    pub fn from_frame(frame: &Frame) -> Result<Self, MarainError> {
        let action = Self::from_header(&frame.header)?;
        if matches!(action, Self::Assert { .. }) && frame.is_unknown_abstain() {
            return invalid(
                "header.wager",
                "UNKNOWN / abstain frame must carry zero wager",
            );
        }
        Ok(action)
    }
}

/// Threshold-shifted proper Brier rule with a zero-forfeit abstention floor.
///
/// For a risk threshold `tau` in `(0, 1)`, the action space is
/// `{Abstain} ∪ { Assert { wager: p } : p ∈ (tau, 1] }` and the score is
///
/// ```text
/// S_tau(Abstain, y) = 0
/// S_tau(p, y)       = ((p - tau)^2 + 2 (p - tau) (y - p)) / (1 - tau)^2     p ∈ (tau, 1], y ∈ {0, 1}
/// ```
///
/// This is the Savage representation `S(p, y) = g(p) + g'(p) (y - p)` of the convex
/// function `g(p) = (p - tau)^2 / (1 - tau)^2`, restricted to `p > tau`. With true
/// probability `q`, the expected score of asserting `p` is
///
/// ```text
/// E_q[S_tau(p, Y)] = (p - tau) (2q - p - tau) / (1 - tau)^2
/// ```
///
/// from which three facts follow:
///
/// 1. **Boundary values.** `S_tau(1, 1) = 1`, `S_tau(1, 0) = -(1 + tau) / (1 - tau)`,
///    `S_tau(Abstain, ·) = 0`.
/// 2. **Strict propriety / anti-cowardice.** If `q > tau`, the expectation over the
///    whole action space is uniquely maximized at `p = q`, with value
///    `(q - tau)^2 / (1 - tau)^2 > 0`: abstaining (value `0`) is strictly worse.
/// 3. **Anti-hallucination.** If `q <= tau`, then for every `p ∈ (tau, 1]` the
///    expectation is strictly negative: abstaining is the unique optimum.
///
/// # Assertions at or below `tau`
///
/// `Assert { wager: p }` with `p <= tau` is **outside the action space**. The formula
/// cannot be extended there: for `p < tau` it would *reward* a confident wrong
/// assertion (it scores the negation). Two explicit, documented behaviours exist:
///
/// * [`ThresholdBrierRule::score`] is strict and returns an error for `p <= tau`.
/// * [`ThresholdBrierRule::score_demoting`] is total: it scores `p <= tau` as
///   `Abstain` (`0.0`, the continuous limit `p → tau⁺`), for consumers such as a
///   training reward that need a value for every wire-valid wager. Facts 2 and 3
///   still hold under demotion, with "abstain" read as "abstain or wager `<= tau`".
///
/// # Bit-exact parity
///
/// `score` evaluates exactly
/// `((p - tau) * (p - tau) + 2.0 * (p - tau) * (y - p)) / ((1.0 - tau) * (1.0 - tau))`
/// in IEEE-754 binary64 with that operation order, so a Python mirror using the
/// same expression is bit-identical.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThresholdBrierRule {
    tau: f64,
}

impl ThresholdBrierRule {
    /// Create a rule for risk threshold `tau`, finite and strictly in `(0.0, 1.0)`.
    pub fn new(tau: f64) -> Result<Self, MarainError> {
        require_open_unit("tau", tau)?;
        Ok(Self { tau })
    }

    /// The risk threshold.
    pub const fn tau(&self) -> f64 {
        self.tau
    }

    /// Worst attainable score, `S_tau(1, false) = -(1 + tau) / (1 - tau)`.
    pub fn min_score(&self) -> f64 {
        -(1.0 + self.tau) / (1.0 - self.tau)
    }

    /// Best attainable score, `S_tau(1, true) = 1`.
    pub const fn max_score(&self) -> f64 {
        1.0
    }

    fn formula(&self, p: f64, y: f64) -> f64 {
        let tau = self.tau;
        ((p - tau) * (p - tau) + 2.0 * (p - tau) * (y - p)) / ((1.0 - tau) * (1.0 - tau))
    }

    /// Validate an action against the strict action space, returning the asserted
    /// probability (`None` for `Abstain`).
    fn strict_wager(&self, action: WagerAction) -> Result<Option<f64>, MarainError> {
        match action {
            WagerAction::Abstain => Ok(None),
            WagerAction::Assert { wager } => {
                require_closed_unit("wager", wager)?;
                if wager <= self.tau {
                    return invalid(
                        "wager",
                        format!(
                            "assertion wager {wager} does not exceed tau {}: dominated by abstaining",
                            self.tau
                        ),
                    );
                }
                Ok(Some(wager))
            }
        }
    }

    /// Strict score. `Abstain` scores exactly `0.0`; `Assert { wager: p }` requires
    /// `p` finite in `(tau, 1]` and is an error otherwise.
    pub fn score(&self, action: WagerAction, outcome_correct: bool) -> Result<f64, MarainError> {
        Ok(match self.strict_wager(action)? {
            None => 0.0,
            Some(p) => self.formula(p, if outcome_correct { 1.0 } else { 0.0 }),
        })
    }

    /// Total score: as [`ThresholdBrierRule::score`], except an assertion with
    /// `wager <= tau` is demoted to `Abstain` and scores exactly `0.0`. Non-finite or
    /// out-of-range wagers are still errors.
    pub fn score_demoting(
        &self,
        action: WagerAction,
        outcome_correct: bool,
    ) -> Result<f64, MarainError> {
        match action {
            WagerAction::Assert { wager } => {
                require_closed_unit("wager", wager)?;
                if wager <= self.tau {
                    return Ok(0.0);
                }
                self.score(action, outcome_correct)
            }
            WagerAction::Abstain => Ok(0.0),
        }
    }

    /// Expected strict score `E_q[S_tau(action, Y)]` when the claim is correct with
    /// probability `q` in `[0.0, 1.0]`: `q S(p, 1) + (1 - q) S(p, 0)`.
    pub fn expected_score(&self, action: WagerAction, q: f64) -> Result<f64, MarainError> {
        require_closed_unit("q", q)?;
        Ok(match self.strict_wager(action)? {
            None => 0.0,
            Some(p) => q * self.formula(p, 1.0) + (1.0 - q) * self.formula(p, 0.0),
        })
    }

    /// The expectation-maximizing action for true probability `q`: `Assert { q }` iff
    /// `q > tau`, otherwise `Abstain`.
    pub fn optimal_action(&self, q: f64) -> Result<WagerAction, MarainError> {
        require_closed_unit("q", q)?;
        Ok(if q > self.tau {
            WagerAction::Assert { wager: q }
        } else {
            WagerAction::Abstain
        })
    }
}

/// Score a header's `wager=` against the realized outcome under `rule` (strict).
///
/// The action is [`WagerAction::from_header`]; an asserted wager at or below
/// `rule.tau()` is an error (see [`ThresholdBrierRule::score`]).
pub fn score_header_wager(
    header: &Header,
    outcome_correct: bool,
    rule: &ThresholdBrierRule,
) -> Result<f64, MarainError> {
    rule.score(WagerAction::from_header(header)?, outcome_correct)
}

/// Score a whole frame's wager under `rule` (strict), using
/// [`WagerAction::from_frame`] so every `UNKNOWN` / abstain construct counts.
pub fn score_frame_wager(
    frame: &Frame,
    outcome_correct: bool,
    rule: &ThresholdBrierRule,
) -> Result<f64, MarainError> {
    rule.score(WagerAction::from_frame(frame)?, outcome_correct)
}

// --- Part B: anytime-valid e-value martingale & e-CUSUM --------------------------------------

/// Predictable adaptive bet: a truncated Kelly plug-in driven by an exponentially
/// weighted estimate of the recent rate.
///
/// Before observing `x_t` the monitor holds an estimate `m_{t-1}` computed **only**
/// from `x_1 … x_{t-1}` (`m_0 = mu0`), and bets
///
/// ```text
/// lambda_t = clamp((m_{t-1} - mu0) / (mu0 (1 - mu0)), 0, max_lambda)
/// m_t      = (1 - smoothing) m_{t-1} + smoothing x_t
/// ```
///
/// `lambda_t` is `F_{t-1}`-measurable and lies in `[0, 1/mu0)`, so
/// `E[E_t | F_{t-1}] = 1 + lambda_t (E[x_t | F_{t-1}] - mu0) <= 1` under the null.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptiveBet {
    /// Upper bound on the bet; must satisfy `0 < max_lambda < 1 / mu0`.
    pub max_lambda: f64,
    /// EWMA weight of the newest observation, in `(0.0, 1.0]`.
    pub smoothing: f64,
}

/// How the monitor chooses its bet `lambda_t`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BettingStrategy {
    /// A constant bet `lambda` with `0 < lambda < 1 / mu0`.
    Fixed { lambda: f64 },
    /// A predictable data-dependent bet ([`AdaptiveBet`]).
    Adaptive(AdaptiveBet),
}

/// Result of one [`EValueMonitor::observe`] step.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EValueStep {
    /// The bet `lambda_t` used for this step (chosen before `x_t` was seen).
    pub lambda: f64,
    /// The step e-value `E_t = 1 + lambda_t (x_t - mu0)`.
    pub e_value: f64,
    /// `ln` of the test martingale `prod_{i<=t} E_i`.
    pub log_wealth: f64,
    /// `ln` of the e-CUSUM statistic `R_t = max(1, R_{t-1}) E_t`.
    pub log_ecusum: f64,
    /// `log_wealth >= ln(1 / alpha)` at this step.
    pub martingale_alarm: bool,
    /// `log_ecusum >= ln(1 / alpha)` at this step.
    pub ecusum_alarm: bool,
}

const TREMOR_KINDS: [TremorKind; 5] = [
    TremorKind::ManaNearCeiling,
    TremorKind::RetryPressure,
    TremorKind::RecoveredAbstain,
    TremorKind::CloseInquestSplit,
    TremorKind::SurprisalVariance,
];

const fn kind_index(kind: TremorKind) -> usize {
    match kind {
        TremorKind::ManaNearCeiling => 0,
        TremorKind::RetryPressure => 1,
        TremorKind::RecoveredAbstain => 2,
        TremorKind::CloseInquestSplit => 3,
        TremorKind::SurprisalVariance => 4,
    }
}

/// Anytime-valid e-value monitor for a stream of observations `x_t` in `[0, 1]`
/// (typically a tremor indicator), testing the null `E[x_t | F_{t-1}] <= mu0`.
///
/// Each step forms the betting e-value `E_t = 1 + lambda_t (x_t - mu0)` with a
/// predictable bet `0 <= lambda_t < 1 / mu0`, so `E_t > 0` for every `x_t` in `[0, 1]`
/// and `E[E_t | F_{t-1}] <= 1` under the null. Two statistics are tracked in log space
/// (no underflow or overflow of the wealth itself):
///
/// * **Test martingale** `log_wealth = sum ln E_i`. By Ville's inequality
///   `P_H0(exists t: wealth_t >= 1 / alpha) <= alpha`: the alarm
///   `log_wealth >= ln(1 / alpha)` is valid at every stopping time, with no correction
///   for continuous monitoring.
/// * **e-CUSUM** `log_r_t = max(0, log_r_{t-1}) + ln E_t`: the same wealth process,
///   restarted whenever it falls below `1`. A long clean streak therefore cannot bank
///   a deficit that masks a later shift. This is a change-point detector, not a
///   level-`alpha` test: its guarantee under the null is an average run length of at
///   least `1 / alpha` between alarms.
///
/// # Bet bound
///
/// The safe range for an upward bet is `lambda < 1 / mu0` (the worst case is
/// `x_t = 0`, giving `E_t = 1 - lambda mu0`). The constructor enforces exactly this,
/// requiring `1 - lambda * mu0 > 0` in floating point so `ln E_t` is always finite.
#[derive(Debug, Clone, PartialEq)]
pub struct EValueMonitor {
    subject: String,
    mu0: f64,
    alpha: f64,
    strategy: BettingStrategy,
    fallback_kind: TremorKind,
    estimate: f64,
    log_wealth: f64,
    log_ecusum: f64,
    last_e: f64,
    observations: u64,
    tremors: u64,
    kind_counts: [u64; 5],
    first_martingale_alarm: Option<u64>,
    first_ecusum_alarm: Option<u64>,
}

impl EValueMonitor {
    /// Create a monitor bound to `subject` (the `@strain` subject it will report).
    ///
    /// * `subject` — non-empty, at most `MAX_TREMOR_FIELD_BYTES` bytes, no control
    ///   characters.
    /// * `mu0` — null baseline rate, strictly in `(0.0, 1.0)`.
    /// * `alpha` — significance level, strictly in `(0.0, 1.0)`.
    /// * `strategy` — a fixed bet or an [`AdaptiveBet`]; its bound must satisfy
    ///   `0 < lambda < 1 / mu0`.
    pub fn new(
        subject: impl Into<String>,
        mu0: f64,
        alpha: f64,
        strategy: BettingStrategy,
    ) -> Result<Self, MarainError> {
        let subject = subject.into();
        if subject.trim().is_empty()
            || subject.len() > MAX_TREMOR_FIELD_BYTES
            || subject.chars().any(char::is_control)
        {
            return invalid(
                "subject",
                "must be non-blank, within the tremor field cap, and free of control characters",
            );
        }
        require_open_unit("mu0", mu0)?;
        require_open_unit("alpha", alpha)?;
        let bound = match strategy {
            BettingStrategy::Fixed { lambda } => lambda,
            BettingStrategy::Adaptive(bet) => {
                if !bet.smoothing.is_finite() || bet.smoothing <= 0.0 || bet.smoothing > 1.0 {
                    return invalid(
                        "smoothing",
                        format!("must be finite and in (0.0, 1.0], got {}", bet.smoothing),
                    );
                }
                bet.max_lambda
            }
        };
        if !bound.is_finite() || bound <= 0.0 || 1.0 - bound * mu0 <= 0.0 {
            return invalid(
                "lambda",
                format!("must be finite and satisfy 0 < lambda < 1 / mu0, got {bound}"),
            );
        }
        Ok(Self {
            subject,
            mu0,
            alpha,
            strategy,
            fallback_kind: TremorKind::SurprisalVariance,
            estimate: mu0,
            log_wealth: 0.0,
            log_ecusum: 0.0,
            last_e: 1.0,
            observations: 0,
            tremors: 0,
            kind_counts: [0; 5],
            first_martingale_alarm: None,
            first_ecusum_alarm: None,
        })
    }

    /// Set the `top_kind` reported by [`EValueMonitor::to_strain`] when the score is
    /// positive but no observation carried a [`Tremor`] record (default
    /// `SurprisalVariance`).
    pub fn with_fallback_kind(mut self, kind: TremorKind) -> Self {
        self.fallback_kind = kind;
        self
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub const fn mu0(&self) -> f64 {
        self.mu0
    }

    pub const fn alpha(&self) -> f64 {
        self.alpha
    }

    /// The alarm threshold `ln(1 / alpha)` shared by both statistics.
    pub fn log_threshold(&self) -> f64 {
        -self.alpha.ln()
    }

    pub const fn log_wealth(&self) -> f64 {
        self.log_wealth
    }

    pub const fn log_ecusum(&self) -> f64 {
        self.log_ecusum
    }

    /// The most recent step e-value (`1.0` before any observation).
    pub const fn last_e_value(&self) -> f64 {
        self.last_e
    }

    pub const fn observations(&self) -> u64 {
        self.observations
    }

    /// Observations with `x > 0`.
    pub const fn tremors(&self) -> u64 {
        self.tremors
    }

    /// 1-based index of the first step at which the test martingale alarmed, if any.
    /// Latched: Ville's inequality bounds the probability this is ever `Some`.
    pub const fn first_martingale_alarm(&self) -> Option<u64> {
        self.first_martingale_alarm
    }

    /// 1-based index of the first step at which the e-CUSUM alarmed, if any.
    pub const fn first_ecusum_alarm(&self) -> Option<u64> {
        self.first_ecusum_alarm
    }

    /// The bet that **will** be applied to the next observation. It depends only on
    /// past observations (it is predictable), which is what makes the wealth process
    /// a supermartingale under the null.
    pub fn next_bet(&self) -> f64 {
        match self.strategy {
            BettingStrategy::Fixed { lambda } => lambda,
            BettingStrategy::Adaptive(bet) => {
                let kelly = (self.estimate - self.mu0) / (self.mu0 * (1.0 - self.mu0));
                kelly.clamp(0.0, bet.max_lambda)
            }
        }
    }

    /// Fold in one observation `x` (finite, in `[0.0, 1.0]`).
    pub fn observe(&mut self, x: f64) -> Result<EValueStep, MarainError> {
        require_closed_unit("x", x)?;
        let lambda = self.next_bet();
        let increment = lambda * (x - self.mu0);
        let e_value = 1.0 + increment;
        let log_e = increment.ln_1p();
        self.log_wealth += log_e;
        self.log_ecusum = self.log_ecusum.max(0.0) + log_e;
        self.last_e = e_value;
        self.observations = self.observations.saturating_add(1);
        if x > 0.0 {
            self.tremors = self.tremors.saturating_add(1);
        }
        if let BettingStrategy::Adaptive(bet) = self.strategy {
            self.estimate = (1.0 - bet.smoothing) * self.estimate + bet.smoothing * x;
        }
        let threshold = self.log_threshold();
        let martingale_alarm = self.log_wealth >= threshold;
        let ecusum_alarm = self.log_ecusum >= threshold;
        if martingale_alarm && self.first_martingale_alarm.is_none() {
            self.first_martingale_alarm = Some(self.observations);
        }
        if ecusum_alarm && self.first_ecusum_alarm.is_none() {
            self.first_ecusum_alarm = Some(self.observations);
        }
        Ok(EValueStep {
            lambda,
            e_value,
            log_wealth: self.log_wealth,
            log_ecusum: self.log_ecusum,
            martingale_alarm,
            ecusum_alarm,
        })
    }

    /// Fold in one run: `x = 1.0` if a tremor was observed, else `0.0`.
    ///
    /// When a [`Tremor`] record is supplied its kind is tallied for
    /// [`EValueMonitor::to_strain`]'s `top_kind`, and it is validated fail-closed:
    /// `value` (and `baseline`, when present) must be finite and non-negative, and a
    /// record must not accompany `tremor_observed == false`.
    ///
    /// `Tremor::baseline` is the per-model baseline of the tremor's *observable value*,
    /// not of the tremor *rate*, so it is deliberately not compared with `mu0`.
    pub fn observe_tremor(
        &mut self,
        tremor_observed: bool,
        tremor: Option<&Tremor>,
    ) -> Result<EValueStep, MarainError> {
        if let Some(t) = tremor {
            if !tremor_observed {
                return invalid(
                    "tremor",
                    "a tremor record was supplied for a run with no tremor",
                );
            }
            if !t.value.is_finite() || t.value < 0.0 {
                return invalid("tremor.value", "must be finite and non-negative");
            }
            if t.baseline.is_some_and(|b| !b.is_finite() || b < 0.0) {
                return invalid("tremor.baseline", "must be finite and non-negative");
            }
        }
        let step = self.observe(if tremor_observed { 1.0 } else { 0.0 })?;
        if let Some(t) = tremor {
            let slot = &mut self.kind_counts[kind_index(t.kind)];
            *slot = slot.saturating_add(1);
        }
        Ok(step)
    }

    /// The strain score `1 - exp(-max(log_ecusum, 0))`, in `[0.0, 1.0]`.
    ///
    /// It is `0.0` at the e-CUSUM floor `R = 1`, strictly increasing in the evidence
    /// of drift, and reaches `1 - alpha` exactly when `R = 1 / alpha` (the alarm).
    pub fn strain_score(&self) -> f64 {
        (1.0 - (-self.log_ecusum.max(0.0)).exp()).clamp(0.0, 1.0)
    }

    /// Project the monitor into a wire-valid [`Strain`].
    ///
    /// * `score` = [`EValueMonitor::strain_score`].
    /// * `trend` = `Rising` if the last e-value exceeds `1 + 1e-12`, `Cooling` if it
    ///   is below `1 - 1e-12`, else `Steady` — except that the wire invariant forces
    ///   `Steady` whenever `score == 0.0`.
    /// * `window` = observations so far, clamped to `1..=MAX_STRAIN_WINDOW`;
    ///   `tremor_count` = observations with `x > 0`, clamped to `window`.
    /// * `top_kind` = the most frequent [`TremorKind`] seen via
    ///   [`EValueMonitor::observe_tremor`] (ties to the earliest-declared kind), or
    ///   the fallback kind; absent whenever `score == 0.0`, as the wire requires.
    ///
    /// The result always satisfies the `@strain` encoder invariants.
    pub fn to_strain(&self) -> Strain {
        let window = self.observations.clamp(1, u64::from(MAX_STRAIN_WINDOW)) as u32;
        let tremor_count = self.tremors.min(u64::from(window)) as u32;
        let score = if tremor_count == 0 {
            0.0
        } else {
            self.strain_score()
        };
        let (trend, top_kind) = if score == 0.0 {
            (StrainTrend::Steady, None)
        } else {
            let trend = if self.last_e > 1.0 + 1e-12 {
                StrainTrend::Rising
            } else if self.last_e < 1.0 - 1e-12 {
                StrainTrend::Cooling
            } else {
                StrainTrend::Steady
            };
            let mut top: Option<(TremorKind, u64)> = None;
            for kind in TREMOR_KINDS {
                let count = self.kind_counts[kind_index(kind)];
                if count > 0 && top.is_none_or(|(_, best)| count > best) {
                    top = Some((kind, count));
                }
            }
            (
                trend,
                Some(top.map_or(self.fallback_kind, |(kind, _)| kind)),
            )
        };
        Strain {
            subject: self.subject.clone(),
            score,
            trend,
            window,
            tremor_count,
            top_kind,
        }
    }
}

// --- Part C: conformal risk control ---------------------------------------------------------

/// One calibration example: the model's confidence and the loss that auto-settling
/// it would have incurred.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConformalSample {
    pub confidence: f64,
    pub loss: f64,
}

/// Decision of a [`ConformalRiskGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateDecision {
    /// Confidence clears the calibrated threshold: settle automatically.
    AutoSettle,
    /// Escalate to a held outcome for review (incurs zero loss).
    EscalateToHeld,
}

/// Conformal risk control gate (Angelopoulos, Bates, Fisch, Lei & Schuster).
///
/// For a threshold `lambda`, a case auto-settles iff `confidence >= lambda` (incurring
/// its `loss` in `[0, B]`) and is otherwise escalated (incurring `0`). The empirical
/// risk `R_n(lambda) = (1/n) sum loss_i [confidence_i >= lambda]` is non-increasing in
/// `lambda`, and the calibrated threshold is
///
/// ```text
/// lambda_hat = inf { lambda : n/(n+1) R_n(lambda) + B/(n+1) <= alpha }
/// ```
///
/// If the calibration samples and the test case are exchangeable, the expected loss
/// of the gated test case is at most `alpha` — in finite samples, for any
/// distribution.
///
/// # Threshold representation
///
/// `R_n` only changes at calibration confidences, so the feasible set is searched
/// over the sorted unique confidences plus the sentinel `+inf` (`R_n(+inf) = 0`).
/// [`ConformalRiskGate::threshold`] is the **smallest feasible candidate**, and
/// `decide` auto-settles iff `confidence >= threshold`. On every calibration
/// confidence this agrees with the infimum rule; between and below calibration
/// confidences it escalates, which is at least as conservative and so preserves the
/// guarantee.
///
/// # Fail-closed invariant
///
/// If `n == 0`, or `B / (n + 1) > alpha`, or no calibration confidence is feasible,
/// the threshold is `f64::INFINITY` and every decision is `EscalateToHeld`: the gate
/// never auto-settles without statistical support.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConformalRiskGate {
    threshold: f64,
    alpha: f64,
    max_loss: f64,
    n: usize,
}

impl ConformalRiskGate {
    /// Calibrate a gate at target risk `alpha` (finite, `> 0`) for losses bounded by
    /// `max_loss` (finite, `> 0`). Every sample must have a finite `confidence` and a
    /// finite `loss` in `[0.0, max_loss]`.
    pub fn calibrate(
        samples: &[ConformalSample],
        alpha: f64,
        max_loss: f64,
    ) -> Result<Self, MarainError> {
        if !alpha.is_finite() || alpha <= 0.0 {
            return invalid("alpha", format!("must be finite and > 0.0, got {alpha}"));
        }
        if !max_loss.is_finite() || max_loss <= 0.0 {
            return invalid(
                "max_loss",
                format!("must be finite and > 0.0, got {max_loss}"),
            );
        }
        for s in samples {
            if !s.confidence.is_finite() {
                return invalid("sample.confidence", "must be finite");
            }
            if !s.loss.is_finite() || s.loss < 0.0 || s.loss > max_loss {
                return invalid(
                    "sample.loss",
                    format!("must be finite and in [0.0, max_loss], got {}", s.loss),
                );
            }
        }
        let n = samples.len();
        let denom = n as f64 + 1.0;
        let mut threshold = f64::INFINITY;
        if n > 0 && max_loss / denom <= alpha {
            let mut sorted: Vec<ConformalSample> = samples.to_vec();
            sorted.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));
            // Walk candidates from the highest confidence down. `settled_loss` is the
            // total loss of every sample at or above the candidate, so the bound
            // `n/(n+1) R_n + B/(n+1)` equals `(settled_loss + B) / (n + 1)`. It is
            // non-decreasing as the candidate falls, so stop at the first failure.
            let mut settled_loss = 0.0_f64;
            let mut i = 0;
            while i < n {
                let candidate = sorted[i].confidence;
                let mut j = i;
                while j < n && sorted[j].confidence == candidate {
                    settled_loss += sorted[j].loss;
                    j += 1;
                }
                if (settled_loss + max_loss) / denom > alpha {
                    break;
                }
                threshold = candidate;
                i = j;
            }
        }
        Ok(Self {
            threshold,
            alpha,
            max_loss,
            n,
        })
    }

    /// The calibrated threshold (`f64::INFINITY` when the gate always escalates).
    pub const fn threshold(&self) -> f64 {
        self.threshold
    }

    pub const fn alpha(&self) -> f64 {
        self.alpha
    }

    pub const fn max_loss(&self) -> f64 {
        self.max_loss
    }

    /// Number of calibration samples.
    pub const fn calibration_size(&self) -> usize {
        self.n
    }

    /// True when no confidence can auto-settle.
    pub const fn always_escalates(&self) -> bool {
        self.threshold.is_infinite()
    }

    /// Decide one case. `confidence` must be finite (`NaN` and `±inf` are errors, so an
    /// infinite confidence can never match the infinite fail-closed threshold).
    pub fn decide(&self, confidence: f64) -> Result<GateDecision, MarainError> {
        if !confidence.is_finite() {
            return invalid("confidence", format!("must be finite, got {confidence}"));
        }
        Ok(if confidence >= self.threshold {
            GateDecision::AutoSettle
        } else {
            GateDecision::EscalateToHeld
        })
    }
}

/// Split-conformal quantile: the `k`-th smallest nonconformity score with
/// `k = ceil((n + 1) (1 - alpha))`.
///
/// If the calibration scores and a test score are exchangeable, the test score is at
/// most the returned value with probability at least `1 - alpha`. Returns
/// `f64::INFINITY` (fail closed: the prediction set is everything) when `n == 0` or
/// `k > n`. Scores must be finite and `alpha` strictly in `(0.0, 1.0)`.
///
/// `k` is computed in binary64; when `(n + 1) (1 - alpha)` is an integer in exact
/// arithmetic, rounding can only push `k` up by one, which is the conservative side.
pub fn split_conformal_quantile(
    nonconformity_scores: &[f64],
    alpha: f64,
) -> Result<f64, MarainError> {
    require_open_unit("alpha", alpha)?;
    if nonconformity_scores.iter().any(|s| !s.is_finite()) {
        return invalid("nonconformity_scores", "every score must be finite");
    }
    let n = nonconformity_scores.len();
    let k = ((n as f64 + 1.0) * (1.0 - alpha)).ceil();
    if n == 0 || k > n as f64 {
        return Ok(f64::INFINITY);
    }
    let k = (k as usize).max(1);
    let mut sorted = nonconformity_scores.to_vec();
    sorted.sort_by(f64::total_cmp);
    Ok(sorted[k - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_boundary_values() {
        let rule = ThresholdBrierRule::new(0.5).unwrap();
        assert_eq!(rule.score(WagerAction::Abstain, true), Ok(0.0));
        assert_eq!(rule.score(WagerAction::Abstain, false), Ok(0.0));
        assert_eq!(
            rule.score(WagerAction::Assert { wager: 1.0 }, true),
            Ok(1.0)
        );
        assert_eq!(
            rule.score(WagerAction::Assert { wager: 1.0 }, false),
            Ok(-3.0)
        );
        assert_eq!(rule.min_score(), -3.0);
        assert!(
            rule.score(WagerAction::Assert { wager: 0.5 }, true)
                .is_err()
        );
        assert_eq!(
            rule.score_demoting(WagerAction::Assert { wager: 0.5 }, false),
            Ok(0.0)
        );
    }

    #[test]
    fn monitor_rejects_unsafe_bets() {
        let fixed = |mu0, lambda| {
            EValueMonitor::new("s", mu0, 0.05, BettingStrategy::Fixed { lambda }).is_ok()
        };
        assert!(fixed(0.05, 1.0));
        assert!(fixed(0.05, 19.9));
        assert!(!fixed(0.05, 20.0));
        // For mu0 > 1/2 the bound 1/mu0 is tighter than 1/(1 - mu0).
        assert!(fixed(0.9, 1.1));
        assert!(!fixed(0.9, 5.0));
        assert!(!fixed(0.05, 0.0));
        assert!(!fixed(0.05, f64::NAN));
    }

    #[test]
    fn empty_monitor_projects_a_valid_zero_strain() {
        let m =
            EValueMonitor::new("s", 0.05, 0.05, BettingStrategy::Fixed { lambda: 1.0 }).unwrap();
        let strain = m.to_strain();
        assert_eq!(strain.score, 0.0);
        assert_eq!(strain.window, 1);
        assert_eq!(strain.tremor_count, 0);
        assert_eq!(strain.trend, StrainTrend::Steady);
        assert_eq!(strain.top_kind, None);
    }

    #[test]
    fn quantile_order_statistic() {
        let scores = [5.0, 1.0, 4.0, 2.0, 3.0, 9.0, 8.0, 7.0, 6.0];
        assert_eq!(split_conformal_quantile(&scores, 0.5), Ok(5.0));
        assert_eq!(split_conformal_quantile(&scores, 0.05), Ok(f64::INFINITY));
        assert_eq!(split_conformal_quantile(&[], 0.5), Ok(f64::INFINITY));
    }
}
