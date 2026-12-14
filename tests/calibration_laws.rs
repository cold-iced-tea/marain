//! Wave 4 calibration law suite: strict propriety of the threshold-shifted Brier rule,
//! anytime validity of the e-value monitor, and finite-sample conformal risk control.

use marain::{
    AdaptiveBet, BettingStrategy, ConformalRiskGate, ConformalSample, E_INVALID_CALIBRATION,
    EValueMonitor, Frame, FrameBody, GateDecision, Header, Illocution, MarainError, Marker,
    StrainTrend, ThresholdBrierRule, Tremor, TremorKind, WagerAction, decode, decode_binary,
    decode_strain_line, encode_binary, encode_strain_line, is_valid_symbolic_error_code,
    score_frame_wager, score_header_wager, split_conformal_quantile, try_encode,
};

/// SplitMix64: deterministic, dependency-free PRNG.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)` with 53 random bits.
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn bernoulli(&mut self, p: f64) -> bool {
        self.unit() < p
    }
}

fn assert_invalid<T: std::fmt::Debug>(result: Result<T, MarainError>, expected_field: &str) {
    let err = result.expect_err("must fail closed");
    assert_eq!(err.code(), E_INVALID_CALIBRATION, "{err}");
    assert!(is_valid_symbolic_error_code(err.code()));
    assert!(err.to_string().starts_with(E_INVALID_CALIBRATION), "{err}");
    let MarainError::InvalidCalibration { field, .. } = err else {
        panic!("expected InvalidCalibration");
    };
    assert_eq!(field, expected_field);
}

fn assert_close(actual: f64, expected: f64, tol: f64) {
    assert!(
        (actual - expected).abs() <= tol,
        "actual {actual:?} vs expected {expected:?} (tol {tol:e})"
    );
}

const TAUS: [f64; 4] = [0.25, 0.5, 0.75, 0.9];

fn assert_p(p: f64) -> WagerAction {
    WagerAction::Assert { wager: p }
}

// --- Part A: ThresholdBrierRule ----------------------------------------------------------------

#[test]
fn rule_rejects_invalid_thresholds_and_wagers() {
    for tau in [
        0.0,
        1.0,
        -0.1,
        1.1,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0,
    ] {
        assert_invalid(ThresholdBrierRule::new(tau), "tau");
    }
    let rule = ThresholdBrierRule::new(0.5).unwrap();
    assert_eq!(rule.tau(), 0.5);
    for wager in [f64::NAN, f64::INFINITY, -0.01, 1.01, -1.0, 2.0] {
        assert_invalid(WagerAction::assert(wager), "wager");
        // Public enum fields bypass the constructor, so every entry point re-validates.
        for outcome in [true, false] {
            assert_invalid(rule.score(assert_p(wager), outcome), "wager");
            assert_invalid(rule.score_demoting(assert_p(wager), outcome), "wager");
        }
        assert_invalid(rule.expected_score(assert_p(wager), 0.5), "wager");
    }
    for q in [f64::NAN, -0.1, 1.1, f64::INFINITY] {
        assert_invalid(rule.expected_score(assert_p(0.8), q), "q");
        assert_invalid(rule.optimal_action(q), "q");
    }
}

#[test]
fn rule_exact_boundary_values() {
    for tau in TAUS {
        let rule = ThresholdBrierRule::new(tau).unwrap();
        for outcome in [true, false] {
            let abstain = rule.score(WagerAction::Abstain, outcome).unwrap();
            assert!(abstain == 0.0 && abstain.is_sign_positive(), "exact +0.0");
            assert_eq!(rule.score_demoting(WagerAction::Abstain, outcome), Ok(0.0));
        }
        assert_eq!(rule.score(assert_p(1.0), true), Ok(1.0), "tau={tau}");
        assert_eq!(rule.max_score(), 1.0);
        let worst = rule.score(assert_p(1.0), false).unwrap();
        assert_close(worst, -(1.0 + tau) / (1.0 - tau), 1e-12);
        assert_eq!(rule.min_score(), -(1.0 + tau) / (1.0 - tau));

        // p <= tau is outside the action space: strict errors, demoting scores zero.
        for p in [0.0, tau / 2.0, tau - 1e-9, tau] {
            for outcome in [true, false] {
                assert_invalid(rule.score(assert_p(p), outcome), "wager");
                assert_eq!(rule.score_demoting(assert_p(p), outcome), Ok(0.0));
            }
            assert_invalid(rule.expected_score(assert_p(p), 0.9), "wager");
        }
        // Just above tau the score is continuous with the abstention floor.
        let p = tau + 1e-9;
        assert!(rule.score(assert_p(p), true).unwrap() > 0.0);
        assert!(rule.score(assert_p(p), false).unwrap() < 0.0);
        assert_close(rule.score(assert_p(p), true).unwrap(), 0.0, 1e-6);
        // Every score lies in [min_score, max_score]; correct beats incorrect.
        for i in 1..=1000 {
            let p = tau + (1.0 - tau) * f64::from(i) / 1000.0;
            let (hit, miss) = (
                rule.score(assert_p(p), true).unwrap(),
                rule.score(assert_p(p), false).unwrap(),
            );
            assert!(hit > 0.0 && hit <= 1.0, "tau={tau} p={p} hit={hit}");
            assert!(miss < 0.0 && miss >= rule.min_score() - 1e-12, "{miss}");
            assert_eq!(rule.score_demoting(assert_p(p), true), Ok(hit));
        }
    }
}

/// Reference vectors mirrored by the Exp 57 Python GRPO reward. Each row is
/// `(tau, wager, score_if_correct, score_if_incorrect)`.
const REFERENCE_VECTORS: [(f64, f64, f64, f64); 6] = [
    (0.5, 0.8, 0.84, -1.56),
    (0.75, 0.9, 0.84, -3.96),
    (0.9, 0.95, 0.75, -9.25),
    (0.25, 0.6, 161.0 / 225.0, -119.0 / 225.0),
    (0.5, 1.0, 1.0, -3.0),
    (0.9, 1.0, 1.0, -19.0),
];

#[test]
fn rule_reference_vectors_to_1e12() {
    for (tau, p, hit, miss) in REFERENCE_VECTORS {
        let rule = ThresholdBrierRule::new(tau).unwrap();
        let got_hit = rule.score(assert_p(p), true).unwrap();
        let got_miss = rule.score(assert_p(p), false).unwrap();
        println!("tau={tau} wager={p} correct={got_hit:.15} incorrect={got_miss:.15}");
        assert_close(got_hit, hit, 1e-12);
        assert_close(got_miss, miss, 1e-12);
        // Bit-exact agreement with the documented expression and operation order.
        for (y, got) in [(1.0, got_hit), (0.0, got_miss)] {
            let mirror =
                ((p - tau) * (p - tau) + 2.0 * (p - tau) * (y - p)) / ((1.0 - tau) * (1.0 - tau));
            assert_eq!(got.to_bits(), mirror.to_bits());
        }
    }
}

#[test]
fn rule_expected_score_matches_closed_form() {
    for tau in TAUS {
        let rule = ThresholdBrierRule::new(tau).unwrap();
        for qi in 0..=100 {
            let q = f64::from(qi) / 100.0;
            assert_eq!(rule.expected_score(WagerAction::Abstain, q), Ok(0.0));
            for pi in 1..=200 {
                let p = tau + (1.0 - tau) * f64::from(pi) / 200.0;
                let expected = rule.expected_score(assert_p(p), q).unwrap();
                let closed = (p - tau) * (2.0 * q - p - tau) / ((1.0 - tau) * (1.0 - tau));
                assert_close(expected, closed, 1e-11);
            }
        }
    }
}

/// Strict propriety + anti-cowardice: for `q > tau` the expected score over
/// `{Abstain} ∪ (tau, 1]` is uniquely maximized at `p = q`, with value
/// `(q - tau)^2 / (1 - tau)^2 > 0`.
#[test]
fn rule_strict_propriety_and_anti_cowardice() {
    for tau in TAUS {
        let rule = ThresholdBrierRule::new(tau).unwrap();
        for qi in 1..=99 {
            let q = f64::from(qi) / 100.0;
            if q <= tau {
                continue;
            }
            let peak = rule.expected_score(assert_p(q), q).unwrap();
            assert_close(
                peak,
                (q - tau) * (q - tau) / ((1.0 - tau) * (1.0 - tau)),
                1e-12,
            );
            assert!(
                peak > 0.0,
                "asserting at q={q} must beat abstaining (tau={tau})"
            );
            assert_eq!(rule.optimal_action(q), Ok(assert_p(q)));
            // Dense grid of 2000 alternatives across (tau, 1].
            for pi in 1..=2000 {
                let p = tau + (1.0 - tau) * f64::from(pi) / 2000.0;
                let other = rule.expected_score(assert_p(p), q).unwrap();
                let gap = (p - q) * (p - q) / ((1.0 - tau) * (1.0 - tau));
                // The shortfall is exactly the squared distance: strictly positive off-peak.
                assert_close(peak - other, gap, 1e-10);
                if (p - q).abs() > 1e-9 {
                    assert!(other < peak, "tau={tau} q={q} p={p}: {other} !< {peak}");
                }
            }
            // The total (demoting) rule has the same unique maximizer.
            for pi in 0..=100 {
                let p = f64::from(pi) / 100.0;
                let demoted = q * rule.score_demoting(assert_p(p), true).unwrap()
                    + (1.0 - q) * rule.score_demoting(assert_p(p), false).unwrap();
                if (p - q).abs() > 1e-9 {
                    assert!(demoted < peak);
                }
            }
        }
    }
}

/// Anti-hallucination: for `q < tau` (and at `q == tau`), every assertion in
/// `(tau, 1]` has strictly negative expectation, so abstaining is strictly optimal.
#[test]
fn rule_anti_hallucination() {
    for tau in TAUS {
        let rule = ThresholdBrierRule::new(tau).unwrap();
        let mut checked = 0;
        for qi in 1..=99 {
            let q = f64::from(qi) / 100.0;
            if q > tau {
                continue;
            }
            assert_eq!(rule.optimal_action(q), Ok(WagerAction::Abstain));
            for pi in 1..=2000 {
                let p = tau + (1.0 - tau) * f64::from(pi) / 2000.0;
                let expected = rule.expected_score(assert_p(p), q).unwrap();
                assert!(
                    expected < 0.0,
                    "tau={tau} q={q} p={p}: asserting must lose, got {expected}"
                );
                checked += 1;
            }
            // Under demotion no wager at all beats abstaining.
            for pi in 0..=100 {
                let p = f64::from(pi) / 100.0;
                let demoted = q * rule.score_demoting(assert_p(p), true).unwrap()
                    + (1.0 - q) * rule.score_demoting(assert_p(p), false).unwrap();
                assert!(demoted <= 0.0);
            }
        }
        assert!(checked > 0);
    }
}

/// Monte Carlo confirmation that realized average scores track the expectation, so
/// the theorems are about the implemented `score`, not only `expected_score`.
#[test]
fn rule_monte_carlo_average_matches_expectation() {
    let rule = ThresholdBrierRule::new(0.75).unwrap();
    let mut rng = Rng(0x5C0_4E00_0000_0057);
    let n = 200_000;
    for (q, p) in [(0.9, 0.9), (0.9, 0.99), (0.6, 0.8), (0.95, 0.8)] {
        let mut total = 0.0;
        for _ in 0..n {
            total += rule.score(assert_p(p), rng.bernoulli(q)).unwrap();
        }
        let mean = total / f64::from(n);
        let expected = rule.expected_score(assert_p(p), q).unwrap();
        assert_close(mean, expected, 0.03);
    }
}

#[test]
fn header_and_frame_wager_bridges() {
    let rule = ThresholdBrierRule::new(0.5).unwrap();
    let header = |wager: Option<f64>| {
        let mut h = Header::new("w4").with_illocution(Illocution::Assert);
        h.wager = wager;
        h
    };
    // Absent or zero wager is an abstention: exact zero either way.
    for wager in [None, Some(0.0)] {
        for outcome in [true, false] {
            assert_eq!(score_header_wager(&header(wager), outcome, &rule), Ok(0.0));
        }
        assert_eq!(
            WagerAction::from_header(&header(wager)),
            Ok(WagerAction::Abstain)
        );
    }
    assert_close(
        score_header_wager(&header(Some(0.8)), true, &rule).unwrap(),
        0.84,
        1e-12,
    );
    assert_close(
        score_header_wager(&header(Some(0.8)), false, &rule).unwrap(),
        -1.56,
        1e-12,
    );
    for bad in [f64::NAN, f64::INFINITY, -0.2, 1.2] {
        assert_invalid(
            score_header_wager(&header(Some(bad)), true, &rule),
            "header.wager",
        );
    }
    // A wire-valid wager at or below tau is a dominated assertion: strict error.
    assert_invalid(score_header_wager(&header(Some(0.3)), true, &rule), "wager");
    assert_invalid(score_header_wager(&header(Some(0.5)), true, &rule), "wager");

    // Abstaining headers must carry zero wager.
    let mut petition = header(Some(0.9));
    petition.illocution = Some(Illocution::Petition);
    assert_invalid(score_header_wager(&petition, true, &rule), "header.wager");
    petition.wager = None;
    assert_eq!(score_header_wager(&petition, false, &rule), Ok(0.0));
    let mut quarantined = header(Some(0.9));
    quarantined.quarantined = Some(2);
    assert_invalid(
        score_header_wager(&quarantined, true, &rule),
        "header.wager",
    );

    // Frame bridge: the wager survives the wire and scores identically after decode.
    let frame = Frame {
        header: header(Some(0.8)),
        body: FrameBody::Empty,
        markers: vec![],
    };
    let decoded = decode(&try_encode(&frame).unwrap()).unwrap();
    assert_eq!(decoded, frame);
    assert_eq!(
        decode_binary(&encode_binary(&frame).unwrap()).unwrap(),
        frame
    );
    assert_eq!(
        score_frame_wager(&decoded, true, &rule),
        score_header_wager(&frame.header, true, &rule)
    );
    assert_eq!(frame.effective_wager(), 0.8);
    // An UNKNOWN / abstain frame (here: an @unknown marker) with a positive wager is a
    // contradiction the header alone cannot see.
    let abstain = Frame {
        markers: vec![Marker::Unknown {
            scope: "calls".into(),
            direction: None,
            kind: None,
        }],
        ..frame.clone()
    };
    assert!(abstain.is_unknown_abstain());
    assert_invalid(score_frame_wager(&abstain, true, &rule), "header.wager");
    let mut zeroed = abstain;
    zeroed.header.wager = None;
    assert_eq!(score_frame_wager(&zeroed, false, &rule), Ok(0.0));
}

// --- Part B: EValueMonitor ---------------------------------------------------------------------

const MU0: f64 = 0.05;
const ALPHA: f64 = 0.05;

fn fixed(lambda: f64) -> BettingStrategy {
    BettingStrategy::Fixed { lambda }
}

fn adaptive() -> BettingStrategy {
    BettingStrategy::Adaptive(AdaptiveBet {
        max_lambda: 8.0,
        smoothing: 0.1,
    })
}

fn monitor(strategy: BettingStrategy) -> EValueMonitor {
    EValueMonitor::new("src/auth.rs:verify", MU0, ALPHA, strategy).unwrap()
}

fn tremor(kind: TremorKind) -> Tremor {
    Tremor {
        kind,
        subject: "run-1".into(),
        value: 0.91,
        aspect_digest: None,
        run_id: None,
        model: None,
        baseline: Some(0.8),
    }
}

#[test]
fn monitor_rejects_invalid_parameters_and_observations() {
    let new =
        |subject: &str, mu0, alpha, strategy| EValueMonitor::new(subject, mu0, alpha, strategy);
    for bad in [0.0, 1.0, -0.5, 1.5, f64::NAN, f64::INFINITY] {
        assert_invalid(new("s", bad, ALPHA, fixed(1.0)), "mu0");
        assert_invalid(new("s", MU0, bad, fixed(1.0)), "alpha");
    }
    for subject in ["", "   ", "a\nb"] {
        assert_invalid(new(subject, MU0, ALPHA, fixed(1.0)), "subject");
    }
    assert_invalid(new(&"x".repeat(513), MU0, ALPHA, fixed(1.0)), "subject");
    // Bets must keep E_t > 0 at x = 0: 0 < lambda < 1 / mu0 = 20.
    for lambda in [0.0, -1.0, 20.0, 25.0, f64::NAN, f64::INFINITY] {
        assert_invalid(new("s", MU0, ALPHA, fixed(lambda)), "lambda");
        let bet = AdaptiveBet {
            max_lambda: lambda,
            smoothing: 0.1,
        };
        assert_invalid(
            new("s", MU0, ALPHA, BettingStrategy::Adaptive(bet)),
            "lambda",
        );
    }
    // For mu0 > 1/2 the binding constraint is 1/mu0, not 1/(1 - mu0).
    assert_invalid(new("s", 0.9, ALPHA, fixed(5.0)), "lambda");
    assert!(new("s", 0.9, ALPHA, fixed(1.1)).is_ok());
    for smoothing in [0.0, -0.1, 1.5, f64::NAN] {
        let bet = AdaptiveBet {
            max_lambda: 4.0,
            smoothing,
        };
        assert_invalid(
            new("s", MU0, ALPHA, BettingStrategy::Adaptive(bet)),
            "smoothing",
        );
    }

    let mut m = monitor(fixed(4.0));
    let before = m.clone();
    for x in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
        assert_invalid(m.observe(x), "x");
    }
    assert_invalid(
        m.observe_tremor(false, Some(&tremor(TremorKind::RetryPressure))),
        "tremor",
    );
    let mut bad_value = tremor(TremorKind::RetryPressure);
    bad_value.value = f64::NAN;
    assert_invalid(m.observe_tremor(true, Some(&bad_value)), "tremor.value");
    let mut bad_baseline = tremor(TremorKind::RetryPressure);
    bad_baseline.baseline = Some(-1.0);
    assert_invalid(
        m.observe_tremor(true, Some(&bad_baseline)),
        "tremor.baseline",
    );
    assert_eq!(
        m, before,
        "a rejected observation must not change any state"
    );
}

#[test]
fn monitor_step_arithmetic_is_exact() {
    let mut m = monitor(fixed(4.0));
    assert_eq!(m.log_threshold(), -ALPHA.ln());
    assert_eq!(m.last_e_value(), 1.0);
    let hit = m.observe(1.0).unwrap();
    assert_eq!(hit.lambda, 4.0);
    assert_close(hit.e_value, 1.0 + 4.0 * 0.95, 1e-15);
    assert_close(hit.log_wealth, 4.8_f64.ln(), 1e-12);
    assert_close(hit.log_ecusum, 4.8_f64.ln(), 1e-12);
    let miss = m.observe(0.0).unwrap();
    assert_close(miss.e_value, 0.8, 1e-15);
    assert_close(miss.log_wealth, (4.8_f64 * 0.8).ln(), 1e-12);
    assert!(!miss.martingale_alarm && !miss.ecusum_alarm);
    // A fractional observation exactly at the baseline is a fair bet: E = 1.
    let fair = m.observe(MU0).unwrap();
    assert_eq!(fair.e_value, 1.0);
    assert_eq!(fair.log_wealth, miss.log_wealth);
    assert_eq!((m.observations(), m.tremors()), (3, 2));

    // e-CUSUM resets at the floor R = 1: a clean streak banks no deficit.
    let mut m = monitor(fixed(4.0));
    for _ in 0..500 {
        let step = m.observe(0.0).unwrap();
        assert_close(step.log_ecusum, 0.8_f64.ln(), 1e-12);
    }
    assert_close(m.log_wealth(), 500.0 * 0.8_f64.ln(), 1e-9);
    assert_eq!(m.to_strain().score, 0.0);
    // Two tremors now trip the e-CUSUM (4.8^2 = 23.04 >= 20) while the test
    // martingale is still buried under the clean-streak deficit.
    assert!(!m.observe(1.0).unwrap().ecusum_alarm);
    let step = m.observe(1.0).unwrap();
    assert!(step.ecusum_alarm && !step.martingale_alarm);
    assert_eq!(m.first_ecusum_alarm(), Some(502));
    assert_eq!(m.first_martingale_alarm(), None);
    // Log-space accumulation stays finite over very long streams.
    for _ in 0..100_000 {
        m.observe(0.0).unwrap();
    }
    assert!(m.log_wealth().is_finite() && m.log_wealth() < -20_000.0);
    assert!(m.log_ecusum().is_finite());
}

/// `E[E_t | F_{t-1}] <= 1` under the null, verified algebraically at every state
/// reached along random trajectories, for fixed and adaptive predictable bets.
#[test]
fn monitor_e_values_are_conditionally_fair_and_predictable() {
    let mut rng = Rng(0xE7A1_0000_0000_0001);
    for strategy in [fixed(1.0), fixed(4.0), fixed(19.0), adaptive()] {
        for trajectory in 0..50 {
            let mut m = monitor(strategy);
            // Drive half the trajectories far from the null so adaptive bets are active.
            let rate = if trajectory % 2 == 0 { MU0 } else { 0.4 };
            for _ in 0..200 {
                let lambda = m.next_bet();
                assert!((0.0..1.0 / MU0).contains(&lambda), "lambda={lambda}");
                let (mut up, mut down) = (m.clone(), m.clone());
                let e1 = up.observe(1.0).unwrap();
                let e0 = down.observe(0.0).unwrap();
                // Predictable: the bet is fixed before x_t is seen.
                assert_eq!(e1.lambda, lambda);
                assert_eq!(e0.lambda, lambda);
                assert!(e0.e_value > 0.0 && e1.e_value >= 1.0);
                // Exactly fair at the null boundary, a strict loss below it.
                assert_close(MU0 * e1.e_value + (1.0 - MU0) * e0.e_value, 1.0, 1e-12);
                for mu in [0.0, 0.01, 0.03, MU0] {
                    assert!(mu * e1.e_value + (1.0 - mu) * e0.e_value <= 1.0 + 1e-12);
                }
                // The same holds for any [0, 1]-valued observation, by linearity.
                let x = rng.unit();
                let ex = m.clone().observe(x).unwrap();
                assert_close(ex.e_value, 1.0 + lambda * (x - MU0), 1e-12);
                // e-CUSUM dominates the test martingale pathwise.
                let step = m
                    .observe(if rng.bernoulli(rate) { 1.0 } else { 0.0 })
                    .unwrap();
                assert!(step.log_ecusum >= step.log_wealth - 1e-9);
            }
        }
    }
    // The adaptive bet starts at zero (no evidence, no stake) and reacts only afterwards.
    let mut m = monitor(adaptive());
    assert_eq!(m.next_bet(), 0.0);
    assert_eq!(m.observe(1.0).unwrap().e_value, 1.0);
    assert!(m.next_bet() > 0.0);
    for _ in 0..200 {
        m.observe(0.0).unwrap();
    }
    assert_eq!(
        m.next_bet(),
        0.0,
        "estimate below mu0 never bets against the null"
    );
}

/// Ville's inequality: under H0 the probability that the test martingale EVER
/// reaches `1 / alpha` is at most `alpha`.
#[test]
fn monitor_anytime_false_alarm_rate_under_null() {
    let (trajectories, steps) = (500, 200);
    for (name, strategy, seed) in [
        ("fixed lambda=1", fixed(1.0), 0xA11C_E000_0000_0001_u64),
        ("fixed lambda=4", fixed(4.0), 0xA11C_E000_0000_0002),
        ("adaptive", adaptive(), 0xA11C_E000_0000_0003),
    ] {
        let mut rng = Rng(seed);
        let mut alarms = 0;
        for _ in 0..trajectories {
            let mut m = monitor(strategy);
            let mut ever = false;
            for _ in 0..steps {
                ever |= m
                    .observe_tremor(rng.bernoulli(MU0), None)
                    .unwrap()
                    .martingale_alarm;
            }
            assert_eq!(ever, m.first_martingale_alarm().is_some());
            alarms += usize::from(ever);
        }
        let rate = alarms as f64 / f64::from(trajectories);
        println!("H0 anytime false-alarm rate ({name}): {rate}");
        assert!(rate <= ALPHA, "{name}: {rate} > {ALPHA}");
    }
}

/// Under H1 (100 clean steps at mu0 = 0.05, then mu1 = 0.25) the e-CUSUM alarms
/// promptly and projects a valid, round-tripping `Strain`.
#[test]
fn monitor_ecusum_detects_post_burn_in_shift_and_emits_valid_strain() {
    let (burn_in, mu1) = (100u64, 0.25);
    let kinds = [
        TremorKind::RetryPressure,
        TremorKind::RetryPressure,
        TremorKind::ManaNearCeiling,
    ];
    for (name, strategy, max_median_delay) in [
        ("fixed lambda=4", fixed(4.0), 30),
        ("adaptive", adaptive(), 40),
    ] {
        let mut rng = Rng(0xD81F_7000_0000_0001);
        let mut delays = Vec::new();
        let mut standing_at_shift = 0usize;
        let mut martingale_delays = Vec::new();
        let trajectories = 200;
        for _ in 0..trajectories {
            let mut m = monitor(strategy);
            let mut seen = 0usize;
            let mut was_alarming = false;
            for t in 1..=burn_in + 400 {
                let rate = if t <= burn_in { MU0 } else { mu1 };
                let hit = rng.bernoulli(rate);
                let record = tremor(kinds[seen % kinds.len()]);
                let step = m.observe_tremor(hit, hit.then_some(&record)).unwrap();
                seen += usize::from(hit);
                // Detection = the first post-shift step on which the alarm is raised.
                // (The e-CUSUM guarantees a run length, not a level, so a burn-in
                // alarm that is still standing at the shift counts as delay zero.)
                let standing = t == burn_in && step.ecusum_alarm;
                let raised = t > burn_in && step.ecusum_alarm && !was_alarming;
                was_alarming = step.ecusum_alarm;
                if standing {
                    standing_at_shift += 1;
                    delays.push(0);
                    break;
                }
                if raised {
                    // The alarm step itself: score >= 1 - alpha, trend rising.
                    let strain = m.to_strain();
                    assert!(
                        strain.score >= 1.0 - ALPHA,
                        "{name}: score {}",
                        strain.score
                    );
                    assert!(strain.score <= 1.0);
                    assert_eq!(strain.trend, StrainTrend::Rising);
                    assert_eq!(strain.subject, "src/auth.rs:verify");
                    assert_eq!(u64::from(strain.window), t);
                    assert_eq!(strain.tremor_count as usize, seen);
                    assert_eq!(strain.top_kind, Some(TremorKind::RetryPressure));
                    // Text line, full text frame, and MRN3 binary all round-trip exactly.
                    let line = encode_strain_line(&strain).unwrap();
                    assert_eq!(decode_strain_line(&line).unwrap(), strain);
                    let frame = Frame {
                        header: Header::new("w4"),
                        body: FrameBody::Strain(strain.clone()),
                        markers: vec![Marker::Tremor(record.clone())],
                    };
                    assert_eq!(decode(&try_encode(&frame).unwrap()).unwrap(), frame);
                    assert_eq!(
                        decode_binary(&encode_binary(&frame).unwrap()).unwrap(),
                        frame
                    );
                    delays.push(t - burn_in);
                    break;
                }
            }
            // Keep running the same stream for the plain martingale, for comparison.
            let mut plain = monitor(strategy);
            let mut rng2 = Rng(rng.next());
            for t in 1..=burn_in + 400 {
                let rate = if t <= burn_in { MU0 } else { mu1 };
                if plain
                    .observe_tremor(rng2.bernoulli(rate), None)
                    .unwrap()
                    .martingale_alarm
                {
                    break;
                }
            }
            let cusum_on_same = plain.first_ecusum_alarm().unwrap_or(u64::MAX);
            let wealth_on_same = plain.first_martingale_alarm().unwrap_or(u64::MAX);
            assert!(
                cusum_on_same <= wealth_on_same,
                "e-CUSUM never alarms later"
            );
            martingale_delays.push(wealth_on_same);
        }
        // Every trajectory is detected after the shift (false alarms during burn-in
        // are allowed by the e-CUSUM's run-length guarantee but do not count here).
        assert_eq!(delays.len(), trajectories, "{name}: missed detections");
        println!("H1 ({name}): {standing_at_shift}/{trajectories} already alarming at the shift");
        assert!(
            standing_at_shift * 10 < trajectories,
            "{name}: burn-in alarms dominate"
        );
        delays.sort_unstable();
        let median = delays[delays.len() / 2];
        let p95 = delays[delays.len() * 95 / 100];
        println!("H1 e-CUSUM detection delay ({name}): median={median} p95={p95}");
        assert!(median <= max_median_delay, "{name}: median delay {median}");
        assert!(p95 <= 150, "{name}: p95 delay {p95}");
        assert!(martingale_delays.iter().all(|&t| t > 0));
    }
}

#[test]
fn strain_projection_is_always_wire_valid() {
    let mut rng = Rng(0x57A1_0000_0000_0001);
    for strategy in [fixed(1.0), fixed(4.0), fixed(19.0), adaptive()] {
        for trajectory in 0..40 {
            let mut m = monitor(strategy).with_fallback_kind(TremorKind::CloseInquestSplit);
            let rate = [0.0, MU0, 0.3, 1.0][trajectory % 4];
            let mut previous_score = 0.0;
            for _ in 0..300 {
                let hit = rng.bernoulli(rate);
                let step = m.observe_tremor(hit, None).unwrap();
                let strain = m.to_strain();
                // Score is the documented monotone map of the e-CUSUM statistic.
                assert_close(strain.score, 1.0 - (-step.log_ecusum.max(0.0)).exp(), 1e-15);
                assert!((0.0..=1.0).contains(&strain.score));
                assert_eq!(step.ecusum_alarm, step.log_ecusum >= m.log_threshold());
                if step.ecusum_alarm {
                    assert!(strain.score >= 1.0 - ALPHA - 1e-12);
                }
                if strain.score > 0.0 {
                    assert_eq!(strain.top_kind, Some(TremorKind::CloseInquestSplit));
                    let expected = if step.e_value > 1.0 + 1e-12 {
                        StrainTrend::Rising
                    } else if step.e_value < 1.0 - 1e-12 {
                        StrainTrend::Cooling
                    } else {
                        StrainTrend::Steady
                    };
                    assert_eq!(strain.trend, expected);
                    if hit && step.lambda > 0.0 {
                        assert!(strain.score >= previous_score);
                        assert!(strain.score > previous_score || previous_score > 0.999);
                    }
                } else {
                    assert_eq!((strain.trend, strain.top_kind), (StrainTrend::Steady, None));
                }
                previous_score = strain.score;
                let line = encode_strain_line(&strain).expect("projection must be wire-valid");
                assert_eq!(decode_strain_line(&line).unwrap(), strain);
                let frame = Frame {
                    header: Header::new("w4"),
                    body: FrameBody::Strain(strain),
                    markers: vec![],
                };
                assert_eq!(
                    decode_binary(&encode_binary(&frame).unwrap()).unwrap(),
                    frame
                );
            }
        }
    }
    // The window saturates at the wire cap instead of producing an unencodable frame.
    let mut m = monitor(fixed(4.0));
    for i in 0..10_050 {
        m.observe(if i % 3 == 0 { 1.0 } else { 0.0 }).unwrap();
    }
    let strain = m.to_strain();
    assert_eq!(strain.window, 10_000);
    assert!(strain.tremor_count <= strain.window);
    assert!(encode_strain_line(&strain).is_ok());
}

// --- Part C: conformal risk control ------------------------------------------------------------

fn sample(confidence: f64, loss: f64) -> ConformalSample {
    ConformalSample { confidence, loss }
}

/// Direct transcription of the definition, for cross-checking `calibrate`.
fn brute_force_threshold(samples: &[ConformalSample], alpha: f64, max_loss: f64) -> f64 {
    let n = samples.len() as f64;
    let mut candidates: Vec<f64> = samples.iter().map(|s| s.confidence).collect();
    candidates.sort_by(f64::total_cmp);
    candidates.dedup();
    for lambda in candidates {
        let risk: f64 = samples
            .iter()
            .filter(|s| s.confidence >= lambda)
            .map(|s| s.loss)
            .sum::<f64>()
            / n;
        if n / (n + 1.0) * risk + max_loss / (n + 1.0) <= alpha {
            return lambda;
        }
    }
    f64::INFINITY
}

#[test]
fn gate_rejects_invalid_inputs() {
    let ok = [sample(0.9, 0.0)];
    for alpha in [0.0, -0.1, f64::NAN, f64::INFINITY] {
        assert_invalid(ConformalRiskGate::calibrate(&ok, alpha, 1.0), "alpha");
    }
    for max_loss in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert_invalid(ConformalRiskGate::calibrate(&ok, 0.1, max_loss), "max_loss");
    }
    for confidence in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_invalid(
            ConformalRiskGate::calibrate(&[sample(confidence, 0.0)], 0.1, 1.0),
            "sample.confidence",
        );
    }
    for loss in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
        assert_invalid(
            ConformalRiskGate::calibrate(&[sample(0.5, loss)], 0.1, 1.0),
            "sample.loss",
        );
    }
    let gate = ConformalRiskGate::calibrate(&ok, 0.6, 1.0).unwrap();
    for confidence in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_invalid(gate.decide(confidence), "confidence");
    }
}

#[test]
fn gate_fails_closed_without_sample_support() {
    // n == 0.
    let empty = ConformalRiskGate::calibrate(&[], 0.1, 1.0).unwrap();
    assert_eq!(empty.threshold(), f64::INFINITY);
    assert!(empty.always_escalates());
    assert_eq!(empty.calibration_size(), 0);
    // B / (n + 1) > alpha: even perfect calibration data cannot certify the bound.
    for n in 1..=8usize {
        let perfect = vec![sample(0.99, 0.0); n];
        let gate = ConformalRiskGate::calibrate(&perfect, 0.1, 1.0).unwrap();
        assert_eq!(gate.threshold(), f64::INFINITY, "n={n}");
        for confidence in [0.0, 0.5, 0.99, 1.0, f64::MAX] {
            assert_eq!(gate.decide(confidence), Ok(GateDecision::EscalateToHeld));
        }
    }
    // n = 9 is the first size with B / (n + 1) <= alpha at alpha = 0.1.
    let gate = ConformalRiskGate::calibrate(&[sample(0.99, 0.0); 9], 0.1, 1.0).unwrap();
    assert_eq!(gate.threshold(), 0.99);
    assert_eq!(gate.decide(0.99), Ok(GateDecision::AutoSettle));
    assert_eq!(gate.decide(0.98), Ok(GateDecision::EscalateToHeld));
    // The bound scales with max_loss: B = 2 needs n >= 19.
    let wide = vec![sample(0.99, 0.0); 18];
    assert!(
        ConformalRiskGate::calibrate(&wide, 0.1, 2.0)
            .unwrap()
            .always_escalates()
    );
    // Enough samples, but every candidate is too risky: still fail closed.
    let risky: Vec<_> = (0..50).map(|i| sample(f64::from(i) / 50.0, 1.0)).collect();
    assert!(
        ConformalRiskGate::calibrate(&risky, 0.01, 1.0)
            .unwrap()
            .always_escalates()
    );
}

#[test]
fn gate_threshold_matches_hand_computed_and_brute_force() {
    // n = 19, alpha = 0.2, B = 1: feasible iff settled_loss + 1 <= 4.
    let mut samples: Vec<_> = (0..19).map(|i| sample(f64::from(i) / 20.0, 0.0)).collect();
    for i in [18, 15, 12, 9, 6] {
        samples[i].loss = 1.0;
    }
    // Losses at 0.90, 0.75, 0.60 fit (total 3); the fourth at 0.45 does not.
    let gate = ConformalRiskGate::calibrate(&samples, 0.2, 1.0).unwrap();
    assert_eq!(gate.threshold(), 0.5);
    assert_eq!(gate.decide(0.5), Ok(GateDecision::AutoSettle));
    assert_eq!(gate.decide(0.49), Ok(GateDecision::EscalateToHeld));
    assert_eq!(
        (gate.alpha(), gate.max_loss(), gate.calibration_size()),
        (0.2, 1.0, 19)
    );
    // Ties are settled or escalated together.
    let tied = [
        sample(0.9, 0.0),
        sample(0.9, 0.0),
        sample(0.5, 0.6),
        sample(0.5, 0.6),
        sample(0.5, 0.0),
        sample(0.1, 0.0),
        sample(0.1, 0.0),
        sample(0.1, 0.0),
        sample(0.1, 0.0),
    ];
    // (1.2 + 1) / 10 = 0.22: infeasible at 0.2, feasible at 0.25.
    assert_eq!(
        ConformalRiskGate::calibrate(&tied, 0.2, 1.0)
            .unwrap()
            .threshold(),
        0.9
    );
    assert_eq!(
        ConformalRiskGate::calibrate(&tied, 0.25, 1.0)
            .unwrap()
            .threshold(),
        0.1
    );

    let mut rng = Rng(0xC0F0_0000_0000_0001);
    for _ in 0..3_000 {
        let n = (rng.next() % 40) as usize;
        let max_loss = [0.5, 1.0, 3.0][(rng.next() % 3) as usize];
        let alpha = 0.02 + 0.5 * rng.unit();
        let samples: Vec<_> = (0..n)
            .map(|_| {
                // Coarse confidences force ties; losses are skewed toward zero.
                let confidence = (rng.unit() * 8.0).floor() / 8.0;
                let u = rng.unit();
                sample(confidence, max_loss * u * u * u)
            })
            .collect();
        let gate = ConformalRiskGate::calibrate(&samples, alpha, max_loss).unwrap();
        assert_eq!(
            gate.threshold(),
            brute_force_threshold(&samples, alpha, max_loss),
            "n={n} alpha={alpha} B={max_loss}"
        );
        // Calibration order is irrelevant (exchangeability).
        let mut reversed = samples.clone();
        reversed.reverse();
        assert_eq!(
            ConformalRiskGate::calibrate(&reversed, alpha, max_loss).unwrap(),
            gate
        );
        // A tighter target never lowers the threshold.
        let tighter = ConformalRiskGate::calibrate(&samples, alpha / 2.0, max_loss).unwrap();
        assert!(tighter.threshold() >= gate.threshold());
    }
}

/// Skewed, non-Gaussian synthetic case: confidence is Beta-like, and the chance of a
/// heavy-tailed loss falls as confidence rises.
fn draw_case(rng: &mut Rng) -> ConformalSample {
    let confidence = rng.unit().sqrt();
    let p_loss = 0.05 + 0.85 * (1.0 - confidence);
    let loss = if rng.bernoulli(p_loss) {
        let u = rng.unit();
        1.0 - u * u * u
    } else {
        0.0
    };
    sample(confidence, loss)
}

/// Finite-sample, distribution-free guarantee: over repeated exchangeable
/// calibration/test splits, the expected loss of the gated test case is `<= alpha`.
#[test]
fn gate_controls_out_of_sample_risk() {
    let trials = 4_000;
    for (n, alpha, seed) in [
        (50usize, 0.10, 0xC4C0_0000_0000_0001_u64),
        (200, 0.10, 0xC4C0_0000_0000_0002),
        (200, 0.05, 0xC4C0_0000_0000_0003),
        (30, 0.20, 0xC4C0_0000_0000_0004),
    ] {
        let mut rng = Rng(seed);
        let (mut total_loss, mut total_sq, mut settled, mut ungated) = (0.0, 0.0, 0usize, 0.0);
        for _ in 0..trials {
            let calibration: Vec<_> = (0..n).map(|_| draw_case(&mut rng)).collect();
            let gate = ConformalRiskGate::calibrate(&calibration, alpha, 1.0).unwrap();
            let test = draw_case(&mut rng);
            ungated += test.loss;
            if gate.decide(test.confidence).unwrap() == GateDecision::AutoSettle {
                total_loss += test.loss;
                total_sq += test.loss * test.loss;
                settled += 1;
            }
        }
        let t = f64::from(trials);
        let risk = total_loss / t;
        let std_err = ((total_sq / t - risk * risk) / t).sqrt();
        println!(
            "CRC n={n} alpha={alpha}: risk={risk:.4} (se {std_err:.4}), settled {settled}/{trials}, ungated risk {:.4}",
            ungated / t
        );
        // The guarantee, within three standard errors of Monte Carlo noise.
        assert!(
            risk <= alpha + 3.0 * std_err,
            "n={n}: risk {risk} > {alpha}"
        );
        // Non-vacuous: the gate is active, yet the ungated policy would breach alpha.
        assert!(settled > 0 && settled < trials as usize);
        assert!(ungated / t > alpha * 1.2);
        assert!(risk > alpha / 4.0, "n={n}: gate is needlessly conservative");
    }
}

#[test]
fn split_conformal_quantile_exact_boundaries() {
    for alpha in [0.0, 1.0, -0.1, 1.5, f64::NAN, f64::INFINITY] {
        assert_invalid(split_conformal_quantile(&[1.0, 2.0], alpha), "alpha");
    }
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_invalid(
            split_conformal_quantile(&[1.0, bad, 2.0], 0.5),
            "nonconformity_scores",
        );
    }
    assert_eq!(split_conformal_quantile(&[], 0.5), Ok(f64::INFINITY));

    // n = 9: k = ceil(10 (1 - alpha)).
    let scores = [0.9, 0.1, 0.5, 0.3, 0.7, 0.2, 0.8, 0.4, 0.6];
    for (alpha, expected) in [
        (0.5, 0.5),              // k = 5
        (0.25, 0.8),             // k = ceil(7.5) = 8
        (0.125, 0.9),            // k = ceil(8.75) = 9 = n: the maximum
        (0.0625, f64::INFINITY), // k = ceil(9.375) = 10 > n
        (0.75, 0.3),             // k = ceil(2.5) = 3
        (0.999, 0.1),            // k = 1: the minimum
    ] {
        assert_eq!(
            split_conformal_quantile(&scores, alpha),
            Ok(expected),
            "alpha={alpha}"
        );
    }
    // Smallest n that supports a finite quantile at level alpha is (1 - alpha) / alpha = 15.
    assert_eq!(split_conformal_quantile(&[1.0; 18], 0.0625), Ok(1.0));
    assert_eq!(split_conformal_quantile(&[1.0; 15], 0.0625), Ok(1.0));
    assert_eq!(
        split_conformal_quantile(&[1.0; 14], 0.0625),
        Ok(f64::INFINITY)
    );
    assert_eq!(split_conformal_quantile(&[3.0], 0.5), Ok(3.0));
    assert_eq!(split_conformal_quantile(&[3.0], 0.25), Ok(f64::INFINITY));
    // Input order is irrelevant and the result is always one of the scores.
    let mut reversed = scores;
    reversed.reverse();
    assert_eq!(
        split_conformal_quantile(&reversed, 0.25),
        split_conformal_quantile(&scores, 0.25)
    );

    // Marginal coverage >= 1 - alpha on exchangeable skewed scores.
    let mut rng = Rng(0x5C00_0000_0000_0001);
    for (n, alpha) in [(19usize, 0.1), (99, 0.05), (50, 0.2)] {
        let trials = 4_000;
        let mut covered = 0;
        for _ in 0..trials {
            let draw = |rng: &mut Rng| -rng.unit().ln() * (1.0 + rng.unit());
            let calibration: Vec<f64> = (0..n).map(|_| draw(&mut rng)).collect();
            let quantile = split_conformal_quantile(&calibration, alpha).unwrap();
            covered += usize::from(draw(&mut rng) <= quantile);
        }
        let coverage = covered as f64 / f64::from(trials);
        println!("split conformal n={n} alpha={alpha}: coverage={coverage:.4}");
        let std_err = (alpha * (1.0 - alpha) / f64::from(trials)).sqrt();
        assert!(
            coverage >= 1.0 - alpha - 3.0 * std_err,
            "coverage {coverage}"
        );
        assert!(coverage <= 1.0 - alpha + 1.0 / (n as f64 + 1.0) + 3.0 * std_err);
    }
}
