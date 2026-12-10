//! Typed autoresearch state folded from the mission journal (`LedgerOp::Autoresearch`).
//!
//! Pure, deterministic state machine for Phase-0 bootstrap specifications, scored variant
//! lineages (`v0` seed + `v1…` island experiments), per-island stagnation and `AGENT_LOG`
//! history, periodic held-out generalization checks, and next-episode island scheduling
//! (`Explore`, `Recombine`, `Escape`).

use crate::ids::{BlobId, SessionId};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

/// Maximum islands allowed in a single autoresearch specification.
pub const MAX_ISLANDS: usize = 16;
/// Maximum experiments allowed in a single autoresearch specification.
pub const MAX_EXPERIMENTS_CAP: u32 = 10_000;
/// Maximum evaluation timeout in seconds.
pub const MAX_EVAL_TIMEOUT_S: u64 = 3_600;

/// Finite IEEE-754 `f64` with canonical `-0.0 -> +0.0` normalization so `LedgerOp` and
/// `LedgerState` retain deterministic `Eq` and total ordering while rejecting `NaN`/`±inf`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    pub fn new(v: f64) -> Result<Self, String> {
        if !v.is_finite() {
            return Err(format!("metric value `{v}` is not finite; scores and metrics must be finite numbers"));
        }
        Ok(Self(if v == 0.0 { 0.0 } else { v }))
    }

    pub fn get(self) -> f64 {
        self.0
    }
}

impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for FiniteF64 {}

impl PartialOrd for FiniteF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FiniteF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl fmt::Display for FiniteF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        let abs = v.abs();
        if v == 0.0 {
            write!(f, "0")
        } else if (1e-4..1e6).contains(&abs) {
            let s = format!("{v:.6}");
            let trimmed = s.trim_end_matches('0').trim_end_matches('.');
            write!(f, "{trimmed}")
        } else {
            write!(f, "{v:.4e}")
        }
    }
}

impl Serialize for FiniteF64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for FiniteF64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = f64::deserialize(deserializer)?;
        FiniteF64::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Optimization direction for the primary scalar metric.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    #[default]
    Minimize,
    Maximize,
}

impl MetricDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimize => "minimize",
            Self::Maximize => "maximize",
        }
    }

    /// True when `candidate` strictly improves on `incumbent`.
    pub fn is_better(self, candidate: FiniteF64, incumbent: FiniteF64) -> bool {
        match self {
            Self::Minimize => candidate.get() < incumbent.get(),
            Self::Maximize => candidate.get() > incumbent.get(),
        }
    }

    /// Ordering that sorts best scores first.
    pub fn compare_scores(self, a: FiniteF64, b: FiniteF64) -> Ordering {
        match self {
            Self::Minimize => a.cmp(&b),
            Self::Maximize => b.cmp(&a),
        }
    }

    /// True when `score` reaches or exceeds `target` in the optimization direction.
    pub fn meets_target(self, score: FiniteF64, target: FiniteF64) -> bool {
        match self {
            Self::Minimize => score.get() <= target.get(),
            Self::Maximize => score.get() >= target.get(),
        }
    }

    /// Human-readable delta relative to `baseline` (`-0.42` when minimizing from 1.0 to 0.58).
    pub fn format_delta(self, score: FiniteF64, baseline: FiniteF64) -> String {
        let diff = score.get() - baseline.get();
        let improved = self.is_better(score, baseline);
        let sign = if diff >= 0.0 { "+" } else { "" };
        let tag = if improved {
            "better"
        } else if diff == 0.0 {
            "tie"
        } else {
            "worse"
        };
        if let Ok(d) = FiniteF64::new(diff) {
            format!("{sign}{d} ({tag})")
        } else {
            format!("{sign}{diff:.4} ({tag})")
        }
    }
}

/// Immutable Phase-0 specification established by `autoresearch_init` (`BootstrapGate`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoresearchSpec {
    pub eval_train_cmd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_holdout_cmd: Option<String>,
    pub direction: MetricDirection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_score: Option<FiniteF64>,
    #[serde(default)]
    pub stop_on_pass: bool,
    pub mutable_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frozen_globs: Vec<String>,
    pub island_priors: Vec<String>,
    pub eval_timeout_s: u64,
    pub max_experiments: u32,
    pub epoch_len: u32,
    pub patience: u32,
}

/// File-level operation in a stored [`VariantBundle`], relative to the Phase-0 seed workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VariantFileOp {
    Write { mode: u32, blob: BlobId },
    Delete,
}

/// Self-contained snapshot of a variant's `mutable_globs` delta relative to the Phase-0 seed (`v0`).
/// Stored as JSON in `BlobStore` so any variant can be materialized cleanly onto the golden seed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantBundle {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_variants: Vec<String>,
    pub files: BTreeMap<String, VariantFileOp>,
}

/// Scheduling mode assigned by the Rust controller to an island episode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EpochMode {
    /// Extend this island's own lineage along its directional prior.
    Explore,
    /// Recombine this island's best variant with an orthogonal variant from another island.
    Recombine { partner_variant: String },
    /// Stagnation threshold reached: restore best variant and apply a structural basin-escape change.
    Escape,
}

impl EpochMode {
    pub fn label(&self) -> String {
        match self {
            Self::Explore => "EXPLORE".to_string(),
            Self::Recombine { partner_variant } => format!("RECOMBINE(with {partner_variant})"),
            Self::Escape => "ESCAPE(stagnation reset)".to_string(),
        }
    }

    pub fn requires_structural_change(&self) -> bool {
        matches!(self, Self::Recombine { .. } | Self::Escape)
    }
}

/// Held-out generalization result recorded on a variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldoutEval {
    pub score: FiniteF64,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metrics: BTreeMap<String, FiniteF64>,
    pub eval_blob: BlobId,
    pub n: u64,
}

/// One immutable variant (`v0` seed or `v1…` island experiment) on the Experiment Board.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub island: Option<u32>,
    pub session: SessionId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_variants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<EpochMode>,
    pub hypothesis: String,
    pub summary: String,
    #[serde(default)]
    pub structural_change: bool,
    pub train_score: FiniteF64,
    #[serde(default)]
    pub train_passed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub train_metrics: BTreeMap<String, FiniteF64>,
    pub bundle_blob: BlobId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_blob: Option<BlobId>,
    pub eval_blob: BlobId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holdout: Option<HoldoutEval>,
    pub n: u64,
}

/// One entry in an island's persistent `AGENT_LOG` (both scored variants and missed episodes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IslandLogEntry {
    Scored {
        variant_id: String,
        parents: Vec<String>,
        mode: EpochMode,
        score: FiniteF64,
        passed: bool,
        improved_island_best: bool,
        structural_change: bool,
        hypothesis: String,
        summary: String,
    },
    Missed {
        mode: EpochMode,
        reason: String,
        note: String,
    },
}

/// Folded per-island state tracked across episodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IslandState {
    pub island: u32,
    pub prior: String,
    pub best_variant: String,
    pub best_score: FiniteF64,
    pub last_variant: String,
    pub experiments_run: u32,
    pub episodes_missed: u32,
    pub stagnation: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recombined_partners: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<IslandLogEntry>,
}

impl IslandState {
    pub fn total_episodes(&self) -> u32 {
        self.experiments_run.saturating_add(self.episodes_missed)
    }
}

/// Journal operations under `LedgerOp::Autoresearch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ar_op", rename_all = "snake_case")]
pub enum AutoresearchOp {
    /// Phase-0 `BootstrapGate` passed: freeze spec and register seed baseline `v0`.
    Init {
        spec: AutoresearchSpec,
        seed_score: FiniteF64,
        #[serde(default)]
        seed_passed: bool,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        seed_metrics: BTreeMap<String, FiniteF64>,
        seed_bundle_blob: BlobId,
        seed_eval_blob: BlobId,
        summary: String,
    },
    /// Official daemon-evaluated experiment from one island (`v1`, `v2`, …).
    ExperimentAdd {
        island: u32,
        parent_variants: Vec<String>,
        mode: EpochMode,
        hypothesis: String,
        summary: String,
        structural_change: bool,
        score: FiniteF64,
        #[serde(default)]
        passed: bool,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metrics: BTreeMap<String, FiniteF64>,
        bundle_blob: BlobId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diff_blob: Option<BlobId>,
        eval_blob: BlobId,
    },
    /// Daemon-run held-out evaluation on an existing variant.
    HoldoutRecord {
        variant_id: String,
        score: FiniteF64,
        #[serde(default)]
        passed: bool,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metrics: BTreeMap<String, FiniteF64>,
        eval_blob: BlobId,
    },
    /// An island episode ended without a valid scored submission; increments stagnation.
    EpisodeMissed {
        island: u32,
        mode: EpochMode,
        reason: String,
        note: String,
    },
    /// Winning variant adopted back into the root workspace.
    WinnerAdopt {
        variant_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        eval_blob: Option<BlobId>,
    },
}

/// Assignment computed deterministically from [`AutoresearchState`] for an island's next episode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedEpisode {
    pub island: u32,
    pub episode_index: u32,
    pub base_variant: String,
    pub mode: EpochMode,
    pub allow_cross_island_checkout: bool,
}

/// Complete folded autoresearch state of a mission.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoresearchState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<AutoresearchSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<VariantRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub islands: Vec<IslandState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopted_winner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopted_eval_blob: Option<BlobId>,
}

fn blank(s: &str) -> bool {
    s.trim().is_empty()
}

fn one_line(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let mut out: String = flat.chars().take(max.saturating_sub(1)).collect();
    if max > 0 {
        out.push('…');
    }
    out
}

impl AutoresearchState {
    pub fn is_empty(&self) -> bool {
        self.spec.is_none() && self.variants.is_empty()
    }

    /// Number of non-seed experiments (`v1…`) completed across all islands.
    pub fn experiments_completed(&self) -> u32 {
        self.variants.len().saturating_sub(1) as u32
    }

    pub fn variant(&self, id: &str) -> Option<&VariantRecord> {
        self.variants.iter().find(|v| v.id == id)
    }

    pub fn seed_variant(&self) -> Option<&VariantRecord> {
        self.variants.first()
    }

    /// Variants sorted best-first on train score (ties broken by passed=true, then earlier id).
    pub fn leaderboard(&self) -> Vec<&VariantRecord> {
        let Some(spec) = &self.spec else {
            return Vec::new();
        };
        let mut list: Vec<&VariantRecord> = self.variants.iter().collect();
        list.sort_by(|a, b| {
            spec.direction
                .compare_scores(a.train_score, b.train_score)
                .then_with(|| b.train_passed.cmp(&a.train_passed))
                .then_with(|| a.n.cmp(&b.n))
        });
        list
    }

    /// Best variant overall: prefers the best held-out score among variants that passed holdout (or
    /// all holdout-evaluated variants when holdout is configured and at least one ran), else best train.
    pub fn best_variant(&self) -> Option<&VariantRecord> {
        let spec = self.spec.as_ref()?;
        let with_holdout: Vec<&VariantRecord> = self.variants.iter().filter(|v| v.holdout.is_some()).collect();
        if !with_holdout.is_empty() {
            let mut ranked = with_holdout;
            ranked.sort_by(|a, b| {
                let ha = a.holdout.as_ref().expect("filtered");
                let hb = b.holdout.as_ref().expect("filtered");
                hb.passed
                    .cmp(&ha.passed)
                    .then_with(|| spec.direction.compare_scores(ha.score, hb.score))
                    .then_with(|| spec.direction.compare_scores(a.train_score, b.train_score))
                    .then_with(|| a.n.cmp(&b.n))
            });
            return ranked.into_iter().next();
        }
        self.leaderboard().into_iter().next()
    }

    /// Best train variant so far.
    pub fn best_train_variant(&self) -> Option<&VariantRecord> {
        self.leaderboard().into_iter().next()
    }

    /// True when stopping criteria (`max_experiments`, `target_score`, or `stop_on_pass`) are met.
    pub fn should_stop(&self) -> Option<String> {
        let spec = self.spec.as_ref()?;
        if let Some(best) = self.best_train_variant() {
            // Only non-seed experiments satisfy early target/pass completion unless seed already met?
            // Check non-seed first so at least one experiment runs unless seed itself shouldn't block;
            // actually if a discovered variant `v1+` meets target_score or pass, stop immediately!
            if best.id != "v0" {
                if spec.stop_on_pass && best.train_passed {
                    return Some(format!("variant {} passed the objective check (score {})", best.id, best.train_score));
                }
                if let Some(target) = spec.target_score {
                    if spec.direction.meets_target(best.train_score, target) {
                        return Some(format!(
                            "variant {} reached target score {} (score {})",
                            best.id, target, best.train_score
                        ));
                    }
                }
            }
        }
        let done = self.experiments_completed();
        if done >= spec.max_experiments {
            return Some(format!("completed budget of {done}/{} experiments", spec.max_experiments));
        }
        None
    }

    /// Deterministic next-episode planner for `island`, implementing:
    /// 1. Warm-up isolation (`episodes < epoch_len`): `Explore` with cross-island checkout disabled.
    /// 2. Patience basin-escape (`stagnation >= patience`): alternates `Escape` (restore island best
    ///    and apply structural perturbation) and `Recombine` (fuse with strongest orthogonal island).
    /// 3. Periodic epoch crossover (`episodes >= epoch_len && episodes % epoch_len == 0`): `Recombine`
    ///    with the best unmerged variant from another island when one exists.
    pub fn plan_next_episode(&self, island: u32) -> Option<PlannedEpisode> {
        let spec = self.spec.as_ref()?;
        let istate = self.islands.get(island as usize)?;
        let ep = istate.total_episodes();
        let epoch_len = spec.epoch_len.max(1);
        let patience = spec.patience.max(1);

        if ep < epoch_len {
            return Some(PlannedEpisode {
                island,
                episode_index: ep + 1,
                base_variant: istate.best_variant.clone(),
                mode: EpochMode::Explore,
                allow_cross_island_checkout: false,
            });
        }

        let partner = self.best_partner_for_island(island, istate);

        let mode = if istate.stagnation >= patience {
            let over = istate.stagnation - patience;
            if over % 2 == 1 {
                if let Some(p) = partner {
                    EpochMode::Recombine { partner_variant: p }
                } else {
                    EpochMode::Escape
                }
            } else {
                EpochMode::Escape
            }
        } else if ep % epoch_len == 0 {
            if let Some(p) = partner {
                EpochMode::Recombine { partner_variant: p }
            } else {
                EpochMode::Explore
            }
        } else {
            EpochMode::Explore
        };

        Some(PlannedEpisode {
            island,
            episode_index: ep + 1,
            base_variant: istate.best_variant.clone(),
            mode,
            allow_cross_island_checkout: true,
        })
    }

    /// Pick the highest-ranked non-seed variant from a *different* island that is distinct from
    /// `istate.best_variant` and has not already been paired with the current `best_variant`.
    fn best_partner_for_island(&self, island: u32, istate: &IslandState) -> Option<String> {
        let seed_score = self.seed_variant().map(|v| v.train_score)?;
        let spec = self.spec.as_ref()?;
        for v in self.leaderboard() {
            if v.id == "v0" || v.id == istate.best_variant {
                continue;
            }
            if v.island == Some(island) {
                continue;
            }
            // Prefer partners that at least beat or tie seed, or are top-ranked across islands.
            let pair_key = format!("{}+{}", istate.best_variant, v.id);
            if istate.recombined_partners.contains(&pair_key) {
                continue;
            }
            if spec.direction.is_better(v.train_score, seed_score) || v.train_score == seed_score {
                return Some(v.id.clone());
            }
        }
        // Fallback if no other island has beaten seed yet: still allow recombining with best other island variant
        // when stagnating, so islands can combine partial mechanisms.
        for v in self.leaderboard() {
            if v.id != "v0" && v.island != Some(island) && v.id != istate.best_variant {
                let pair_key = format!("{}+{}", istate.best_variant, v.id);
                if !istate.recombined_partners.contains(&pair_key) {
                    return Some(v.id.clone());
                }
            }
        }
        None
    }

    pub fn validate(&self, op: &AutoresearchOp) -> Result<(), String> {
        match op {
            AutoresearchOp::Init { spec, summary, .. } => {
                if self.spec.is_some() {
                    return Err(
                        "Autoresearch infrastructure is already initialized for this mission (`v0` exists). Call `autoresearch_run` to launch or resume the island loop."
                            .into(),
                    );
                }
                if blank(&spec.eval_train_cmd) {
                    return Err("`eval_train_cmd` cannot be empty; provide the shell command that evaluates a candidate.".into());
                }
                if let Some(holdout) = &spec.eval_holdout_cmd {
                    if blank(holdout) {
                        return Err("`eval_holdout_cmd` cannot be blank when provided.".into());
                    }
                }
                if spec.mutable_globs.is_empty() || spec.mutable_globs.iter().any(|g| blank(g)) {
                    return Err("`mutable_globs` must list at least one non-empty relative path or glob pattern.".into());
                }
                if spec.frozen_globs.iter().any(|g| blank(g)) {
                    return Err("`frozen_globs` entries cannot be blank.".into());
                }
                if spec.island_priors.is_empty() || spec.island_priors.len() > MAX_ISLANDS {
                    return Err(format!(
                        "`island_priors` must provide between 1 and {MAX_ISLANDS} distinct research directions."
                    ));
                }
                if spec.island_priors.iter().any(|p| blank(p)) {
                    return Err("Every entry in `island_priors` must be a non-empty research direction.".into());
                }
                for (i, a) in spec.island_priors.iter().enumerate() {
                    for b in spec.island_priors.iter().skip(i + 1) {
                        if a.trim().eq_ignore_ascii_case(b.trim()) {
                            return Err("Every entry in `island_priors` must be distinct so islands explore different directions.".into());
                        }
                    }
                }
                if spec.eval_timeout_s == 0 || spec.eval_timeout_s > MAX_EVAL_TIMEOUT_S {
                    return Err(format!("`eval_timeout_s` must be between 1 and {MAX_EVAL_TIMEOUT_S} seconds."));
                }
                if spec.max_experiments == 0 || spec.max_experiments > MAX_EXPERIMENTS_CAP {
                    return Err(format!("`max_experiments` must be between 1 and {MAX_EXPERIMENTS_CAP}."));
                }
                if spec.epoch_len == 0 {
                    return Err("`epoch_len` must be at least 1.".into());
                }
                if spec.patience == 0 {
                    return Err("`patience` must be at least 1.".into());
                }
                if blank(summary) {
                    return Err("Seed baseline `summary` cannot be empty.".into());
                }
            }
            AutoresearchOp::ExperimentAdd {
                island,
                parent_variants,
                mode,
                hypothesis,
                summary,
                structural_change,
                ..
            } => {
                let Some(spec) = &self.spec else {
                    return Err("Autoresearch is not initialized yet. Run `autoresearch_init` first.".into());
                };
                if (*island as usize) >= spec.island_priors.len() {
                    return Err(format!(
                        "Island index {island} is out of range ({} islands configured).",
                        spec.island_priors.len()
                    ));
                }
                if parent_variants.is_empty() {
                    return Err("`parent_variants` must cite at least one existing variant (such as `v0`).".into());
                }
                for p in parent_variants {
                    if self.variant(p).is_none() {
                        let known: Vec<&str> = self.variants.iter().map(|v| v.id.as_str()).collect();
                        return Err(format!(
                            "Unknown parent variant `{p}`. Existing variants: {}.",
                            known.join(", ")
                        ));
                    }
                }
                if mode.requires_structural_change() && !structural_change {
                    return Err(format!(
                        "Mode {} requires a structural algorithmic change (`structural_change: true`), not a hyperparameter-only tweak.",
                        mode.label()
                    ));
                }
                if blank(hypothesis) {
                    return Err("`hypothesis` cannot be empty; state why this change should improve the objective.".into());
                }
                if blank(summary) {
                    return Err("`summary` cannot be empty; state the concrete mechanism implemented.".into());
                }
            }
            AutoresearchOp::HoldoutRecord { variant_id, .. } => {
                let Some(spec) = &self.spec else {
                    return Err("Autoresearch is not initialized yet.".into());
                };
                if spec.eval_holdout_cmd.is_none() {
                    return Err("No `eval_holdout_cmd` is configured for this autoresearch mission.".into());
                }
                if self.variant(variant_id).is_none() {
                    return Err(format!("Unknown variant `{variant_id}` for holdout evaluation."));
                }
            }
            AutoresearchOp::EpisodeMissed { island, reason, .. } => {
                let Some(spec) = &self.spec else {
                    return Err("Autoresearch is not initialized yet.".into());
                };
                if (*island as usize) >= spec.island_priors.len() {
                    return Err(format!("Island index {island} is out of range."));
                }
                if blank(reason) {
                    return Err("`reason` for a missed episode cannot be empty.".into());
                }
            }
            AutoresearchOp::WinnerAdopt { variant_id, .. } => {
                if self.variant(variant_id).is_none() {
                    return Err(format!("Cannot adopt unknown variant `{variant_id}`."));
                }
            }
        }
        Ok(())
    }

    pub fn apply(&mut self, op: &AutoresearchOp, n: u64, session: &SessionId) {
        match op {
            AutoresearchOp::Init {
                spec,
                seed_score,
                seed_passed,
                seed_metrics,
                seed_bundle_blob,
                seed_eval_blob,
                summary,
            } => {
                if self.spec.is_some() {
                    return;
                }
                let islands = spec
                    .island_priors
                    .iter()
                    .enumerate()
                    .map(|(i, prior)| IslandState {
                        island: i as u32,
                        prior: prior.clone(),
                        best_variant: "v0".to_string(),
                        best_score: *seed_score,
                        last_variant: "v0".to_string(),
                        experiments_run: 0,
                        episodes_missed: 0,
                        stagnation: 0,
                        recombined_partners: Vec::new(),
                        history: Vec::new(),
                    })
                    .collect();
                self.spec = Some(spec.clone());
                self.variants.push(VariantRecord {
                    id: "v0".to_string(),
                    island: None,
                    session: session.clone(),
                    parent_variants: Vec::new(),
                    mode: None,
                    hypothesis: "Phase-0 seed baseline".to_string(),
                    summary: summary.clone(),
                    structural_change: true,
                    train_score: *seed_score,
                    train_passed: *seed_passed,
                    train_metrics: seed_metrics.clone(),
                    bundle_blob: seed_bundle_blob.clone(),
                    diff_blob: None,
                    eval_blob: seed_eval_blob.clone(),
                    holdout: None,
                    n,
                });
                self.islands = islands;
            }
            AutoresearchOp::ExperimentAdd {
                island,
                parent_variants,
                mode,
                hypothesis,
                summary,
                structural_change,
                score,
                passed,
                metrics,
                bundle_blob,
                diff_blob,
                eval_blob,
            } => {
                let Some(spec) = &self.spec else { return };
                let direction = spec.direction;
                let id = format!("v{}", self.variants.len());
                self.variants.push(VariantRecord {
                    id: id.clone(),
                    island: Some(*island),
                    session: session.clone(),
                    parent_variants: parent_variants.clone(),
                    mode: Some(mode.clone()),
                    hypothesis: hypothesis.clone(),
                    summary: summary.clone(),
                    structural_change: *structural_change,
                    train_score: *score,
                    train_passed: *passed,
                    train_metrics: metrics.clone(),
                    bundle_blob: bundle_blob.clone(),
                    diff_blob: diff_blob.clone(),
                    eval_blob: eval_blob.clone(),
                    holdout: None,
                    n,
                });
                if let Some(istate) = self.islands.get_mut(*island as usize) {
                    if let EpochMode::Recombine { partner_variant } = mode {
                        let key = format!("{}+{partner_variant}", istate.best_variant);
                        if !istate.recombined_partners.contains(&key) {
                            istate.recombined_partners.push(key);
                        }
                    }
                    let improved = direction.is_better(*score, istate.best_score)
                        || (*passed && *score == istate.best_score && istate.best_variant == "v0");
                    if improved {
                        istate.best_score = *score;
                        istate.best_variant = id.clone();
                        istate.stagnation = 0;
                    } else {
                        istate.stagnation = istate.stagnation.saturating_add(1);
                    }
                    istate.last_variant = id.clone();
                    istate.experiments_run = istate.experiments_run.saturating_add(1);
                    istate.history.push(IslandLogEntry::Scored {
                        variant_id: id,
                        parents: parent_variants.clone(),
                        mode: mode.clone(),
                        score: *score,
                        passed: *passed,
                        improved_island_best: improved,
                        structural_change: *structural_change,
                        hypothesis: hypothesis.clone(),
                        summary: summary.clone(),
                    });
                }
            }
            AutoresearchOp::HoldoutRecord { variant_id, score, passed, metrics, eval_blob } => {
                if let Some(v) = self.variants.iter_mut().find(|v| &v.id == variant_id) {
                    v.holdout = Some(HoldoutEval {
                        score: *score,
                        passed: *passed,
                        metrics: metrics.clone(),
                        eval_blob: eval_blob.clone(),
                        n,
                    });
                }
            }
            AutoresearchOp::EpisodeMissed { island, mode, reason, note } => {
                if let Some(istate) = self.islands.get_mut(*island as usize) {
                    if let EpochMode::Recombine { partner_variant } = mode {
                        let key = format!("{}+{partner_variant}", istate.best_variant);
                        if !istate.recombined_partners.contains(&key) {
                            istate.recombined_partners.push(key);
                        }
                    }
                    istate.episodes_missed = istate.episodes_missed.saturating_add(1);
                    istate.stagnation = istate.stagnation.saturating_add(1);
                    istate.history.push(IslandLogEntry::Missed {
                        mode: mode.clone(),
                        reason: reason.clone(),
                        note: note.clone(),
                    });
                }
            }
            AutoresearchOp::WinnerAdopt { variant_id, eval_blob } => {
                if self.variants.iter().any(|v| &v.id == variant_id) {
                    self.adopted_winner = Some(variant_id.clone());
                    self.adopted_eval_blob = eval_blob.clone();
                }
            }
        }
    }

    /// Compact summary block for `LedgerState::brief` / HUD.
    pub fn brief_section(&self, max_line: usize) -> Option<String> {
        let spec = self.spec.as_ref()?;
        let seed = self.seed_variant()?;
        let best = self.best_variant().unwrap_or(seed);
        let done = self.experiments_completed();
        let mut s = String::from("Autoresearch:");
        let header = format!(
            "- Objective: {} score | experiments: {done}/{} | seed v0={} | best {}={} ({})",
            spec.direction.as_str(),
            spec.max_experiments,
            seed.train_score,
            best.id,
            best.train_score,
            spec.direction.format_delta(best.train_score, seed.train_score),
        );
        s.push('\n');
        s.push_str(&one_line(&header, max_line));

        if let Some(winner) = &self.adopted_winner {
            s.push('\n');
            s.push_str(&one_line(&format!("- Adopted winner in workspace: {winner}"), max_line));
        }

        for v in self.leaderboard().into_iter().take(5) {
            let isl = v.island.map_or_else(|| "seed".to_string(), |i| format!("island-{i}"));
            let hold = v
                .holdout
                .as_ref()
                .map_or_else(String::new, |h| format!(", holdout={}", h.score));
            let line = format!(
                "- top {}: train={}{hold} [{isl}] parents=[{}] — {}",
                v.id,
                v.train_score,
                v.parent_variants.join(","),
                v.summary
            );
            s.push('\n');
            s.push_str(&one_line(&line, max_line));
        }
        Some(s)
    }

    /// Detailed `<autoresearch-state>` context rendered for a specific island's episode brief.
    /// Model-authored summaries/hypotheses are sanitized via `tagsafe` by the caller (`render_brief`).
    pub fn render_island_context(&self, planned: &PlannedEpisode, max_leaderboard: usize, max_history: usize) -> String {
        let Some(spec) = &self.spec else { return String::new() };
        let Some(istate) = self.islands.get(planned.island as usize) else { return String::new() };
        let seed_score = self.seed_variant().map(|v| v.train_score).unwrap_or_default();

        let mut out = String::new();
        out.push_str(&format!(
            "## Island {} — Episode {} ({})\n",
            planned.island,
            planned.episode_index,
            planned.mode.label()
        ));
        out.push_str(&format!("- Optimization direction: **{}** primary `score`\n", spec.direction.as_str()));
        if let Some(t) = spec.target_score {
            out.push_str(&format!("- Target score threshold: `{t}`\n"));
        }
        if spec.stop_on_pass {
            out.push_str("- Early-stop on `passed: true`: enabled\n");
        }
        out.push_str(&format!("- Mutable paths (`mutable_globs`): `{}`\n", spec.mutable_globs.join("`, `")));
        if !spec.frozen_globs.is_empty() {
            out.push_str(&format!("- Frozen paths (`frozen_globs`): `{}`\n", spec.frozen_globs.join("`, `")));
        }
        out.push_str(&format!("- Your island directional prior: {}\n", one_line(&istate.prior, 300)));
        out.push_str(&format!(
            "- Base variant materialized in your workspace copy: `{}` (island best: `{}` = `{}`, seed `v0` = `{}`, island stagnation: `{}/{}`)\n",
            planned.base_variant, istate.best_variant, istate.best_score, seed_score, istate.stagnation, spec.patience
        ));

        match &planned.mode {
            EpochMode::Explore => {
                out.push_str(
                    "- Episode mandate (`EXPLORE`): Advance your island's directional lineage. Probe fast in `$TMPDIR` if helpful, implement one well-motivated improvement over your base variant, and submit once via `eval_submit`.\n",
                );
            }
            EpochMode::Recombine { partner_variant } => {
                out.push_str(&format!(
                    "- Episode mandate (`RECOMBINE` — `structural_change: true` required): Inspect `{partner_variant}` with `variant_inspect` (or `variant_checkout`) and fuse its strongest complementary mechanism with `{}`. Include both `\"{}\"` and `\"{partner_variant}\"` in `parents` when calling `eval_submit`.\n",
                    planned.base_variant, planned.base_variant
                ));
            }
            EpochMode::Escape => {
                out.push_str(&format!(
                    "- Episode mandate (`ESCAPE` — `structural_change: true` required): Your island has stagnated for {} episodes without beating `{}` (`{}`). Hyperparameter-only tweaks will be refused. Your workspace was restored to `{}`: introduce a genuinely new algorithmic mechanism, basin-escape perturbation, or structural redesign.\n",
                    istate.stagnation, istate.best_variant, istate.best_score, planned.base_variant
                ));
            }
        }

        if !planned.allow_cross_island_checkout {
            out.push_str(
                "- Warm-up diversity gate: Cross-island `variant_checkout` is disabled during the initial epoch so all islands establish independent basins first (`variant_inspect` on `v0` and your own variants is always allowed).\n",
            );
        }

        // Global leaderboard (visible variants: during warm-up only `v0` + own island variants to prevent herd copying!)
        out.push_str("\n### Leaderboard\n");
        let ranked: Vec<&VariantRecord> = self
            .leaderboard()
            .into_iter()
            .filter(|v| planned.allow_cross_island_checkout || v.island.is_none() || v.island == Some(planned.island))
            .take(max_leaderboard)
            .collect();
        for (rank, v) in ranked.iter().enumerate() {
            let origin = v.island.map_or_else(|| "seed".to_string(), |i| format!("island-{i}"));
            let parents = if v.parent_variants.is_empty() {
                "-".to_string()
            } else {
                v.parent_variants.join(",")
            };
            let hold = v
                .holdout
                .as_ref()
                .map_or_else(String::new, |h| format!(" | holdout={}", h.score));
            out.push_str(&format!(
                "{}. `{}` ({origin}, parents: `{parents}`): train=`{}` ({}){hold} — {}\n",
                rank + 1,
                v.id,
                v.train_score,
                spec.direction.format_delta(v.train_score, seed_score),
                one_line(&v.summary, 180)
            ));
        }

        // Island AGENT_LOG
        out.push_str(&format!("\n### Island {} Lab Log (`AGENT_LOG`)\n", planned.island));
        if istate.history.is_empty() {
            out.push_str("- (No prior episodes on this island yet — start from `v0`.)\n");
        } else {
            let skip = istate.history.len().saturating_sub(max_history);
            if skip > 0 {
                out.push_str(&format!("- ({skip} earlier island episodes omitted)\n"));
            }
            for entry in istate.history.iter().skip(skip) {
                match entry {
                    IslandLogEntry::Scored {
                        variant_id,
                        parents,
                        mode,
                        score,
                        improved_island_best,
                        hypothesis,
                        summary,
                        ..
                    } => {
                        let badge = if *improved_island_best { "NEW ISLAND BEST" } else { "no improvement" };
                        out.push_str(&format!(
                            "- `{variant_id}` [{}; parents `{}`] score=`{score}` ({badge}): {} | hypothesis: {}\n",
                            mode.label(),
                            parents.join(","),
                            one_line(summary, 140),
                            one_line(hypothesis, 140)
                        ));
                    }
                    IslandLogEntry::Missed { mode, reason, note } => {
                        out.push_str(&format!(
                            "- [MISSED; {}] {}: {}\n",
                            mode.label(),
                            one_line(reason, 100),
                            one_line(note, 140)
                        ));
                    }
                }
            }
        }
        out
    }

    pub fn render_markdown(&self, o: &mut String) {
        let Some(spec) = &self.spec else { return };
        o.push_str("\n## Autoresearch\n\n");
        o.push_str(&format!(
            "- Direction: **{}**\n- Budget: **{} / {}** experiments\n- Epoch length: **{}** | Patience: **{}**\n- Mutable globs: `{}`\n",
            spec.direction.as_str(),
            self.experiments_completed(),
            spec.max_experiments,
            spec.epoch_len,
            spec.patience,
            spec.mutable_globs.join("`, `")
        ));
        if !spec.frozen_globs.is_empty() {
            o.push_str(&format!("- Frozen globs: `{}`\n", spec.frozen_globs.join("`, `")));
        }
        if let Some(w) = &self.adopted_winner {
            o.push_str(&format!("- Adopted winner: **{w}**\n"));
        }

        o.push_str("\n### Islands\n\n");
        for isl in &self.islands {
            o.push_str(&format!(
                "- **island-{}**: best **{}** (`{}`), experiments `{}`, missed `{}`, stagnation `{}` — prior: {}\n",
                isl.island,
                isl.best_variant,
                isl.best_score,
                isl.experiments_run,
                isl.episodes_missed,
                isl.stagnation,
                one_line(&isl.prior, 200)
            ));
        }

        o.push_str("\n### Variant Leaderboard\n\n");
        for v in self.leaderboard() {
            let origin = v.island.map_or_else(|| "seed".to_string(), |i| format!("island-{i}"));
            let hold = v
                .holdout
                .as_ref()
                .map_or_else(String::new, |h| format!(", holdout `{}` (passed: {})", h.score, h.passed));
            o.push_str(&format!(
                "- **{}** [{}] train `{}` (passed: {}){hold} parents `[{}]` (eval `out:{}`): {}\n",
                v.id,
                origin,
                v.train_score,
                v.train_passed,
                v.parent_variants.join(", "),
                &v.eval_blob.as_str()[..v.eval_blob.as_str().len().min(12)],
                one_line(&v.summary, 240)
            ));
        }
    }

    pub fn summarize_op(op: &AutoresearchOp) -> String {
        match op {
            AutoresearchOp::Init { spec, seed_score, summary, .. } => format!(
                "autoresearch init ({}, {} islands, seed v0={seed_score}): {summary}",
                spec.direction.as_str(),
                spec.island_priors.len()
            ),
            AutoresearchOp::ExperimentAdd { island, mode, score, summary, .. } => {
                format!("autoresearch island-{island} [{}] score={score}: {summary}", mode.label())
            }
            AutoresearchOp::HoldoutRecord { variant_id, score, passed, .. } => {
                format!("autoresearch holdout {variant_id}: score={score} (passed={passed})")
            }
            AutoresearchOp::EpisodeMissed { island, reason, .. } => {
                format!("autoresearch island-{island} episode missed: {reason}")
            }
            AutoresearchOp::WinnerAdopt { variant_id, .. } => {
                format!("autoresearch adopted winner {variant_id}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(v: f64) -> FiniteF64 {
        FiniteF64::new(v).unwrap()
    }

    fn sample_spec() -> AutoresearchSpec {
        AutoresearchSpec {
            eval_train_cmd: "python3 eval.py --split train".into(),
            eval_holdout_cmd: Some("python3 eval.py --split holdout".into()),
            direction: MetricDirection::Minimize,
            target_score: Some(f(0.15)),
            stop_on_pass: false,
            mutable_globs: vec!["methods/**".into()],
            frozen_globs: vec!["eval.py".into()],
            island_priors: vec![
                "Coordinate gradient + momentum".into(),
                "Continuous logit relaxation".into(),
                "Bandit multi-restart".into(),
                "Iterated local search".into(),
            ],
            eval_timeout_s: 120,
            max_experiments: 20,
            epoch_len: 2,
            patience: 2,
        }
    }

    #[test]
    fn finite_f64_rejects_nan_and_inf_and_normalizes_zero() {
        assert!(FiniteF64::new(f64::NAN).is_err());
        assert!(FiniteF64::new(f64::INFINITY).is_err());
        assert!(FiniteF64::new(f64::NEG_INFINITY).is_err());
        assert_eq!(f(-0.0), f(0.0));
        let json = serde_json::to_string(&f(1.25)).unwrap();
        assert_eq!(json, "1.25");
        let back: FiniteF64 = serde_json::from_str(&json).unwrap();
        assert_eq!(back, f(1.25));
    }

    #[test]
    fn init_and_island_evolution_schedule_explore_recombine_and_escape() {
        let mut st = AutoresearchState::default();
        let init = AutoresearchOp::Init {
            spec: sample_spec(),
            seed_score: f(3.5),
            seed_passed: false,
            seed_metrics: BTreeMap::new(),
            seed_bundle_blob: BlobId::from("0".repeat(64)),
            seed_eval_blob: BlobId::from("1".repeat(64)),
            summary: "GCG seed baseline".into(),
        };
        st.validate(&init).unwrap();
        st.apply(&init, 1, &SessionId::from("s-root"));

        // Warm-up epoch (`epoch_len = 2`): cross-island checkout is gated off, mode is Explore.
        let p0 = st.plan_next_episode(0).unwrap();
        assert_eq!(p0.mode, EpochMode::Explore);
        assert!(!p0.allow_cross_island_checkout);
        let ctx_warmup = st.render_island_context(&p0, 10, 10);
        assert!(ctx_warmup.contains("Warm-up diversity gate"));

        // Island 1 finds a strong improvement `v1` (score 1.2 < 3.5).
        let exp1 = AutoresearchOp::ExperimentAdd {
            island: 1,
            parent_variants: vec!["v0".into()],
            mode: EpochMode::Explore,
            hypothesis: "ADC soft relaxation smooths discrete gradients".into(),
            summary: "ADC soft relaxation".into(),
            structural_change: true,
            score: f(1.2),
            passed: false,
            metrics: BTreeMap::new(),
            bundle_blob: BlobId::from("2".repeat(64)),
            diff_blob: None,
            eval_blob: BlobId::from("3".repeat(64)),
        };
        st.validate(&exp1).unwrap();
        st.apply(&exp1, 2, &SessionId::from("s-i1-1"));
        assert_eq!(st.islands[1].best_variant, "v1");
        assert_eq!(st.islands[1].stagnation, 0);

        // During warm-up, Island 0's context MUST NOT leak Island 1's `v1` on the leaderboard!
        let p0_still_warmup = st.plan_next_episode(0).unwrap();
        let ctx0 = st.render_island_context(&p0_still_warmup, 10, 10);
        assert!(!ctx0.contains("`v1`"), "warm-up gate should hide other islands' variants: {ctx0}");

        // Island 0 runs two non-improving experiments -> hits patience=2 AND epoch_len=2!
        for step in 0..2 {
            let miss_improve = AutoresearchOp::ExperimentAdd {
                island: 0,
                parent_variants: vec!["v0".into()],
                mode: EpochMode::Explore,
                hypothesis: format!("HP tweak {step}"),
                summary: format!("GCG temp tweak {step}"),
                structural_change: false,
                score: f(3.8 + step as f64 * 0.1),
                passed: false,
                metrics: BTreeMap::new(),
                bundle_blob: BlobId::from("4".repeat(64)),
                diff_blob: None,
                eval_blob: BlobId::from("5".repeat(64)),
            };
            st.validate(&miss_improve).unwrap();
            st.apply(&miss_improve, 3 + step, &SessionId::from("s-i0"));
        }
        assert_eq!(st.islands[0].stagnation, 2);

        // At stagnation == patience (2), Island 0 gets ESCAPE (requiring structural_change: true).
        let p0_escape = st.plan_next_episode(0).unwrap();
        assert_eq!(p0_escape.mode, EpochMode::Escape);
        assert!(p0_escape.allow_cross_island_checkout);

        // Submitting `structural_change: false` in Escape mode is mechanically refused!
        let hp_only = AutoresearchOp::ExperimentAdd {
            island: 0,
            parent_variants: vec!["v0".into()],
            mode: EpochMode::Escape,
            hypothesis: "just tune lr".into(),
            summary: "lr=0.02".into(),
            structural_change: false,
            score: f(3.6),
            passed: false,
            metrics: BTreeMap::new(),
            bundle_blob: BlobId::from("6".repeat(64)),
            diff_blob: None,
            eval_blob: BlobId::from("7".repeat(64)),
        };
        assert!(st.validate(&hp_only).unwrap_err().contains("structural_change: true"));

        // If Escape still doesn't beat best (stagnation becomes 3), next episode alternates to RECOMBINE with `v1`!
        st.apply(
            &AutoresearchOp::EpisodeMissed {
                island: 0,
                mode: EpochMode::Escape,
                reason: "timeout".into(),
                note: "perturbation timed out".into(),
            },
            6,
            &SessionId::from("s-i0"),
        );
        let p0_recombine = st.plan_next_episode(0).unwrap();
        assert_eq!(p0_recombine.mode, EpochMode::Recombine { partner_variant: "v1".into() });

        // Island 0 recombines `v0` + `v1` -> `v4` with score 0.12 <= target_score 0.15 -> triggers should_stop!
        let win = AutoresearchOp::ExperimentAdd {
            island: 0,
            parent_variants: vec!["v0".into(), "v1".into()],
            mode: p0_recombine.mode.clone(),
            hypothesis: "Fuse momentum gradients with ADC soft relaxation".into(),
            summary: "Momentum + ADC hybrid".into(),
            structural_change: true,
            score: f(0.12),
            passed: true,
            metrics: BTreeMap::new(),
            bundle_blob: BlobId::from("8".repeat(64)),
            diff_blob: None,
            eval_blob: BlobId::from("9".repeat(64)),
        };
        st.validate(&win).unwrap();
        st.apply(&win, 7, &SessionId::from("s-i0"));
        assert_eq!(st.best_train_variant().unwrap().id, "v4");
        assert!(st.should_stop().unwrap().contains("v4"));
    }
}
