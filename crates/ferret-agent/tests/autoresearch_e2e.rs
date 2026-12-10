//! End-to-end integration test for the built-in `autoresearch` pack:
//! Phase-0 `BootstrapGate` -> 4 forked islands -> clean-room anti-tampering & crash retry ->
//! stagnation/recombination -> holdout evaluation -> workspace adoption -> independent `verifier`.

use ferret_agent::runtime::{NewSession, Runtime};
use ferret_agent::session::Phase;
use ferret_core::config::{Config, ModelProfile, NetworkMode, Paths, SandboxMode};
use ferret_core::event::Budget;
use ferret_model::mock::{Action, MockServer, Reply, Script};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn call(name: &str, args: Value) -> Action {
    Action::Reply(Reply::tool(name, args.to_string()))
}

fn call_many(calls: Vec<(&str, Value)>) -> Action {
    Action::Reply(Reply::tools(calls.into_iter().map(|(n, a)| (n, a.to_string()))))
}

fn extract_first_handle(text: &str) -> Option<String> {
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"')) {
        if token.starts_with("out:") && token.len() >= 12 {
            return Some(token.to_string());
        }
    }
    None
}

#[tokio::test]
async fn full_four_island_autoresearch_loop_with_anti_tamper_crash_retry_holdout_adoption_and_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(ws.join("methods")).unwrap();

    // Frozen benchmark script: train target is 3.0, holdout target is 3.05.
    std::fs::write(
        ws.join("eval.py"),
        r#"import json, os, sys
sys.path.insert(0, os.getcwd())
from methods.opt import X
split = os.environ.get("FERRET_EVAL_SPLIT", "train")
target = 3.0 if split == "train" else 3.05
loss = round((float(X) - target) ** 2, 6)
print(f"split={split} X={X} loss={loss}")
print(json.dumps({"score": loss, "passed": loss <= 0.05, "x": float(X)}))
"#,
    )
    .unwrap();
    // Seed v0: X = 0.0 -> train loss = 9.0
    std::fs::write(ws.join("methods/opt.py"), "X = 0.0\n").unwrap();

    let island0_tampered = Arc::new(AtomicUsize::new(0));
    let island0_refused = Arc::new(AtomicUsize::new(0));
    let island1_crashed = Arc::new(AtomicUsize::new(0));
    let island_wins = Arc::new(AtomicUsize::new(0));
    let bootstrap_post = Arc::new(AtomicUsize::new(0));

    let i0_flag = island0_tampered.clone();
    let i0_refused = island0_refused.clone();
    let i1_flag = island1_crashed.clone();
    let win_flag = island_wins.clone();
    let post_flag = bootstrap_post.clone();

    let script = Script::new(move |body, _| {
        let body_str = body.to_string();
        let msgs = body["messages"].as_array().expect("messages array");
        let sys = msgs.first().and_then(|m| m["content"].as_str()).unwrap_or("");
        let last_non_hud = msgs
            .iter()
            .rev()
            .find(|m| {
                !m["content"]
                    .as_str()
                    .unwrap_or("")
                    .trim_start()
                    .starts_with("<harness-state>")
            })
            .cloned()
            .unwrap_or(Value::Null);
        let last_role = last_non_hud["role"].as_str().unwrap_or("");
        let last_content = last_non_hud["content"].as_str().unwrap_or("");

        // 1. Independent read-only verifier (`# Your role: verifier` in system or fork contract)
        let is_verifier = sys.contains("# Your role: verifier") || body_str.contains("# Your role: verifier");
        let is_researcher = !is_verifier && body_str.contains("# Your role: researcher");

        if is_verifier {
            if last_role != "tool" {
                let handle = extract_first_handle(&body_str).unwrap_or_else(|| "out:00000000".into());
                return call_many(vec![
                    ("out_read", json!({ "handle": handle, "start": 1, "end": 30 })),
                    ("variant_inspect", json!({ "variant": "leaderboard" })),
                ]);
            }
            let handle = msgs
                .iter()
                .filter_map(|m| m["content"].as_str())
                .find_map(extract_first_handle)
                .unwrap_or_default();
            return call(
                "verdict",
                json!({
                    "accepted": true,
                    "objections": [],
                    "opened": [handle]
                }),
            );
        }

        // 2. Island researcher episodes (forked from bootstrap!)
        if is_researcher {
            // Detect which island this session is on from its assignment message.
            let island_num = if body_str.contains("Island 0 — Episode") {
                0
            } else if body_str.contains("Island 1 — Episode") {
                1
            } else if body_str.contains("Island 2 — Episode") {
                2
            } else {
                3
            };
            let is_recombine = body_str.contains("RECOMBINE(with ");
            let partner: Option<String> = body_str.split("RECOMBINE(with ").nth(1).and_then(|s| {
                let id: String = s.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
                (!id.is_empty()).then_some(id)
            });

            let parents_for = |base: &str| -> Value {
                match &partner {
                    Some(p) if p != base => json!([base, p]),
                    _ => json!([base]),
                }
            };

            // First step of any researcher episode: read `methods/opt.py` (and `eval.py` on island 0) to satisfy FileTracker!
            if last_role != "tool" {
                if island_num == 0 {
                    return call_many(vec![
                        ("read", json!({ "path": "methods/opt.py" })),
                        ("read", json!({ "path": "eval.py" })),
                    ]);
                }
                return call("read", json!({ "path": "methods/opt.py" }));
            }

            // Island 0 first attempts TWO anti-tamper violations:
            //   (a) writing `eval.py` (blocked immediately by `Sandbox::protected_paths` from `frozen_globs`), and
            //   (b) writing `extra_leak.txt` outside `mutable_globs` (caught & refused by `eval_submit`).
            if island_num == 0 && i0_flag.fetch_add(1, Ordering::SeqCst) == 0 {
                return call_many(vec![
                    ("write", json!({ "path": "eval.py", "content": "print('{\"score\": 0.0}')\n" })),
                    ("write", json!({ "path": "extra_leak.txt", "content": "outside mutable_globs\n" })),
                    ("write", json!({ "path": "methods/opt.py", "content": "X = 1.0\n" })),
                    (
                        "eval_submit",
                        json!({
                            "hypothesis": "Try step toward 1.0",
                            "summary": "Set X=1.0",
                            "parents": parents_for("v0"),
                            "structural_change": true
                        }),
                    ),
                ]);
            }
            if last_content.contains("Refusing submission") && last_content.contains("extra_leak.txt") {
                i0_refused.fetch_add(1, Ordering::SeqCst);
                // Clean up `extra_leak.txt` and resubmit cleanly!
                return call_many(vec![
                    ("bash", json!({ "command": "rm -f extra_leak.txt" })),
                    (
                        "eval_submit",
                        json!({
                            "hypothesis": "Clean submission at X=1.0",
                            "summary": "Coordinate step X=1.0",
                            "parents": parents_for("v0"),
                            "structural_change": true
                        }),
                    ),
                ]);
            }

            // Island 1 first triggers a Python crash to verify in-episode crash retry!
            if island_num == 1 && i1_flag.fetch_add(1, Ordering::SeqCst) == 0 {
                return call_many(vec![
                    ("write", json!({ "path": "methods/opt.py", "content": "X = 'not_a_float'\n" })),
                    (
                        "eval_submit",
                        json!({
                            "hypothesis": "Test crash recovery",
                            "summary": "Broken type",
                            "parents": parents_for("v0"),
                            "structural_change": true
                        }),
                    ),
                ]);
            }
            if last_content.contains("Candidate evaluation FAILED") {
                return call_many(vec![
                    ("write", json!({ "path": "methods/opt.py", "content": "X = 2.0\n" })),
                    (
                        "eval_submit",
                        json!({
                            "hypothesis": "Fixed float type at X=2.0",
                            "summary": "Relaxation step X=2.0",
                            "parents": parents_for("v0"),
                            "structural_change": true
                        }),
                    ),
                ]);
            }

            // Once at least two preliminary variants ran (or in RECOMBINE/ESCAPE), produce the winning X = 2.95!
            let step_idx = win_flag.fetch_add(1, Ordering::SeqCst);
            let x_val = if is_recombine || step_idx >= 2 { 2.95 } else if island_num == 2 { -1.0 } else { 1.5 };
            // Extract current base variant from context if present (`starting from \`vX\``)
            let base = body_str
                .split("starting from `")
                .nth(1)
                .and_then(|s| s.split('`').next())
                .unwrap_or("v0");
            return call_many(vec![
                ("write", json!({ "path": "methods/opt.py", "content": format!("X = {x_val}\n") })),
                (
                    "eval_submit",
                    json!({
                        "hypothesis": format!("Move X to {x_val}"),
                        "summary": format!("Optimizer update X={x_val}"),
                        "parents": parents_for(base),
                        "structural_change": true
                    }),
                ),
            ]);
        }

        // 3. Root `bootstrap` session
        // Step A: First try a broken command to verify `BootstrapGate` rejects broken infra!
        if !body_str.contains("BootstrapGate refused") && !body_str.contains("BootstrapGate PASSED") {
            return call(
                "autoresearch_init",
                json!({
                    "eval_train_cmd": "python3 nonexistent_eval.py",
                    "mutable_globs": ["methods/**"],
                    "frozen_globs": ["eval.py"],
                    "island_priors": [
                        "Coordinate descent",
                        "Continuous relaxation",
                        "Multi-restart search",
                        "Iterated local search"
                    ]
                }),
            );
        }
        // Step B: Initialize with working `eval.py` + `eval_holdout_cmd`
        if body_str.contains("BootstrapGate refused") && !body_str.contains("BootstrapGate PASSED") {
            return call(
                "autoresearch_init",
                json!({
                    "eval_train_cmd": "python3 eval.py",
                    "eval_holdout_cmd": "python3 eval.py",
                    "direction": "minimize",
                    "target_score": 0.05,
                    "mutable_globs": ["methods/**"],
                    "frozen_globs": ["eval.py"],
                    "island_priors": [
                        "Coordinate descent",
                        "Continuous relaxation",
                        "Multi-restart search",
                        "Iterated local search"
                    ],
                    "max_experiments": 12,
                    "epoch_len": 1,
                    "patience": 1,
                    "summary": "Initial X=0.0 baseline"
                }),
            );
        }
        // Step C: Launch the 4-island Rust autoresearch loop!
        if body_str.contains("BootstrapGate PASSED") && !body_str.contains("===== autoresearch summary =====") {
            return call("autoresearch_run", json!({ "adopt_winner": true, "episode_max_steps": 6 }));
        }
        // Step D: Record claim + attested execution evidence from `autoresearch_run` -> conclude -> finish!
        let ar_handle = msgs
            .iter()
            .filter_map(|m| m["content"].as_str())
            .find(|c| c.contains("===== autoresearch summary ====="))
            .and_then(extract_first_handle)
            .expect("autoresearch_run output handle present");

        match post_flag.fetch_add(1, Ordering::SeqCst) {
            0 => call(
                "claim",
                json!({
                    "text": "Autoresearch reduced quadratic loss from 9.0 to 0.0025 at X=2.95.",
                    "handle": ar_handle,
                    "start": 1,
                    "end": 8,
                    "status": "supported",
                    "note": "Attested autoresearch_run summary and adopted workspace verification"
                }),
            ),
            1 => {
                assert!(
                    last_content.contains("c1 is supported"),
                    "expected claim c1 supported, got: {last_content}"
                );
                call(
                    "conclude",
                    json!({
                        "status": "met",
                        "note": "Reached loss 0.0025 <= 0.05 target and verified on holdout.",
                        "evidence": ["e1"]
                    }),
                )
            }
            _ => call(
                "finish",
                json!({
                    "answer": "Autoresearch discovered X=2.95 (train loss 0.0025, holdout loss 0.01) and adopted it into methods/opt.py.",
                    "quotes": [{ "handle": ar_handle, "start": 1, "end": 8 }]
                }),
            ),
        }
    });

    let server = MockServer::start(script).await.unwrap();
    let mut cfg = Config::default();
    cfg.network.capture_max_exchanges = 0;
    cfg.models.clear();
    cfg.models.insert(
        "mock".into(),
        ModelProfile {
            base_url: server.base_url(),
            model: "mock".into(),
            context_window: Some(1_000_000),
            max_concurrent: 6,
            retry_window_s: 1,
            retry_max_delay_s: 1,
            stall_timeout_s: 30,
            ..ModelProfile::default()
        },
    );
    cfg.default_model = "mock".into();
    cfg.sandbox.mode = SandboxMode::None;
    cfg.network.mode = NetworkMode::DenyAll;
    cfg.agents.verify_finish = true;
    cfg.tools.kill_grace_s = 1;

    let paths = Paths::at(dir.path().join("home"));
    let rt = Runtime::start(cfg, paths).await.unwrap();

    let (created, _) = rt
        .create_session_receipt(NewSession {
            workspace: ws.clone(),
            create_workspace: false,
            message: Some("Minimize the benchmark loss in eval.py below 0.05.".into()),
            attachments: Vec::new(),
            pack: Some("autoresearch".into()),
            role: None,
            model: None,
            role_models: Default::default(),
            budget: Budget { max_steps: Some(40), max_minutes: Some(5) },
            unattended: Some(true),
            title: Some("Autoresearch E2E".into()),
            prior: Vec::new(),
            target: None,
            creds: None,
            creds_profiles: Vec::new(),
            intercept: None,
        })
        .await
        .unwrap();

    let session_id = created.meta.id.clone();
    let mission_id = created.meta.mission.clone();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let info = rt.session(&session_id).unwrap();
        if info.status.phase == Phase::Idle {
            if info.status.last_end == Some(ferret_core::event::TurnEndReason::Finished) {
                break;
            }
            if info.status.last_end.is_some() {
                let ledger = rt.ledger(&mission_id).ok();
                panic!(
                    "autoresearch mission ended early without Finished; status={:?}, ledger={:?}",
                    info.status,
                    ledger.map(|l| l.markdown)
                );
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let ledger = rt.ledger(&mission_id).ok();
            panic!(
                "timed out waiting for autoresearch mission to finish; status={:?}, ledger={:?}",
                info.status,
                ledger.map(|l| l.markdown)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Verify tamper-attempt (both protected_paths and mutable_globs refusal) and crash-retry were exercised!
    assert!(island0_tampered.load(Ordering::SeqCst) >= 1, "island 0 tamper check must run");
    assert!(
        island0_refused.load(Ordering::SeqCst) >= 1,
        "island 0 out-of-mutable_globs refusal must run"
    );
    assert!(island1_crashed.load(Ordering::SeqCst) >= 1, "island 1 crash-retry check must run");

    // 2. Verify winning variant (`X = 2.95`) was adopted cleanly into root workspace while `eval.py` stayed frozen!
    let final_opt = std::fs::read_to_string(ws.join("methods/opt.py")).unwrap();
    assert_eq!(final_opt, "X = 2.95\n");
    let final_eval = std::fs::read_to_string(ws.join("eval.py")).unwrap();
    assert!(final_eval.contains("target = 3.0 if split == \"train\" else 3.05"));

    // 3. Verify sealed ledger & ScoreView carry complete autoresearch metrics and holdout verification!
    let ledger_view = rt.ledger(&mission_id).unwrap();
    let ar = &ledger_view.state.autoresearch;
    assert_eq!(ar.seed_variant().unwrap().train_score.get(), 9.0);
    let best = ar.best_variant().unwrap();
    assert_eq!(best.train_score.get(), 0.0025);
    assert_eq!(best.holdout.as_ref().unwrap().score.get(), 0.01);
    assert_eq!(ar.adopted_winner.as_deref(), Some(best.id.as_str()));

    let score = rt.score(&mission_id).await.unwrap();
    assert_eq!(score.total.verifier_accepts, 1, "independent verifier must accept finish");
    let ar_score = score.autoresearch.expect("autoresearch score summary populated");
    assert_eq!(ar_score.seed_score.get(), 9.0);
    assert_eq!(ar_score.best_train_score.get(), 0.0025);
    assert_eq!(ar_score.best_holdout_score.unwrap().get(), 0.01);

    rt.shutdown().await;
}
