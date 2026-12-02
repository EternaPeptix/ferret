//! `playbook_read`: progressive-disclosure on-demand methodology playbook reader.
//!
//! CONTRACT.
//!
//! - Read-only (`ToolClass::Read`): safe to run concurrently with other read-only calls.
//! - Looks up playbooks ONLY from `shared.role.playbooks` (the pack's validated in-memory map);
//!   never reads the filesystem at tool execution time and rejects non-slug names (no path
//!   traversal).
//! - When `name` is omitted or empty: returns the pack's available playbooks (name, description,
//!   tags) as `Body::Raw` (stored with a standard `out:<handle>` header), or a short message when
//!   the pack defines none.
//! - When `name` is provided: validates `valid_playbook_name(name)` and returns the full playbook
//!   as `Body::Raw` (appended at the tail of the conversation as a standard tool result, preserving
//!   the frozen KV-cache prefix). Unknown or invalid names return `ToolOutput::error` listing the
//!   available playbook slugs for the current pack.

use super::Shared;
use crate::playbooks::{format_listing, format_playbook, valid_playbook_name};
use async_trait::async_trait;
use ferret_core::event::{ToolClass, ToolSpec};
use ferret_tools::params::{opt, spec};
use ferret_tools::{Body, Tool, ToolCtx, ToolOutput};
use serde_json::{Map, Value};
use std::sync::Arc;

pub struct PlaybookRead(pub Arc<Shared>);

#[async_trait]
impl Tool for PlaybookRead {
    fn spec(&self) -> ToolSpec {
        spec(
            "playbook_read",
            "Load a methodology playbook for this pack on demand, or list available playbooks when `name` is omitted. Read-only; returns the playbook body as a standard tool output.",
            ToolClass::Read,
            &[opt(
                "name",
                "string",
                "Playbook slug to load (for example `waf-parser-differential`). Omit or leave empty to list available playbooks.",
            )],
        )
    }

    async fn run(&self, _ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let name = args.get("name").and_then(Value::as_str).map(str::trim).unwrap_or("");
        let playbooks = &self.0.role.playbooks;
        let pack = &self.0.role.pack;

        if name.is_empty() {
            if playbooks.is_empty() {
                return ToolOutput::ok(
                    "0 playbooks",
                    Body::Message(format!("No playbooks are defined for pack \"{pack}\".")),
                );
            }
            let listing = format_listing(pack, playbooks);
            return ToolOutput::ok(format!("{} playbooks", playbooks.len()), Body::Raw(listing.into_bytes()));
        }

        let available: Vec<&str> = playbooks.keys().map(String::as_str).collect();
        if !valid_playbook_name(name) {
            return if available.is_empty() {
                ToolOutput::error(format!(
                    "Invalid playbook name \"{name}\": use a canonical slug (a-z, 0-9, `-`). Pack \"{pack}\" has no playbooks."
                ))
            } else {
                ToolOutput::error(format!(
                    "Invalid playbook name \"{name}\": use a canonical slug (a-z, 0-9, `-`). Available playbooks in pack \"{pack}\": {}.",
                    available.join(", ")
                ))
            };
        }

        let Some(pb) = playbooks.get(name) else {
            return if available.is_empty() {
                ToolOutput::error(format!("Unknown playbook \"{name}\": pack \"{pack}\" has no playbooks."))
            } else {
                ToolOutput::error(format!(
                    "Unknown playbook \"{name}\" in pack \"{pack}\". Available playbooks: {}.",
                    available.join(", ")
                ))
            };
        };

        ToolOutput::ok(format!("playbook {name}"), Body::Raw(format_playbook(pb).into_bytes()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::testkit::rig_with;
    use crate::pack::{system_prompt, Packs, PromptEnv};
    use ferret_core::config::AgentsCfg;
    use ferret_core::event::{ToolClass, ToolStatus};
    use ferret_core::ledger::LedgerOp;
    use ferret_core::prefix::{PrefixCheck, PrefixGuard};
    use ferret_core::Message;
    use serde_json::json;

    fn prompt_env() -> PromptEnv {
        PromptEnv {
            workspace: "/w".into(),
            platform: "linux".into(),
            sandbox: "sb".into(),
            network: "net".into(),
            project_instructions: Vec::new(),
            target: None,
        }
    }

    #[tokio::test]
    async fn lists_and_loads_vr_and_webapp_playbooks_as_stored_outputs() {
        let packs = Packs::builtin().unwrap();

        let vr_role = packs.role(Some("vr"), Some("researcher")).unwrap().clone();
        let rig = rig_with(vr_role, false, true, AgentsCfg::default());

        // Omit `name` -> lists playbooks with descriptions and tags.
        let list_res = rig.call("playbook_read", json!({})).await;
        assert_eq!(list_res.status, ToolStatus::Ok, "{}", list_res.text);
        assert_eq!(list_res.class, ToolClass::Read);
        let list_blob = list_res.output.as_ref().expect("stored listing output");
        let list_body = String::from_utf8(rig.env.ctx.blobs.read_all(&list_blob.id).unwrap()).unwrap();
        assert!(list_body.contains("client-parser-escalation"), "{list_body}");
        assert!(list_body.contains("deterministic-sink-sweep"), "{list_body}");
        assert!(list_body.contains("[tags:"), "{list_body}");

        // Empty string also lists.
        let empty_res = rig.call("playbook_read", json!({"name": "   "})).await;
        assert_eq!(empty_res.status, ToolStatus::Ok, "{}", empty_res.text);
        assert!(empty_res.output.is_some());

        // Fetch specific playbook -> returns full body as stored `out:<handle>` output.
        let load_res = rig.call("playbook_read", json!({"name": "client-parser-escalation"})).await;
        assert_eq!(load_res.status, ToolStatus::Ok, "{}", load_res.text);
        assert_eq!(load_res.class, ToolClass::Read);
        let blob = load_res.output.as_ref().expect("stored playbook output");
        assert!(load_res.text.contains(&blob.handle()), "expected out:<handle> header: {}", load_res.text);
        let body = String::from_utf8(rig.env.ctx.blobs.read_all(&blob.id).unwrap()).unwrap();
        assert!(body.contains("# Playbook: client-parser-escalation"), "{body}");
        assert!(body.contains("Benign control"), "{body}");

        // Playbook output is guidance, never target evidence.
        rig.model_op(LedgerOp::ClaimAdd {
            text: "test claim".into(),
            assets: Vec::new(),
            branches_from: Vec::new(),
            challenges: Vec::new(),
        });
        let ev = rig
            .call(
                "evidence",
                json!({
                    "claim": "c1",
                    "handle": blob.handle(),
                    "start": 1,
                    "end": 1,
                    "quote": "# Playbook: client-parser-escalation",
                    "note": "trying to cite playbook as evidence",
                }),
            )
            .await;
        assert_eq!(ev.status, ToolStatus::Error);
        assert!(ev.text.contains("playbook_read"), "{}", ev.text);

        // Webapp pack playbook loads too.
        let web_role = packs.role(Some("webapp"), Some("exploit_worker")).unwrap().clone();
        let web_rig = rig_with(web_role, true, true, AgentsCfg::default());
        let waf_res = web_rig.call("playbook_read", json!({"name": "waf-parser-differential"})).await;
        assert_eq!(waf_res.status, ToolStatus::Ok, "{}", waf_res.text);
        let waf_blob = waf_res.output.as_ref().expect("stored waf playbook");
        let waf_body = String::from_utf8(web_rig.env.ctx.blobs.read_all(&waf_blob.id).unwrap()).unwrap();
        assert!(waf_body.contains("HTTP Parameter Pollution"), "{waf_body}");
    }

    #[tokio::test]
    async fn refuses_path_traversal_and_unknown_playbook_names() {
        let packs = Packs::builtin().unwrap();
        let vr_role = packs.role(Some("vr"), Some("scout")).unwrap().clone();
        let rig = rig_with(vr_role, true, true, AgentsCfg::default());

        for bad in ["../pack.toml", "../../etc/passwd", "playbooks/client-parser-escalation.md", "A/B", "..", "-bad"] {
            let res = rig.call("playbook_read", json!({"name": bad})).await;
            assert_eq!(res.status, ToolStatus::Error, "must refuse `{bad}`");
            assert!(res.text.contains("Invalid playbook name"), "{bad}: {}", res.text);
            assert!(res.text.contains("client-parser-escalation"), "{bad}: {}", res.text);
        }

        let unknown = rig.call("playbook_read", json!({"name": "nonexistent-guide"})).await;
        assert_eq!(unknown.status, ToolStatus::Error);
        assert!(unknown.text.contains("Unknown playbook \"nonexistent-guide\""), "{}", unknown.text);
        assert!(unknown.text.contains("client-parser-escalation"), "{}", unknown.text);
        assert!(unknown.text.contains("deterministic-sink-sweep"), "{}", unknown.text);
    }

    #[tokio::test]
    async fn handles_pack_without_playbooks_cleanly() {
        let packs = Packs::builtin().unwrap();
        let mut core_lead = packs.role(Some("core"), Some("lead")).unwrap().clone();
        core_lead.tools.push("playbook_read".into());
        let rig = rig_with(core_lead, false, true, AgentsCfg::default());

        let list = rig.call("playbook_read", json!({})).await;
        assert_eq!(list.status, ToolStatus::Ok, "{}", list.text);
        assert!(list.text.contains("No playbooks are defined"), "{}", list.text);

        let missing = rig.call("playbook_read", json!({"name": "anything"})).await;
        assert_eq!(missing.status, ToolStatus::Error);
        assert!(missing.text.contains("has no playbooks"), "{}", missing.text);
    }

    #[tokio::test]
    async fn loading_a_playbook_preserves_prefix_guard_invariant() {
        let packs = Packs::builtin().unwrap();
        let vr = packs.get("vr").unwrap();
        let role = vr.roles.get("researcher").unwrap().clone();
        let sys = system_prompt(&role, &vr.preamble, &prompt_env());
        let rig = rig_with(role.clone(), false, true, AgentsCfg::default());

        let mut guard = PrefixGuard::new();
        let mut messages = vec![Message::system(&sys), Message::user("Audit the image fetcher.")];
        assert_eq!(guard.check(0, &messages), PrefixCheck::NewEpoch);

        // Model invokes `playbook_read`; only the tool call + tool result append at the tail.
        let res = rig.call("playbook_read", json!({"name": "client-parser-escalation"})).await;
        assert_eq!(res.status, ToolStatus::Ok);
        // System prompt and tool list remain byte-for-byte identical.
        assert_eq!(sys, system_prompt(&role, &vr.preamble, &prompt_env()));
        messages.push(Message::assistant("Calling playbook_read."));
        messages.push(Message::tool("call-1", &res.text));
        assert_eq!(guard.check(0, &messages), PrefixCheck::Ok);
    }
}
