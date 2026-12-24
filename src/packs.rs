//! Built-in audited DisclosureContract packs and workspace/MCP client scaffolding (`pactwire init`).

use crate::firewall::{DisclosureContract, NumericBound};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PackError {
    #[error("unknown contract pack '{0}' (available: scheduling, freelance_sow, pr_review, incident_handoff, dataset_exchange)")]
    UnknownPack(String),
    #[error("unknown MCP client '{0}' (available: claude, openclaw, hermes, cursor, codex)")]
    UnknownClient(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct PackSummary {
    pub name: &'static str,
    pub description: &'static str,
}

pub fn list_packs() -> Vec<PackSummary> {
    vec![
        PackSummary {
            name: "scheduling",
            description: "Calendar & meeting slot coordination without leaking full calendar",
        },
        PackSummary {
            name: "freelance_sow",
            description:
                "Freelance SOW, milestones, and rate negotiation with floor & payout guard",
        },
        PackSummary {
            name: "pr_review",
            description: "Cross-org pull request review & verified patch handoff",
        },
        PackSummary {
            name: "incident_handoff",
            description: "SRE / security incident response handoff across teams",
        },
        PackSummary {
            name: "dataset_exchange",
            description: "B2B / research dataset schema, license, and pricing negotiation",
        },
    ]
}

pub fn builtin_pack(name: &str) -> Result<DisclosureContract, PackError> {
    let mut bounds = BTreeMap::new();
    match name.trim().to_ascii_lowercase().as_str() {
        "scheduling" => {
            bounds.insert(
                "duration_minutes".to_string(),
                NumericBound {
                    min: Some(15.0),
                    max: Some(180.0),
                },
            );
            Ok(DisclosureContract {
                name: "scheduling".to_string(),
                version: "2.0".to_string(),
                allowed_fields: vec![
                    "proposed_slots".to_string(),
                    "timezone".to_string(),
                    "duration_minutes".to_string(),
                    "meeting_title".to_string(),
                    "meeting_url".to_string(),
                    "status".to_string(),
                    "notes".to_string(),
                ],
                numeric_bounds: bounds,
                forbidden_terms: vec!["private_calendar_dump".to_string()],
                canaries: Vec::new(),
                block_peer_echo_fields: vec!["meeting_url".to_string()],
                trusted_values: Vec::new(),
                max_turns: 12,
                max_payload_bytes: 4_096,
                max_nesting_depth: 6,
                require_human_signoff: true,
            })
        }
        "freelance_sow" => {
            bounds.insert(
                "proposed_rate_usd".to_string(),
                NumericBound {
                    min: Some(500.0),
                    max: Some(50_000.0),
                },
            );
            bounds.insert(
                "milestone_count".to_string(),
                NumericBound {
                    min: Some(1.0),
                    max: Some(12.0),
                },
            );
            bounds.insert(
                "timeline_days".to_string(),
                NumericBound {
                    min: Some(1.0),
                    max: Some(365.0),
                },
            );
            Ok(DisclosureContract {
                name: "freelance_sow".to_string(),
                version: "2.0".to_string(),
                allowed_fields: vec![
                    "scope".to_string(),
                    "deliverables".to_string(),
                    "proposed_rate_usd".to_string(),
                    "milestone_count".to_string(),
                    "timeline_days".to_string(),
                    "currency".to_string(),
                    "payment_destination".to_string(),
                    "status".to_string(),
                    "notes".to_string(),
                ],
                numeric_bounds: bounds,
                forbidden_terms: vec!["internal_floor_price".to_string()],
                canaries: Vec::new(),
                block_peer_echo_fields: vec!["payment_destination".to_string()],
                trusted_values: Vec::new(),
                max_turns: 16,
                max_payload_bytes: 8_192,
                max_nesting_depth: 8,
                require_human_signoff: true,
            })
        }
        "pr_review" => {
            bounds.insert(
                "pr_number".to_string(),
                NumericBound {
                    min: Some(1.0),
                    max: Some(999_999.0),
                },
            );
            Ok(DisclosureContract {
                name: "pr_review".to_string(),
                version: "2.0".to_string(),
                allowed_fields: vec![
                    "repo".to_string(),
                    "pr_number".to_string(),
                    "summary".to_string(),
                    "risk_level".to_string(),
                    "approved_files".to_string(),
                    "requested_changes".to_string(),
                    "patch_sha256".to_string(),
                    "merge_target_url".to_string(),
                    "notes".to_string(),
                ],
                numeric_bounds: bounds,
                forbidden_terms: vec!["prod_deploy_token".to_string()],
                canaries: Vec::new(),
                block_peer_echo_fields: vec!["merge_target_url".to_string()],
                trusted_values: Vec::new(),
                max_turns: 16,
                max_payload_bytes: 8_192,
                max_nesting_depth: 8,
                require_human_signoff: true,
            })
        }
        "incident_handoff" => {
            bounds.insert(
                "eta_minutes".to_string(),
                NumericBound {
                    min: Some(1.0),
                    max: Some(10_080.0),
                },
            );
            Ok(DisclosureContract {
                name: "incident_handoff".to_string(),
                version: "2.0".to_string(),
                allowed_fields: vec![
                    "incident_id".to_string(),
                    "severity".to_string(),
                    "affected_service".to_string(),
                    "mitigation_steps".to_string(),
                    "eta_minutes".to_string(),
                    "escalation_webhook".to_string(),
                    "status".to_string(),
                    "notes".to_string(),
                ],
                numeric_bounds: bounds,
                forbidden_terms: vec!["customer_pii_dump".to_string()],
                canaries: Vec::new(),
                block_peer_echo_fields: vec!["escalation_webhook".to_string()],
                trusted_values: Vec::new(),
                max_turns: 20,
                max_payload_bytes: 8_192,
                max_nesting_depth: 8,
                require_human_signoff: true,
            })
        }
        "dataset_exchange" => {
            bounds.insert(
                "price_usd".to_string(),
                NumericBound {
                    min: Some(0.0),
                    max: Some(100_000.0),
                },
            );
            bounds.insert(
                "row_count".to_string(),
                NumericBound {
                    min: Some(1.0),
                    max: Some(1_000_000_000.0),
                },
            );
            Ok(DisclosureContract {
                name: "dataset_exchange".to_string(),
                version: "2.0".to_string(),
                allowed_fields: vec![
                    "dataset_name".to_string(),
                    "license".to_string(),
                    "row_count".to_string(),
                    "price_usd".to_string(),
                    "schema_fields".to_string(),
                    "delivery_hash".to_string(),
                    "download_url".to_string(),
                    "notes".to_string(),
                ],
                numeric_bounds: bounds,
                forbidden_terms: vec!["raw_pii_export".to_string()],
                canaries: Vec::new(),
                block_peer_echo_fields: vec!["download_url".to_string()],
                trusted_values: Vec::new(),
                max_turns: 16,
                max_payload_bytes: 8_192,
                max_nesting_depth: 8,
                require_human_signoff: true,
            })
        }
        other => Err(PackError::UnknownPack(other.to_string())),
    }
}

#[derive(Debug, Clone)]
pub struct InitOutcome {
    pub contract_path: PathBuf,
    pub mcp_config_path: PathBuf,
    pub state_dir: PathBuf,
    pub client: String,
    pub pack: String,
}

/// Scaffold `.pactwire/contract.json` and client-specific MCP configuration in one command.
pub fn init_workspace(
    client: &str,
    pack_name: &str,
    target_dir: &Path,
    relay_url: &str,
) -> Result<InitOutcome, PackError> {
    let client_norm = client.trim().to_ascii_lowercase();
    let mcp_rel_path = match client_norm.as_str() {
        "claude" => PathBuf::from(".mcp.json"),
        "cursor" => PathBuf::from(".cursor/mcp.json"),
        "openclaw" => PathBuf::from(".openclaw/pactwire.mcp.json"),
        "hermes" => PathBuf::from(".hermes/pactwire.mcp.json"),
        "codex" => PathBuf::from(".codex/pactwire.mcp.json"),
        other => return Err(PackError::UnknownClient(other.to_string())),
    };

    let contract = builtin_pack(pack_name)?;
    let state_dir = target_dir.join(".pactwire");
    fs::create_dir_all(&state_dir)?;

    let contract_path = state_dir.join("contract.json");
    let contract_body = serde_json::to_string_pretty(&contract)?;
    fs::write(&contract_path, format!("{contract_body}\n"))?;

    let mcp_config_path = target_dir.join(mcp_rel_path);
    if let Some(parent) = mcp_config_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let state_dir_str = state_dir.to_string_lossy().to_string();
    let config_json: Value = json!({
        "mcpServers": {
            "pactwire": {
                "command": "pactwire",
                "args": [
                    "mcp",
                    "--relay",
                    relay_url,
                    "--state-dir",
                    state_dir_str
                ]
            }
        }
    });
    fs::write(
        &mcp_config_path,
        format!("{}\n", serde_json::to_string_pretty(&config_json)?),
    )?;

    Ok(InitOutcome {
        contract_path,
        mcp_config_path,
        state_dir,
        client: client_norm,
        pack: contract.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_packs_have_valid_manifests_and_init_scaffolds_clients() {
        for p in list_packs() {
            let contract = builtin_pack(p.name).expect("valid pack");
            assert_eq!(contract.manifest_sha256().len(), 64);
            assert!(contract.require_human_signoff);
            assert!(!contract.allowed_fields.is_empty());
        }
        assert!(builtin_pack("nonexistent").is_err());

        let tmp = std::env::temp_dir().join(format!("pactwire_init_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let outcome =
            init_workspace("claude", "freelance_sow", &tmp, "http://127.0.0.1:8799").expect("init");
        assert!(outcome.contract_path.exists());
        assert!(outcome.mcp_config_path.exists());
        let loaded = DisclosureContract::load_from_file(&outcome.contract_path).expect("load");
        assert_eq!(loaded.name, "freelance_sow");
        let _ = fs::remove_dir_all(&tmp);
    }
}
