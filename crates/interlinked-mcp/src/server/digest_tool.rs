//! Read-only deferred `interlinked_repo_digest` MCP tool backed by
//! `interlinked_cortex::build_repo_learning_digest`, `repo_knowledge.json`
//! (honoring `off_root`), and bounded `crate::map::build_repo_map` fallback.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::fs_walk::read_utf8_bounded_single_open;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::off_root::resolve_agent_data_dir;
use interlinked_cortex::{
    DigestTokenSavings, DistilledFact, DistilledFactKind, RepoKnowledgeGraph, RepoLearningDigest,
    SynthesizedRepoSkill, build_repo_learning_digest,
};
use interlinked_crypto::blake3_hash;

use super::knowledge::usize_to_json;

const DEFAULT_MAX_TOKENS: usize = 800;
const MIN_MAX_TOKENS: usize = 64;
const MAX_MAX_TOKENS: usize = 4_096;
const DEFAULT_MAX_SKILLS: usize = 3;
const MAX_MAX_SKILLS: usize = 8;
const MAX_KNOWLEDGE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const FALLBACK_MAP_MAX_FILES: usize = 32;
const FALLBACK_MAX_SYMBOLS_PER_FILE: usize = 8;

struct DigestArgs {
    query: Option<String>,
    max_tokens: usize,
    max_skills: usize,
    off_root: bool,
}

/// Handles `interlinked_repo_digest`, returning a compressed, secret-redacted
/// architectural digest and synthesized module skill cards strictly within `max_tokens`.
pub(super) fn handle_repo_digest(
    args: &JsonValue,
    target_root: &Path,
) -> Result<JsonValue, String> {
    let parsed = parse_digest_args(args)?;
    let (graph, graph_loaded) = load_or_build_fallback_graph(target_root, parsed.off_root)?;
    let digest = build_repo_learning_digest(
        &graph,
        parsed.query.as_deref(),
        parsed.max_tokens,
        parsed.max_skills,
    );
    Ok(digest_to_json(&digest, graph_loaded))
}

fn parse_digest_args(args: &JsonValue) -> Result<DigestArgs, String> {
    let query = match args.get("query") {
        None | Some(JsonValue::Null) => None,
        Some(val) => {
            let raw = val
                .as_str()
                .ok_or_else(|| "Invalid 'query': expected string.".to_string())?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    };

    let max_tokens = match args.get("max_tokens") {
        None | Some(JsonValue::Null) => DEFAULT_MAX_TOKENS,
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.clamp(MIN_MAX_TOKENS, MAX_MAX_TOKENS))
            .ok_or_else(|| "Invalid 'max_tokens': expected non-negative integer.".to_string())?,
    };

    let max_skills = match args.get("max_skills") {
        None | Some(JsonValue::Null) => DEFAULT_MAX_SKILLS,
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.min(MAX_MAX_SKILLS))
            .ok_or_else(|| "Invalid 'max_skills': expected non-negative integer.".to_string())?,
    };

    let off_root = match args.get("off_root") {
        None | Some(JsonValue::Null) => false,
        Some(val) => val
            .as_bool()
            .ok_or_else(|| "Invalid 'off_root': expected boolean.".to_string())?,
    };

    Ok(DigestArgs {
        query,
        max_tokens,
        max_skills,
        off_root,
    })
}

fn load_or_build_fallback_graph(
    target_root: &Path,
    off_root: bool,
) -> Result<(RepoKnowledgeGraph, bool), String> {
    let (_mode, data_dir) = resolve_agent_data_dir(target_root, off_root, None);
    let knowledge_path = data_dir.join("repo_knowledge.json");

    if knowledge_path.is_file() {
        let raw = read_utf8_bounded_single_open(&knowledge_path, MAX_KNOWLEDGE_FILE_BYTES)
            .ok_or_else(|| "Unable to read persisted 'repo_knowledge.json'.".to_string())?;
        let parsed =
            parse_json(&raw).map_err(|e| format!("Invalid JSON in 'repo_knowledge.json': {e}"))?;
        let graph = RepoKnowledgeGraph::from_json(&parsed)
            .map_err(|e| format!("Invalid RepoKnowledgeGraph in 'repo_knowledge.json': {e}"))?;
        return Ok((graph, true));
    }

    Ok((build_fallback_graph_from_map(target_root), false))
}

fn build_fallback_graph_from_map(target_root: &Path) -> RepoKnowledgeGraph {
    let mut graph = RepoKnowledgeGraph::new();
    let files = crate::map::build_repo_map(target_root, FALLBACK_MAP_MAX_FILES);

    for (idx, file) in files.iter().enumerate() {
        let summary = if file.symbols.is_empty() {
            format!(
                "Source module {} (PageRank {:.4})",
                file.rel_path, file.score
            )
        } else {
            let preview: Vec<&str> = file
                .symbols
                .iter()
                .take(FALLBACK_MAX_SYMBOLS_PER_FILE)
                .map(String::as_str)
                .collect();
            format!(
                "Symbols [{}] (total {}, PageRank {:.4})",
                preview.join(", "),
                file.symbols.len(),
                file.score
            )
        };
        let digest_input = format!("map:{}:{}:{summary}", idx + 1, file.rel_path);
        let merkle_hash = blake3_hash(digest_input.as_bytes());
        let epoch = u64::try_from(idx + 1).unwrap_or(1);
        let _ = graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            &file.rel_path,
            merkle_hash,
            epoch,
            &summary,
        );
    }

    graph
}

fn digest_to_json(digest: &RepoLearningDigest, graph_loaded: bool) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("graph_loaded".to_string(), JsonValue::Bool(graph_loaded));
    root.insert(
        "repo_focus".to_string(),
        JsonValue::Str(digest.repo_focus.clone()),
    );
    root.insert("max_tokens".to_string(), usize_to_json(digest.max_tokens));
    root.insert("used_tokens".to_string(), usize_to_json(digest.used_tokens));
    root.insert(
        "token_savings".to_string(),
        savings_to_json(&digest.token_savings),
    );
    root.insert(
        "top_facts".to_string(),
        JsonValue::Array(digest.top_facts.iter().map(fact_to_json).collect()),
    );
    root.insert(
        "synthesized_skills".to_string(),
        JsonValue::Array(
            digest
                .synthesized_skills
                .iter()
                .map(synthesized_skill_to_json)
                .collect(),
        ),
    );
    JsonValue::Object(root)
}

fn savings_to_json(savings: &DigestTokenSavings) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "indexed_fact_count".to_string(),
        usize_to_json(savings.indexed_fact_count),
    );
    obj.insert(
        "indexed_source_files".to_string(),
        usize_to_json(savings.indexed_source_files),
    );
    obj.insert(
        "raw_estimated_tokens".to_string(),
        usize_to_json(savings.raw_estimated_tokens),
    );
    obj.insert(
        "digest_estimated_tokens".to_string(),
        usize_to_json(savings.digest_estimated_tokens),
    );
    obj.insert(
        "saved_tokens".to_string(),
        usize_to_json(savings.saved_tokens),
    );
    obj.insert(
        "compression_ratio_permille".to_string(),
        JsonValue::Int(i64::from(savings.compression_ratio_permille)),
    );
    JsonValue::Object(obj)
}

fn fact_to_json(fact: &DistilledFact) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("fact_id".to_string(), JsonValue::Str(fact.fact_id.clone()));
    obj.insert(
        "kind".to_string(),
        JsonValue::Str(fact.kind.as_str().to_string()),
    );
    obj.insert(
        "subject_path".to_string(),
        JsonValue::Str(fact.subject_path.clone()),
    );
    obj.insert("summary".to_string(), JsonValue::Str(fact.summary.clone()));
    obj.insert(
        "occurrences".to_string(),
        JsonValue::Int(i64::from(fact.occurrences)),
    );
    obj.insert(
        "token_estimate".to_string(),
        usize_to_json(fact.token_estimate),
    );
    obj.insert(
        "created_epoch".to_string(),
        JsonValue::Int(i64::try_from(fact.created_epoch).unwrap_or(i64::MAX)),
    );
    JsonValue::Object(obj)
}

fn synthesized_skill_to_json(skill: &SynthesizedRepoSkill) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("name".to_string(), JsonValue::Str(skill.name.clone()));
    obj.insert(
        "description".to_string(),
        JsonValue::Str(skill.description.clone()),
    );
    obj.insert(
        "source_paths".to_string(),
        JsonValue::Array(
            skill
                .source_paths
                .iter()
                .cloned()
                .map(JsonValue::Str)
                .collect(),
        ),
    );
    obj.insert("fact_count".to_string(), usize_to_json(skill.fact_count));
    obj.insert(
        "estimated_tokens".to_string(),
        usize_to_json(skill.estimated_tokens),
    );
    obj.insert(
        "markdown".to_string(),
        JsonValue::Str(skill.markdown.clone()),
    );
    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::registry::Registry;
    use interlinked_cortex::{DistilledFactKind, RepoKnowledgeGraph};

    use super::*;
    use crate::server::{
        EvidenceSpillStore, ProgressiveGateway, handle_rpc_request,
        handle_rpc_request_with_gateway, tools::measure_tool_catalog_bpe_tokens,
    };

    static DIGEST_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Result<Self, String> {
            let seq = DIGEST_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-digest-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).map_err(|e| format!("create temp dir: {e}"))?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_registry() -> Registry {
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-digest-reg"))
    }

    fn build_tool_call(id: i64, name: &str, args_json: &str) -> Result<JsonValue, String> {
        let args = parse_json(args_json).map_err(|e| format!("parse args: {e}"))?;
        let mut params = BTreeMap::new();
        params.insert("name".to_string(), JsonValue::Str(name.to_string()));
        params.insert("arguments".to_string(), args);

        let mut req = BTreeMap::new();
        req.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
        req.insert("id".to_string(), JsonValue::Int(id));
        req.insert(
            "method".to_string(),
            JsonValue::Str("tools/call".to_string()),
        );
        req.insert("params".to_string(), JsonValue::Object(params));
        Ok(JsonValue::Object(req))
    }

    fn extract_structured(resp: &JsonValue) -> Result<&JsonValue, String> {
        let result = resp
            .get("result")
            .ok_or_else(|| format!("missing result in response: {}", resp.to_compact_string()))?;
        if result.get("isError") != Some(&JsonValue::Bool(false)) {
            return Err(format!(
                "tool returned error: {}",
                result.to_compact_string()
            ));
        }
        result
            .get("structuredContent")
            .ok_or_else(|| "missing structuredContent".to_string())
    }

    #[test]
    fn ambient_tools_list_stays_at_19_within_budget_and_find_tools_discovers_repo_digest()
    -> Result<(), String> {
        let dir = TempRepo::new("discover")?;
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        let list_req = parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .map_err(|e| format!("parse tools/list: {e}"))?;
        let list_resp =
            handle_rpc_request_with_gateway(&list_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected tools/list response".to_string())?;
        let ambient_len = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .ok_or_else(|| "missing tools array".to_string())?;
        assert_eq!(ambient_len, 19);

        let (wire_tokens, max_desc_tokens) = measure_tool_catalog_bpe_tokens();
        assert!(wire_tokens <= 3_000);
        assert!(max_desc_tokens <= 180);

        let find_req = build_tool_call(
            2,
            "interlinked_find_tools",
            r#"{"query":"repo digest learning skills","limit":5}"#,
        )?;
        let find_resp =
            handle_rpc_request_with_gateway(&find_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected find_tools response".to_string())?;
        let find_sc = extract_structured(&find_resp)?;
        let matches = find_sc
            .get("matches")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing matches array".to_string())?;
        assert!(
            matches
                .iter()
                .any(|m| m.get("name").and_then(JsonValue::as_str)
                    == Some("interlinked_repo_digest")),
            "expected interlinked_find_tools to discover interlinked_repo_digest"
        );

        Ok(())
    }

    #[test]
    fn tools_call_reads_persisted_repo_knowledge_graph_with_redaction_and_budget()
    -> Result<(), String> {
        let dir = TempRepo::new("persisted")?;
        let reg = test_registry();

        let synthetic_aws = format!("{}{}{}", "AK", "IA", "9876543210FEDCBA");
        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/interlinked-crypto/src/kem.rs",
                [0x44; 32],
                epoch,
                &format!(
                    "Verify constant-time ML-KEM decapsulation and scrub {synthetic_aws} tokens"
                ),
            );
        }
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/interlinked-mcp/src/server/tools.rs",
            [0x55; 32],
            4,
            "Register high-level Cortex synthesis tools as defer_loading true",
        );

        let agents_dir = dir.path().join(".agents");
        fs::create_dir_all(&agents_dir).map_err(|e| format!("mkdir .agents: {e}"))?;
        fs::write(
            agents_dir.join("repo_knowledge.json"),
            graph.to_json().to_pretty_string(),
        )
        .map_err(|e| format!("write repo_knowledge.json: {e}"))?;

        let req = build_tool_call(
            1,
            "interlinked_repo_digest",
            r#"{"query":"ML-KEM decapsulation","max_tokens":600,"max_skills":2,"off_root":false}"#,
        )?;
        let resp = handle_rpc_request(&req, dir.path(), &reg)
            .ok_or_else(|| "expected JSON-RPC response".to_string())?;
        let sc = extract_structured(&resp)?;

        assert_eq!(sc.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(sc.get("graph_loaded"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            sc.get("repo_focus"),
            Some(&JsonValue::Str("ML-KEM decapsulation".to_string()))
        );
        assert_eq!(sc.get("max_tokens"), Some(&JsonValue::Int(600)));

        let used_tokens = sc
            .get("used_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing used_tokens".to_string())?;
        assert!(used_tokens <= 600);

        let rendered = sc.to_compact_string();
        assert!(!rendered.contains(&synthetic_aws));

        let top_facts = sc
            .get("top_facts")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing top_facts".to_string())?;
        assert!(!top_facts.is_empty());

        let skills = sc
            .get("synthesized_skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing synthesized_skills".to_string())?;
        assert!(!skills.is_empty());
        assert!(skills.len() <= 2);

        let savings = sc
            .get("token_savings")
            .ok_or_else(|| "missing token_savings".to_string())?;
        assert_eq!(savings.get("indexed_fact_count"), Some(&JsonValue::Int(2)));
        assert_eq!(
            savings.get("digest_estimated_tokens"),
            Some(&JsonValue::Int(used_tokens))
        );

        Ok(())
    }

    #[test]
    fn tools_call_falls_back_to_repo_map_when_unindexed_or_empty() -> Result<(), String> {
        let dir = TempRepo::new("fallback")?;
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        // 1. Completely empty repo succeeds cleanly with graph_loaded = false.
        let empty_req = build_tool_call(
            1,
            "interlinked_repo_digest",
            r#"{"max_tokens":400,"max_skills":2}"#,
        )?;
        let empty_resp = handle_rpc_request(&empty_req, dir.path(), &reg)
            .ok_or_else(|| "expected empty fallback response".to_string())?;
        let empty_sc = extract_structured(&empty_resp)?;
        assert_eq!(empty_sc.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(empty_sc.get("graph_loaded"), Some(&JsonValue::Bool(false)));
        assert_eq!(empty_sc.get("used_tokens"), Some(&JsonValue::Int(0)));

        // 2. Unindexed repo with source files populates facts via build_repo_map without writing files.
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).map_err(|e| format!("mkdir src: {e}"))?;
        fs::write(
            src_dir.join("engine.rs"),
            "pub fn compute_digest() {}\npub struct DigestState {}\n",
        )
        .map_err(|e| format!("write engine.rs: {e}"))?;
        fs::write(
            src_dir.join("router.rs"),
            "pub fn dispatch_request() { compute_digest(); }\n",
        )
        .map_err(|e| format!("write router.rs: {e}"))?;

        let gw_call = build_tool_call(
            2,
            "interlinked_call_tool",
            r#"{"name":"interlinked_repo_digest","arguments":{"query":"compute_digest","max_tokens":500,"max_skills":2}}"#,
        )?;
        let gw_resp =
            handle_rpc_request_with_gateway(&gw_call, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected gateway digest response".to_string())?;
        let sc = extract_structured(&gw_resp)?;

        assert_eq!(sc.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(sc.get("graph_loaded"), Some(&JsonValue::Bool(false)));

        let top_facts = sc
            .get("top_facts")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing top_facts".to_string())?;
        assert!(!top_facts.is_empty());
        assert!(top_facts.iter().any(|f| {
            f.get("summary")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("compute_digest"))
        }));

        let used_tokens = sc
            .get("used_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing used_tokens".to_string())?;
        assert!(used_tokens <= 500);
        assert!(
            !dir.path().join(".agents/repo_knowledge.json").exists(),
            "interlinked_repo_digest must remain strictly read-only"
        );

        Ok(())
    }
}
