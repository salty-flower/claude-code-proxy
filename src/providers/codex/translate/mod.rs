pub mod accumulate;
pub mod live_stream;
pub mod model_allowlist;
pub mod model_catalog;
pub mod read_rewrite;
pub mod reasoning_signature;
pub mod reducer;
pub mod request;
pub mod stream;
pub mod web_search_compat;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IncompleteResponsePolicy {
    Error,
    AllowMaxOutputTokens,
}

/// Extract the serving model slug reported by the upstream Codex response body
/// on `response.created` or terminal `response.*` events.
pub(crate) fn response_body_model(payload: &serde_json::Value) -> Option<&str> {
    let kind = payload.get("type").and_then(serde_json::Value::as_str)?;
    if !matches!(
        kind,
        "response.created" | "response.completed" | "response.incomplete" | "response.done"
    ) {
        return None;
    }
    payload
        .pointer("/response/model")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|model| !model.is_empty())
}

/// Match requested and served model slugs (ASCII case-insensitive), accepting
/// an exact `<requested>-YYYY-MM-DD` dated snapshot of the same model.
pub(crate) fn models_match(requested: &str, served: &str) -> bool {
    let req = requested.trim();
    let srv = served.trim();
    if req.is_empty() || srv.is_empty() {
        return true;
    }
    if req.eq_ignore_ascii_case(srv) {
        return true;
    }
    let req_bytes = req.as_bytes();
    let srv_bytes = srv.as_bytes();
    if srv_bytes.len() == req_bytes.len() + 11
        && srv_bytes[..req_bytes.len()].eq_ignore_ascii_case(req_bytes)
    {
        let suffix = &srv_bytes[req_bytes.len()..];
        return suffix[0] == b'-'
            && suffix[1..5].iter().all(u8::is_ascii_digit)
            && suffix[5] == b'-'
            && suffix[6..8].iter().all(u8::is_ascii_digit)
            && suffix[8] == b'-'
            && suffix[9..11].iter().all(u8::is_ascii_digit);
    }
    false
}

/// Preserve `requested` on exact or dated-snapshot matches so downstream
/// clients keep stable model metadata, but surface `served` verbatim when the
/// upstream backend substituted another model.
pub(crate) fn resolve_effective_model(requested: &str, served: Option<&str>) -> String {
    if let Some(served) = served
        && !models_match(requested, served)
    {
        tracing::warn!(
            requested = requested,
            served = served,
            "Codex response body reported a different serving model than requested"
        );
        return served.to_string();
    }
    requested.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn models_match_allows_exact_and_dated_snapshot_only() {
        assert!(models_match("gpt-6.3-astra", "gpt-6.3-astra"));
        assert!(models_match("gpt-6.3-astra", "GPT-6.3-ASTRA"));
        assert!(models_match("gpt-6.3-astra", "gpt-6.3-astra-2026-12-15"));
        assert!(!models_match("gpt-6.3-astra", "gpt-5.6-luna"));
        assert!(!models_match("gpt-6.3-astra", "gpt-6.3-astra-mini"));
        assert!(!models_match("a", "é1234567890"));
    }

    #[test]
    fn resolve_effective_model_surfaces_only_real_substitution() {
        assert_eq!(
            resolve_effective_model("gpt-6.3-astra", Some("gpt-6.3-astra-2026-12-15")),
            "gpt-6.3-astra"
        );
        assert_eq!(
            resolve_effective_model("gpt-6.3-astra", Some("gpt-5.6-luna")),
            "gpt-5.6-luna"
        );
        assert_eq!(
            response_body_model(&json!({
                "type": "response.created",
                "response": {"id": "resp_1", "model": "gpt-5.6-luna"}
            })),
            Some("gpt-5.6-luna")
        );
    }
}
