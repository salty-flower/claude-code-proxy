use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasProvider {
    Codex,
    Kimi,
}

impl AliasProvider {
    pub fn as_str(&self) -> &str {
        match self {
            AliasProvider::Codex => "codex",
            AliasProvider::Kimi => "kimi",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub bind_address: String,
    pub port: u16,
    pub alias_provider: AliasProvider,
    pub log_verbose: bool,
    pub log_stderr: bool,
    pub config_dir: PathBuf,
}

#[derive(Deserialize)]
struct FileConfig {
    #[serde(rename = "bindAddress")]
    pub bind_address: Option<String>,
    pub port: Option<u16>,
    #[serde(rename = "aliasProvider")]
    pub alias_provider: Option<String>,
    #[serde(rename = "autoReviewModel")]
    pub auto_review_model: Option<String>,
    #[serde(rename = "autoReviewEffort")]
    pub auto_review_effort: Option<serde_json::Value>,
    pub log: Option<FileLog>,
    pub kimi: Option<KimiConfig>,
    pub codex: Option<CodexConfig>,
    pub cursor: Option<CursorConfig>,
    pub grok: Option<GrokConfig>,
    pub opencode: Option<GatewayFileConfig>,
    pub commandcode: Option<GatewayFileConfig>,
    pub safeguard: Option<SafeguardFileConfig>,
}

#[derive(Deserialize, Clone)]
struct SafeguardFileConfig {
    pub model: Option<String>,
    #[serde(rename = "fallbackModel")]
    pub fallback_model: Option<String>,
    #[serde(rename = "timeoutMs")]
    pub timeout_ms: Option<u64>,
    #[serde(rename = "baseUrl")]
    pub base_url: Option<String>,
}

#[derive(Deserialize, Clone)]
struct CodexConfig {
    #[serde(rename = "rotateHelper")]
    pub rotate_helper: Option<Vec<String>>,
    #[serde(rename = "baseUrl")]
    pub base_url: Option<String>,
    #[serde(rename = "originator")]
    pub originator: Option<String>,
    #[serde(rename = "userAgent")]
    pub user_agent: Option<String>,
    #[serde(rename = "previousResponseId")]
    pub previous_response_id: Option<bool>,
    #[serde(rename = "requestCompression")]
    pub request_compression: Option<bool>,
    #[serde(rename = "serverCompaction")]
    pub server_compaction: Option<bool>,
    #[serde(rename = "responsesApi")]
    pub responses_api: Option<bool>,
    #[serde(rename = "fullLane")]
    pub full_lane: Option<bool>,
    #[serde(rename = "imagesApi")]
    pub images_api: Option<bool>,
    #[serde(rename = "imagesBaseUrl")]
    pub images_base_url: Option<String>,
    #[serde(rename = "transcriptionsApi")]
    pub transcriptions_api: Option<bool>,
    #[serde(rename = "serviceTier")]
    pub service_tier: Option<String>,
    #[serde(rename = "reasoningSummary")]
    pub reasoning_summary: Option<String>,
    #[serde(rename = "effort")]
    pub effort: Option<String>,
    #[serde(rename = "model")]
    pub model: Option<String>,
    pub transport: Option<String>,
    #[serde(rename = "headerTimeoutMs")]
    pub header_timeout_ms: Option<u64>,
}

#[derive(Deserialize, Clone)]
struct CursorConfig {
    #[serde(rename = "baseUrl")]
    pub base_url: Option<String>,
    #[serde(rename = "clientVersion")]
    pub client_version: Option<String>,
    #[serde(rename = "agentBundle")]
    pub agent_bundle: Option<String>,
}

#[derive(Deserialize, Clone)]
struct KimiConfig {
    #[serde(rename = "userAgent")]
    pub user_agent: Option<String>,
    #[serde(rename = "oauthHost")]
    pub oauth_host: Option<String>,
    #[serde(rename = "baseUrl")]
    pub base_url: Option<String>,
}

#[derive(Deserialize, Clone)]
struct GrokConfig {
    #[serde(rename = "baseUrl")]
    pub base_url: Option<String>,
    #[serde(rename = "clientVersion")]
    pub client_version: Option<String>,
}

#[derive(Deserialize, Clone)]
struct GatewayFileConfig {
    #[serde(rename = "apiKey")]
    pub api_key: Option<String>,
    #[serde(rename = "baseUrl")]
    pub base_url: Option<String>,
    #[serde(rename = "modelsFile")]
    pub models_file: Option<String>,
}

#[derive(Deserialize)]
struct FileLog {
    pub verbose: Option<bool>,
    pub stderr: Option<bool>,
}

fn parse_alias(raw: &str) -> Option<AliasProvider> {
    match raw {
        "codex" => Some(AliasProvider::Codex),
        "kimi" => Some(AliasProvider::Kimi),
        _ => None,
    }
}

fn read_file_config(config_dir: &Path) -> Option<FileConfig> {
    let path = config_dir.join("config.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn load_config() -> LoadedConfig {
    let env = paths::DirResolverEnv::default();
    let config_dir = paths::resolve_config_dir(&env);
    load_config_from_env(&env.env, config_dir)
}

pub fn load_config_for_env(env: &HashMap<String, String>) -> LoadedConfig {
    let home = env
        .get("HOME")
        .or_else(|| env.get("USERPROFILE"))
        .cloned()
        .unwrap_or_else(|| "/".to_string());
    let resolver_env = paths::DirResolverEnv {
        platform: std::env::consts::OS.to_string(),
        env: env.clone(),
        home,
    };
    let config_dir = paths::resolve_config_dir(&resolver_env);
    load_config_from_env(env, config_dir)
}

fn load_config_from_env(env: &HashMap<String, String>, config_dir: PathBuf) -> LoadedConfig {
    let file = read_file_config(&config_dir);

    let mut out = LoadedConfig {
        bind_address: "127.0.0.1".to_string(),
        port: 18765,
        alias_provider: AliasProvider::Codex,
        log_verbose: false,
        log_stderr: false,
        config_dir: config_dir.clone(),
    };

    if let Some(raw) = env.get("CCP_BIND_ADDRESS") {
        out.bind_address = raw.clone();
    } else if let Some(bind_address) = file.as_ref().and_then(|f| f.bind_address.clone()) {
        out.bind_address = bind_address;
    }

    if let Some(raw) = env.get("CCP_ALIAS_PROVIDER") {
        if let Some(alias) = parse_alias(raw) {
            out.alias_provider = alias;
        }
    } else if let Some(alias_provider) = file
        .as_ref()
        .and_then(|f| f.alias_provider.as_deref())
        .and_then(parse_alias)
    {
        out.alias_provider = alias_provider;
    }

    if let Some(raw) = env.get("PORT") {
        if let Ok(port) = raw.parse::<u16>() {
            out.port = port;
        }
    } else if let Some(port) = file.as_ref().and_then(|f| f.port) {
        out.port = port;
    }

    if env.contains_key("CCP_LOG_VERBOSE") {
        out.log_verbose = true;
    } else if let Some(value) = file
        .as_ref()
        .and_then(|f| f.log.as_ref().and_then(|v| v.verbose))
    {
        out.log_verbose = value;
    }

    if env.contains_key("CCP_LOG_STDERR") {
        out.log_stderr = true;
    } else if let Some(value) = file
        .as_ref()
        .and_then(|f| f.log.as_ref().and_then(|v| v.stderr))
    {
        out.log_stderr = value;
    }

    out
}

pub fn config_path() -> PathBuf {
    paths::config_dir().join("config.json")
}

pub fn port() -> u16 {
    load_config().port
}

pub fn bind_address() -> String {
    load_config().bind_address
}

pub fn alias_provider() -> AliasProvider {
    load_config().alias_provider
}

pub fn log_verbose() -> bool {
    load_config().log_verbose
}

pub fn log_stderr() -> bool {
    load_config().log_stderr
}

pub fn config_override_summary_lines(cfg: &LoadedConfig) -> Vec<String> {
    let file = read_file_config(&cfg.config_dir);
    let env: HashMap<_, _> = std::env::vars().collect();
    let mut out = Vec::new();
    if env.contains_key("CCP_BIND_ADDRESS") {
        out.push("bindAddress (env)".to_string());
    }
    if env.contains_key("PORT") {
        out.push("port (env)".to_string());
    }
    if env.contains_key("CCP_ALIAS_PROVIDER") {
        out.push("aliasProvider (env)".to_string());
    }
    if env.contains_key("CCP_LOG_VERBOSE") {
        out.push("log.verbose (env)".to_string());
    }
    if env.contains_key("CCP_LOG_STDERR") {
        out.push("log.stderr (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_RESPONSES_API") {
        out.push("codex.responsesApi (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_FULL_LANE") {
        out.push("codex.fullLane (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_IMAGES_API") {
        out.push("codex.imagesApi (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_IMAGES_BASE_URL") {
        out.push("codex.imagesBaseUrl (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_TRANSCRIPTIONS_API") {
        out.push("codex.transcriptionsApi (env)".to_string());
    }
    if env.contains_key("CCP_KIMI_OAUTH_HOST") {
        out.push("kimi.oauthHost (env)".to_string());
    }
    if env.contains_key("CCP_KIMI_BASE_URL") {
        out.push("kimi.baseUrl (env)".to_string());
    }
    if env.contains_key("CCP_CURSOR_BASE_URL") {
        out.push("cursor.baseUrl (env)".to_string());
    }
    if env.contains_key("CCP_CURSOR_CLIENT_VERSION") {
        out.push("cursor.clientVersion (env)".to_string());
    }
    if env.contains_key("CCP_CURSOR_CONTINUATION") {
        out.push("cursor.continuation (env)".to_string());
    }
    if env.contains_key("CCP_KIMI_USER_AGENT") {
        out.push("kimi.userAgent (env)".to_string());
    }
    if env.contains_key("CCP_GROK_BASE_URL") {
        out.push("grok.baseUrl (env)".to_string());
    }
    if env.contains_key("CCP_GROK_CLIENT_VERSION") {
        out.push("grok.clientVersion (env)".to_string());
    }
    if env.contains_key("CCP_OPENCODE_API_KEY") {
        out.push("opencode.apiKey (env)".to_string());
    } else if env.contains_key("OPENCODE_API_KEY") {
        out.push("opencode.apiKey (OpenCode env)".to_string());
    } else if env.contains_key("CCP_OPENCODE_API_KEY_FILE") {
        out.push("opencode.apiKey (env key file)".to_string());
    }
    if env.contains_key("CCP_OPENCODE_BASE_URL") {
        out.push("opencode.baseUrl (env)".to_string());
    }
    if env.contains_key("CCP_COMMANDCODE_API_KEY") {
        out.push("commandcode.apiKey (env)".to_string());
    } else if env.contains_key("CMD_API_KEY") {
        out.push("commandcode.apiKey (Command Code env)".to_string());
    } else if env.contains_key("CCP_COMMANDCODE_API_KEY_FILE") {
        out.push("commandcode.apiKey (env key file)".to_string());
    }
    if env.contains_key("CCP_COMMANDCODE_BASE_URL") {
        out.push("commandcode.baseUrl (env)".to_string());
    }
    if let Some(path) = env.get("CCP_COMMANDCODE_MODELS_FILE") {
        out.push(format!("commandcode.modelsFile (env): {path}"));
    }
    if env
        .get("CCP_CODEX_REASONING_SUMMARY")
        .is_some_and(|raw| !raw.is_empty())
    {
        out.push("CCP_CODEX_REASONING_SUMMARY (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_SERVER_COMPACTION") {
        out.push("CCP_CODEX_SERVER_COMPACTION (env)".to_string());
    }
    if env.contains_key("CCP_CODEX_REQUEST_COMPRESSION") {
        out.push("CCP_CODEX_REQUEST_COMPRESSION (env)".to_string());
    }
    if env
        .get("CCP_AUTO_REVIEW_MODEL")
        .is_some_and(|raw| !raw.is_empty())
    {
        out.push("CCP_AUTO_REVIEW_MODEL (env)".to_string());
    }
    if env
        .get("CCP_AUTO_REVIEW_EFFORT")
        .is_some_and(|raw| valid_auto_review_effort(raw))
    {
        out.push("CCP_AUTO_REVIEW_EFFORT (env)".to_string());
    }
    if env
        .get("CCP_SAFEGUARD_MODEL")
        .is_some_and(|raw| !raw.is_empty())
    {
        out.push("CCP_SAFEGUARD_MODEL (env)".to_string());
    }
    if env
        .get("CCP_SAFEGUARD_FALLBACK_MODEL")
        .is_some_and(|raw| !raw.is_empty())
    {
        out.push("CCP_SAFEGUARD_FALLBACK_MODEL (env)".to_string());
    }
    if env
        .get("CCP_SAFEGUARD_TIMEOUT_MS")
        .is_some_and(|raw| !raw.is_empty())
    {
        out.push("CCP_SAFEGUARD_TIMEOUT_MS (env)".to_string());
    }
    if env
        .get("CCP_SAFEGUARD_BASE_URL")
        .is_some_and(|raw| !raw.is_empty())
    {
        out.push("CCP_SAFEGUARD_BASE_URL (env)".to_string());
    }
    if let Some(file_cfg) = file {
        if let Some(bind_address) = file_cfg.bind_address {
            out.push(format!("bindAddress: {bind_address}"));
        }
        if let Some(p) = file_cfg.port {
            out.push(format!("port: {p}"));
        }
        if let Some(alias) = file_cfg.alias_provider {
            out.push(format!("aliasProvider: {alias}"));
        }
        if file_cfg
            .auto_review_model
            .is_some_and(|model| !model.is_empty())
        {
            out.push("autoReviewModel (config)".to_string());
        }
        if file_cfg
            .auto_review_effort
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .is_some_and(valid_auto_review_effort)
        {
            out.push("autoReviewEffort (config)".to_string());
        }
        if let Some(log) = file_cfg.log {
            if let Some(v) = log.verbose {
                out.push(format!("log.verbose: {v}"));
            }
            if let Some(v) = log.stderr {
                out.push(format!("log.stderr: {v}"));
            }
        }
        if let Some(opencode) = file_cfg.opencode {
            if opencode.api_key.is_some_and(|raw| !raw.is_empty()) {
                out.push("opencode.apiKey (config)".to_string());
            }
            if let Some(url) = opencode.base_url.filter(|raw| !raw.is_empty()) {
                out.push(format!("opencode.baseUrl: {url}"));
            }
        }
        if let Some(commandcode) = file_cfg.commandcode {
            if commandcode.api_key.is_some_and(|raw| !raw.is_empty()) {
                out.push("commandcode.apiKey (config)".to_string());
            }
            if let Some(url) = commandcode.base_url.filter(|raw| !raw.is_empty()) {
                out.push(format!("commandcode.baseUrl: {url}"));
            }
            if let Some(path) = commandcode.models_file.filter(|raw| !raw.is_empty()) {
                out.push(format!("commandcode.modelsFile: {path}"));
            }
        }
        if let Some(safeguard) = file_cfg.safeguard {
            if let Some(model) = safeguard.model.filter(|raw| !raw.is_empty()) {
                out.push(format!("safeguard.model: {model}"));
            }
            if let Some(fallback) = safeguard.fallback_model.filter(|raw| !raw.is_empty()) {
                out.push(format!("safeguard.fallbackModel: {fallback}"));
            }
            if let Some(ms) = safeguard.timeout_ms {
                out.push(format!("safeguard.timeoutMs: {ms}"));
            }
            if let Some(url) = safeguard.base_url.filter(|raw| !raw.is_empty()) {
                out.push(format!("safeguard.baseUrl: {url}"));
            }
        }
        if let Some(codex) = file_cfg.codex {
            if codex
                .reasoning_summary
                .is_some_and(|value| !value.is_empty())
            {
                out.push("codex.reasoningSummary (config)".to_string());
            }
            if let Some(enabled) = codex.server_compaction {
                out.push(format!("codex.serverCompaction: {enabled}"));
            }
            if let Some(enabled) = codex.request_compression {
                out.push(format!("codex.requestCompression: {enabled}"));
            }
            if codex.responses_api == Some(true) {
                out.push("codex.responsesApi: true".to_string());
            }
            if codex.full_lane == Some(true) {
                out.push("codex.fullLane: true".to_string());
            }
            if codex.images_api == Some(true) {
                out.push("codex.imagesApi: true".to_string());
            }
            if codex.images_base_url.is_some() {
                out.push("codex.imagesBaseUrl (config)".to_string());
            }
            if codex.transcriptions_api == Some(true) {
                out.push("codex.transcriptionsApi: true".to_string());
            }
            if let Some(ms) = codex.header_timeout_ms {
                out.push(format!("codex.headerTimeoutMs: {ms}"));
            }
        }
    }
    out
}

pub fn grok_base_url() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_GROK_BASE_URL") {
        return raw.clone();
    }
    if let Some(grok) = read_file_config(&paths::config_dir()).and_then(|f| f.grok)
        && let Some(url) = grok.base_url
    {
        return url;
    }
    "https://cli-chat-proxy.grok.com/v1".to_string()
}

pub fn grok_client_version() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_GROK_CLIENT_VERSION") {
        return raw.clone();
    }
    if let Some(grok) = read_file_config(&paths::config_dir()).and_then(|f| f.grok)
        && let Some(version) = grok.client_version
    {
        return version;
    }
    "1.0.13".to_string()
}

// ---------------------------------------------------------------------------
// Grok tool-image policy (CCP_GROK_TOOL_IMAGE)
// ---------------------------------------------------------------------------

/// How the Grok translator treats Anthropic `image` blocks (tool results and
/// top-level user messages). `omit` is the safe default: degrade to the L1
/// placeholder string. `reattach` keeps the placeholder in the tool output and
/// additionally appends a user message carrying the images as `input_image`
/// data URLs. `inline` sends the tool output itself as an array of
/// `input_text` + `input_image` parts (string-only outputs still serialize as
/// plain strings). `reject` restores the pre-L1 hard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrokToolImageMode {
    Omit,
    Reattach,
    Inline,
    Reject,
}

pub fn parse_grok_tool_image_mode(raw: Option<&str>) -> GrokToolImageMode {
    match raw.map(str::trim) {
        Some("reattach") => GrokToolImageMode::Reattach,
        Some("inline") => GrokToolImageMode::Inline,
        Some("reject") => GrokToolImageMode::Reject,
        // Any unknown/empty value degrades to the safe default.
        _ => GrokToolImageMode::Omit,
    }
}

pub fn grok_tool_image_mode() -> GrokToolImageMode {
    parse_grok_tool_image_mode(std::env::var("CCP_GROK_TOOL_IMAGE").ok().as_deref())
}

/// Warn once at startup when an unknown mode was requested. Called from the
/// Grok provider constructor rather than per request.
pub fn warn_grok_tool_image_mode_once(log: &crate::logging::Logger) {
    match std::env::var("CCP_GROK_TOOL_IMAGE")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some(other) if !matches!(other, "" | "omit" | "reattach" | "inline" | "reject") => {
            let mut fields = serde_json::Map::new();
            fields.insert(
                "value".to_string(),
                serde_json::Value::String(other.to_string()),
            );
            log.warn(
                "unrecognized CCP_GROK_TOOL_IMAGE value; falling back to omit",
                Some(fields),
            );
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Grok hosted-search policy (CCP_GROK_HOSTED_SEARCH)
// ---------------------------------------------------------------------------

/// Whether the Grok translator replaces caller search tools with xAI-hosted
/// search and requires hosted tool use on explicit search turns.
///
/// The disabled policy preserves caller tools, instructions, and tool choice.
/// It adds `x_search` only to X-specific turns because the caller has no
/// equivalent access to xAI's X index.
///
/// The enabled policy favors xAI-hosted search and citations. Hosted tools
/// replace caller search implementations, matching turns receive search
/// guidance, and explicit search turns use `tool_choice: required`.
///
/// Set `CCP_GROK_HOSTED_SEARCH` to `1`, `on`, or `true` to enable this policy.
pub fn parse_grok_hosted_search(raw: Option<&str>) -> bool {
    matches!(raw.map(str::trim), Some("1" | "on" | "true"))
}

pub fn grok_hosted_search() -> bool {
    parse_grok_hosted_search(std::env::var("CCP_GROK_HOSTED_SEARCH").ok().as_deref())
}

// ---------------------------------------------------------------------------
// Grok hosted-search block shape (CCP_GROK_SEARCH_BLOCKS)
// ---------------------------------------------------------------------------

/// How a hosted search that xAI ran is reported to the client.
///
/// `Text` projects the search query into a standard `text` block.
///
/// `Native` preserves the Anthropic server-tool shape: `server_tool_use`
/// followed by `web_search_tool_result` or `x_search_tool_result`. Select this
/// shape for clients that consume hosted-tool blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrokSearchBlocks {
    Text,
    Native,
}

pub fn parse_grok_search_blocks(raw: Option<&str>) -> GrokSearchBlocks {
    match raw.map(str::trim) {
        Some("native") => GrokSearchBlocks::Native,
        // Text is the compatibility-safe fallback for empty or unknown values.
        _ => GrokSearchBlocks::Text,
    }
}

pub fn grok_search_blocks() -> GrokSearchBlocks {
    parse_grok_search_blocks(std::env::var("CCP_GROK_SEARCH_BLOCKS").ok().as_deref())
}

/// Where one OpenAI/Anthropic-compatible gateway reads its key and base URL:
/// key variables in precedence order, then the file the key-file variable
/// names, then config.json, then nothing.
///
/// The key file keeps the key out of the process environment, which any
/// same-user process can read on macOS (`kern.procargs2`).
struct GatewayEnv {
    key_vars: &'static [&'static str],
    key_file_var: &'static str,
    base_url_var: &'static str,
    default_base_url: &'static str,
}

const OPENCODE_ENV: GatewayEnv = GatewayEnv {
    key_vars: &["CCP_OPENCODE_API_KEY", "OPENCODE_API_KEY"],
    key_file_var: "CCP_OPENCODE_API_KEY_FILE",
    base_url_var: "CCP_OPENCODE_BASE_URL",
    default_base_url: "https://opencode.ai/zen/go/v1",
};

const COMMANDCODE_ENV: GatewayEnv = GatewayEnv {
    key_vars: &["CCP_COMMANDCODE_API_KEY", "CMD_API_KEY"],
    key_file_var: "CCP_COMMANDCODE_API_KEY_FILE",
    base_url_var: "CCP_COMMANDCODE_BASE_URL",
    default_base_url: "https://api.commandcode.ai/provider/v1",
};

/// The key in the file `var` names, without its trailing newline. A missing
/// or empty file counts as no key, so the next source applies.
fn read_key_file(env: &HashMap<String, String>, var: &str) -> Option<String> {
    let path = env.get(var).filter(|value| !value.is_empty())?;
    let key = fs::read_to_string(path).ok()?;
    let key = key.trim_end_matches(['\r', '\n']);
    (!key.is_empty()).then(|| key.to_string())
}

struct ResolvedGatewayConfig {
    api_key: Option<String>,
    api_key_source: Option<&'static str>,
    base_url: String,
}

fn resolve_gateway_config(
    env: &HashMap<String, String>,
    file: Option<&GatewayFileConfig>,
    spec: &GatewayEnv,
) -> ResolvedGatewayConfig {
    let file_key = file
        .and_then(|config| config.api_key.as_ref())
        .filter(|value| !value.is_empty());
    let (api_key, api_key_source) = spec
        .key_vars
        .iter()
        .find_map(|name| {
            env.get(*name)
                .filter(|value| !value.is_empty())
                .map(|value| (Some(value.clone()), Some(*name)))
        })
        .or_else(|| {
            read_key_file(env, spec.key_file_var).map(|key| (Some(key), Some(spec.key_file_var)))
        })
        .or_else(|| file_key.map(|value| (Some(value.clone()), Some("config.json"))))
        .unwrap_or((None, None));
    let base_url = env
        .get(spec.base_url_var)
        .filter(|value| !value.is_empty())
        .cloned()
        .or_else(|| {
            file.and_then(|config| config.base_url.as_ref())
                .filter(|value| !value.is_empty())
                .cloned()
        })
        .unwrap_or_else(|| spec.default_base_url.to_string());

    ResolvedGatewayConfig {
        api_key,
        api_key_source,
        base_url,
    }
}

fn resolve_opencode_config(
    env: &HashMap<String, String>,
    config_dir: &Path,
) -> ResolvedGatewayConfig {
    let file = read_file_config(config_dir).and_then(|file| file.opencode);
    resolve_gateway_config(env, file.as_ref(), &OPENCODE_ENV)
}

pub fn opencode_api_key() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_opencode_config(&env, &paths::config_dir()).api_key
}

pub fn opencode_api_key_source() -> Option<&'static str> {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_opencode_config(&env, &paths::config_dir()).api_key_source
}

pub fn opencode_base_url() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_opencode_config(&env, &paths::config_dir()).base_url
}

fn resolve_commandcode_config(
    env: &HashMap<String, String>,
    config_dir: &Path,
) -> (ResolvedGatewayConfig, Option<String>) {
    let file = read_file_config(config_dir).and_then(|file| file.commandcode);
    let models_file = env
        .get("CCP_COMMANDCODE_MODELS_FILE")
        .filter(|value| !value.is_empty())
        .cloned()
        .or_else(|| {
            file.as_ref()
                .and_then(|config| config.models_file.as_ref())
                .filter(|value| !value.is_empty())
                .cloned()
        });
    (
        resolve_gateway_config(env, file.as_ref(), &COMMANDCODE_ENV),
        models_file,
    )
}

pub fn commandcode_api_key() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_commandcode_config(&env, &paths::config_dir())
        .0
        .api_key
}

pub fn commandcode_api_key_source() -> Option<&'static str> {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_commandcode_config(&env, &paths::config_dir())
        .0
        .api_key_source
}

pub fn commandcode_base_url() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_commandcode_config(&env, &paths::config_dir())
        .0
        .base_url
}

/// JSON list of `{"id", "endpoint"}` entries naming the Command Code models
/// this proxy routes. Without it the Command Code lane advertises nothing.
pub fn commandcode_models_file() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    resolve_commandcode_config(&env, &paths::config_dir()).1
}

pub fn is_verbose() -> bool {
    log_verbose()
}

pub fn kimi_oauth_host() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_KIMI_OAUTH_HOST") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(kimi) = file.kimi
        && let Some(host) = kimi.oauth_host
    {
        return host;
    }
    "https://auth.kimi.com".to_string()
}

pub fn kimi_base_url() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_KIMI_BASE_URL") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(kimi) = file.kimi
        && let Some(url) = kimi.base_url
    {
        return url;
    }
    "https://api.kimi.com/coding/v1".to_string()
}

pub fn kimi_user_agent(default: &str) -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_KIMI_USER_AGENT") {
        return raw.clone();
    }
    if let Some(raw) = env.get("CCP_USER_AGENT") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(kimi) = file.kimi
        && let Some(ua) = kimi.user_agent
    {
        return ua;
    }
    default.to_string()
}

// ---------------------------------------------------------------------------
// Codex config
// ---------------------------------------------------------------------------

/// Personal credential authority. Invalid explicit configuration never falls
/// back to the proxy's independent refresh-token store.
pub(crate) fn codex_rotate_helper() -> Result<Option<Vec<String>>, String> {
    let argv = match std::env::var("CCP_CODEX_ROTATE_HELPER") {
        Ok(raw) => Some(
            serde_json::from_str::<Vec<String>>(&raw)
                .map_err(|_| "Invalid CCP_CODEX_ROTATE_HELPER: expected JSON argv".to_string())?,
        ),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("Invalid Codex rotate helper configuration".to_string());
        }
        Err(std::env::VarError::NotPresent) => {
            codex_rotate_helper_from_file(&paths::config_dir().join("config.json"))?
        }
    };
    if let Some(argv) = argv.as_ref()
        && (argv.is_empty()
            || !Path::new(&argv[0]).is_absolute()
            || argv.len() > 32
            || argv
                .iter()
                .any(|arg| arg.len() > 4096 || arg.contains('\0')))
    {
        return Err("Invalid Codex rotate helper: absolute executable argv required".to_string());
    }
    Ok(argv)
}

fn codex_rotate_helper_from_file(path: &Path) -> Result<Option<Vec<String>>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Could not read Codex rotate helper configuration".to_string()),
    };
    // Unlike the general tolerant loader, an existing malformed config must
    // never silently restore the independent private refresh-token authority.
    let file: FileConfig = serde_json::from_str(&raw)
        .map_err(|_| "Invalid Codex rotate helper configuration".to_string())?;
    Ok(file.codex.and_then(|codex| codex.rotate_helper))
}

pub fn codex_base_url(default: &str) -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_BASE_URL") {
        return raw.clone();
    }
    if let Some(raw) = env.get("CLAUDE_CODE_PROXY_CODEX_BASE_URL") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(url) = codex.base_url
    {
        return url;
    }
    default.to_string()
}

pub fn codex_originator(default: &str) -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_ORIGINATOR") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(val) = codex.originator
    {
        return val;
    }
    default.to_string()
}

pub fn codex_user_agent(default: &str) -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_USER_AGENT") {
        return raw.clone();
    }
    if let Some(raw) = env.get("CCP_USER_AGENT") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(ua) = codex.user_agent
    {
        return ua;
    }
    default.to_string()
}

pub fn codex_previous_response_id() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_PREVIOUS_RESPONSE_ID") {
        return matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(val) = codex.previous_response_id
    {
        return val;
    }
    false
}

pub fn codex_request_compression() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_REQUEST_COMPRESSION") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => return true,
            "0" | "false" | "no" | "off" => return false,
            _ => {}
        }
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(enabled) = codex.request_compression
    {
        return enabled;
    }
    false
}

pub fn codex_server_compaction() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_SERVER_COMPACTION") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => return true,
            "0" | "false" | "no" | "off" => return false,
            _ => {}
        }
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(enabled) = codex.server_compaction
    {
        return enabled;
    }
    false
}

pub fn codex_responses_api() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_RESPONSES_API") {
        return matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(enabled) = codex.responses_api
    {
        return enabled;
    }
    false
}

pub fn codex_full_lane() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_FULL_LANE") {
        return matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(enabled) = codex.full_lane
    {
        return enabled;
    }
    false
}

pub fn codex_images_api() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_IMAGES_API") {
        return matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(enabled) = codex.images_api
    {
        return enabled;
    }
    false
}

pub fn codex_transcriptions_api() -> bool {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_TRANSCRIPTIONS_API") {
        return matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(enabled) = codex.transcriptions_api
    {
        return enabled;
    }
    false
}

pub fn codex_images_base_url() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_IMAGES_BASE_URL") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(url) = codex.images_base_url
    {
        return url;
    }
    "https://chatgpt.com/backend-api/codex".to_string()
}

pub fn codex_service_tier() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_SERVICE_TIER") {
        return Some(raw.clone());
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
    {
        return codex.service_tier;
    }
    None
}

pub fn codex_effort() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_EFFORT") {
        return Some(raw.clone());
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
    {
        return codex.effort;
    }
    None
}

pub fn codex_reasoning_summary() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env
        .get("CCP_CODEX_REASONING_SUMMARY")
        .filter(|raw| !raw.is_empty())
    {
        return Some(raw.clone());
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(summary) = codex.reasoning_summary.filter(|raw| !raw.is_empty())
    {
        return Some(summary);
    }
    None
}

pub fn codex_model() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_MODEL") {
        return Some(raw.clone());
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
    {
        return codex.model;
    }
    None
}

pub fn auto_review_model() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env
        .get("CCP_AUTO_REVIEW_MODEL")
        .filter(|raw| !raw.is_empty())
    {
        return Some(raw.clone());
    }
    read_file_config(&paths::config_dir())
        .and_then(|file| file.auto_review_model)
        .filter(|model| !model.is_empty())
}

pub fn auto_review_effort() -> Option<String> {
    std::env::var("CCP_AUTO_REVIEW_EFFORT")
        .ok()
        .filter(|raw| valid_auto_review_effort(raw))
        .or_else(|| {
            let value = read_file_config(&paths::config_dir())?.auto_review_effort?;
            value
                .as_str()
                .filter(|raw| valid_auto_review_effort(raw))
                .map(str::to_owned)
        })
}

fn valid_auto_review_effort(effort: &str) -> bool {
    matches!(effort, "low" | "medium" | "high" | "xhigh" | "max")
}

// ---------------------------------------------------------------------------
// Server-side Auto Mode safeguard review (System One / Jev)
// ---------------------------------------------------------------------------

pub const DEFAULT_SAFEGUARD_MODEL: &str = "opencode-go/jev-1.16";
pub const DEFAULT_COMMANDCODE_SAFEGUARD_MODEL: &str = "commandcode/typesafe/jev";
pub const DEFAULT_SAFEGUARD_TIMEOUT_MS: u64 = 5_000;
pub const MIN_SAFEGUARD_TIMEOUT_MS: u64 = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeguardFallbackSetting {
    /// Automatically fall back from OpenCode Go to Command Code (`commandcode/typesafe/jev`)
    /// when a Command Code API key is configured.
    Auto,
    /// Never fall back to a second safeguard gateway.
    Disabled,
    /// Fall back to an explicitly named gateway/model (e.g. `commandcode/typesafe/jev-1.14.0`
    /// or `opencode-go/jev-1.16`).
    Explicit(String),
}

fn is_disabled_toggle(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "off" | "disabled" | "none" | "0" | "false"
    )
}

fn parse_safeguard_model_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_disabled_toggle(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

fn parse_safeguard_fallback_value(raw: &str) -> SafeguardFallbackSetting {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return SafeguardFallbackSetting::Auto;
    }
    if is_disabled_toggle(trimmed) {
        return SafeguardFallbackSetting::Disabled;
    }
    SafeguardFallbackSetting::Explicit(trimmed.to_string())
}

/// Decision model used to evaluate Claude Code server-side `safeguards` checks.
/// Defaults to `opencode-go/jev-1.16` via OpenCode Go System One; also accepts
/// `commandcode/typesafe/jev` / `commandcode/typesafe/jev-1.14.0` for Command Code.
/// Set `CCP_SAFEGUARD_MODEL=off` to disable.
pub fn safeguard_model() -> Option<String> {
    if let Ok(raw) = std::env::var("CCP_SAFEGUARD_MODEL")
        && !raw.trim().is_empty()
    {
        return parse_safeguard_model_value(&raw);
    }
    if let Some(model) = read_file_config(&paths::config_dir())
        .and_then(|file| file.safeguard)
        .and_then(|sg| sg.model)
        .filter(|raw| !raw.trim().is_empty())
    {
        return parse_safeguard_model_value(&model);
    }
    Some(DEFAULT_SAFEGUARD_MODEL.to_string())
}

/// Optional fallback safeguard model tried when the primary System One gateway is
/// unavailable (missing key, quota/429/402/403, 5xx, timeout, or connection error).
/// Defaults to `Auto` (OpenCode Go -> `commandcode/typesafe/jev` when Command Code
/// has a key configured); set `CCP_SAFEGUARD_FALLBACK_MODEL=off` to disable.
pub fn safeguard_fallback_model() -> SafeguardFallbackSetting {
    if let Ok(raw) = std::env::var("CCP_SAFEGUARD_FALLBACK_MODEL")
        && !raw.trim().is_empty()
    {
        return parse_safeguard_fallback_value(&raw);
    }
    if let Some(fallback) = read_file_config(&paths::config_dir())
        .and_then(|file| file.safeguard)
        .and_then(|sg| sg.fallback_model)
        .filter(|raw| !raw.trim().is_empty())
    {
        return parse_safeguard_fallback_value(&fallback);
    }
    SafeguardFallbackSetting::Auto
}

pub fn safeguard_timeout_ms() -> u64 {
    if let Ok(raw) = std::env::var("CCP_SAFEGUARD_TIMEOUT_MS")
        && let Ok(ms) = raw.trim().parse::<u64>()
        && ms >= MIN_SAFEGUARD_TIMEOUT_MS
    {
        return ms;
    }
    if let Some(ms) = read_file_config(&paths::config_dir())
        .and_then(|file| file.safeguard)
        .and_then(|sg| sg.timeout_ms)
        .filter(|ms| *ms >= MIN_SAFEGUARD_TIMEOUT_MS)
    {
        return ms;
    }
    DEFAULT_SAFEGUARD_TIMEOUT_MS
}

pub fn safeguard_base_url_override() -> Option<String> {
    if let Ok(raw) = std::env::var("CCP_SAFEGUARD_BASE_URL")
        && !raw.trim().is_empty()
    {
        return Some(raw.trim().to_string());
    }
    read_file_config(&paths::config_dir())
        .and_then(|file| file.safeguard)
        .and_then(|sg| sg.base_url)
        .filter(|raw| !raw.trim().is_empty())
        .map(|url| url.trim().to_string())
}

// ---------------------------------------------------------------------------
// Codex transport config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexTransport {
    Http,
    WebSocket,
    Auto,
}

impl CodexTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            CodexTransport::Http => "http",
            CodexTransport::WebSocket => "websocket",
            CodexTransport::Auto => "auto",
        }
    }
}

fn parse_codex_transport(raw: &str) -> Option<CodexTransport> {
    match raw {
        "http" => Some(CodexTransport::Http),
        "websocket" => Some(CodexTransport::WebSocket),
        "auto" => Some(CodexTransport::Auto),
        _ => None,
    }
}

pub fn codex_transport() -> CodexTransport {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CODEX_TRANSPORT")
        && let Some(transport) = parse_codex_transport(raw)
    {
        return transport;
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(transport) = codex.transport.as_deref().and_then(parse_codex_transport)
    {
        return transport;
    }
    if codex_request_compression() {
        return CodexTransport::Http;
    }
    CodexTransport::Auto
}

/// How long an HTTP-transport request waits for the Codex response headers.
///
/// Codex withholds the response head until the model produces its first
/// output, so the wait tracks how much reasoning the request asks for rather
/// than the health of the connection. A large request to a high-effort model
/// can hold the head for minutes, and the timeout firing fails the request
/// outright, so the default is generous. Lower it only where a request that
/// slow is better failed than waited out. Values below
/// `CODEX_MIN_HEADER_TIMEOUT_MS` are ignored rather than clamped, so a typo
/// does not hide behind a working default.
pub const CODEX_DEFAULT_HEADER_TIMEOUT_MS: u64 = 300_000;
pub const CODEX_MIN_HEADER_TIMEOUT_MS: u64 = 1_000;

pub fn codex_header_timeout_ms() -> u64 {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(ms) = env
        .get("CCP_CODEX_HEADER_TIMEOUT_MS")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|ms| *ms >= CODEX_MIN_HEADER_TIMEOUT_MS)
    {
        return ms;
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(codex) = file.codex
        && let Some(ms) = codex
            .header_timeout_ms
            .filter(|ms| *ms >= CODEX_MIN_HEADER_TIMEOUT_MS)
    {
        return ms;
    }
    CODEX_DEFAULT_HEADER_TIMEOUT_MS
}

// ---------------------------------------------------------------------------
// Codex appended instructions (CCP_CODEX_APPEND_INSTRUCTIONS_FILE)
// ---------------------------------------------------------------------------

/// Operator text appended to the instructions of every Codex-provider
/// Messages request, read once from the file
/// `CCP_CODEX_APPEND_INSTRUCTIONS_FILE` names.
///
/// The file is read on first use, which `serve` forces at startup, so an
/// unreadable path warns once there and the proxy keeps serving without it.
/// An unset or empty variable, or a file holding only whitespace, appends
/// nothing.
pub fn codex_append_instructions() -> Option<&'static str> {
    static TEXT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        let path = std::env::var_os("CCP_CODEX_APPEND_INSTRUCTIONS_FILE");
        let log = crate::logging::create_logger("codex");
        match read_codex_append_instructions(path.as_deref()) {
            Ok(text) => {
                if let (Some(path), Some(text)) = (path.as_ref(), text.as_ref()) {
                    log.info(
                        "codex appended instructions loaded",
                        Some(serde_json::Map::from_iter([
                            (
                                "path".to_string(),
                                serde_json::json!(path.to_string_lossy()),
                            ),
                            ("bytes".to_string(), serde_json::json!(text.len())),
                        ])),
                    );
                }
                text
            }
            Err(error) => {
                log.warn(
                    "could not read CCP_CODEX_APPEND_INSTRUCTIONS_FILE; appending nothing",
                    Some(serde_json::Map::from_iter([
                        (
                            "path".to_string(),
                            serde_json::json!(
                                path.as_deref().map(std::ffi::OsStr::to_string_lossy)
                            ),
                        ),
                        ("error".to_string(), serde_json::json!(error.to_string())),
                    ])),
                );
                None
            }
        }
    })
    .as_deref()
}

fn read_codex_append_instructions(
    path: Option<&std::ffi::OsStr>,
) -> std::io::Result<Option<String>> {
    let Some(path) = path.filter(|path| !path.is_empty()) else {
        return Ok(None);
    };
    let text = fs::read_to_string(path)?;
    let text = text.trim();
    Ok((!text.is_empty()).then(|| text.to_string()))
}

// ---------------------------------------------------------------------------
// Cursor config
// ---------------------------------------------------------------------------

pub fn cursor_base_url() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CURSOR_BASE_URL") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(cursor) = file.cursor
        && let Some(url) = cursor.base_url
    {
        return url;
    }
    "https://api2.cursor.sh".to_string()
}

pub fn cursor_client_version() -> String {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CURSOR_CLIENT_VERSION") {
        return raw.clone();
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(cursor) = file.cursor
        && let Some(version) = cursor.client_version
    {
        return version;
    }
    detect_cursor_agent_version().unwrap_or_else(|| "cli-2026.07.23-e383d2b".to_string())
}

fn detect_cursor_agent_version() -> Option<String> {
    let output = std::process::Command::new("cursor-agent")
        .arg("--version")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let version = String::from_utf8(output.stdout).ok()?;
    let version = version.lines().next()?.trim();
    if version.is_empty() {
        return None;
    }
    Some(if version.starts_with("cli-") {
        version.to_string()
    } else {
        format!("cli-{version}")
    })
}

/// Whether a Cursor run continues the stored conversation of its Claude Code
/// session instead of resending the whole transcript. On unless
/// `CCP_CURSOR_CONTINUATION` turns it off.
pub fn cursor_continuation() -> bool {
    match std::env::var("CCP_CURSOR_CONTINUATION") {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

pub fn cursor_agent_bundle() -> Option<String> {
    let env: HashMap<_, _> = std::env::vars().collect();
    if let Some(raw) = env.get("CCP_CURSOR_AGENT_BUNDLE") {
        return Some(raw.clone());
    }
    let config_dir = paths::config_dir();
    if let Some(file) = read_file_config(&config_dir)
        && let Some(cursor) = file.cursor
        && let Some(bundle) = cursor.agent_bundle
    {
        return Some(bundle);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use once_cell::sync::Lazy;
    use std::sync::Mutex;

    static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    /// Clears the environment knobs the config accessors read and points the
    /// config dir at `config`, so neither the developer's shell nor their real
    /// config.json can leak into the test. Every change is restored when the
    /// guards drop, including `CCP_CONFIG_DIR`: a plain `remove_var` here would
    /// strip a `CCP_CONFIG_DIR` the developer exported to isolate the whole
    /// run, and every later test in the process that reads config through
    /// `paths::config_dir()` would fall back to the real config file.
    fn isolated_env(config: &tempfile::TempDir) -> Vec<EnvGuard> {
        let mut guards = vec![
            EnvGuard::unset("CCP_BIND_ADDRESS"),
            EnvGuard::unset("CCP_CODEX_TRANSPORT"),
            EnvGuard::unset("CCP_LOG_VERBOSE"),
            EnvGuard::unset("CCP_LOG_STDERR"),
            EnvGuard::unset("CCP_CODEX_REASONING_SUMMARY"),
            EnvGuard::unset("CCP_CODEX_REQUEST_COMPRESSION"),
            EnvGuard::unset("CCP_CODEX_SERVER_COMPACTION"),
            EnvGuard::unset("CCP_CODEX_RESPONSES_API"),
            EnvGuard::unset("CCP_CODEX_FULL_LANE"),
            EnvGuard::unset("CCP_CODEX_IMAGES_API"),
            EnvGuard::unset("CCP_CODEX_IMAGES_BASE_URL"),
            EnvGuard::unset("CCP_CODEX_TRANSCRIPTIONS_API"),
            EnvGuard::unset("CCP_CODEX_HEADER_TIMEOUT_MS"),
            EnvGuard::unset("CCP_AUTO_REVIEW_MODEL"),
            EnvGuard::unset("CCP_AUTO_REVIEW_EFFORT"),
            EnvGuard::unset("CCP_GROK_CLIENT_VERSION"),
        ];
        guards.push(EnvGuard::set("CCP_CONFIG_DIR", config.path()));
        guards
    }

    fn config_env(config: &tempfile::TempDir) -> HashMap<String, String> {
        HashMap::from([(
            "CCP_CONFIG_DIR".to_string(),
            config.path().to_string_lossy().into_owned(),
        )])
    }

    #[test]
    fn grok_client_version_defaults_and_overrides() {
        let _lock = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _guards = isolated_env(&config);
        assert_eq!(grok_client_version(), "1.0.13");

        std::fs::write(
            config.path().join("config.json"),
            r#"{"grok":{"clientVersion":"1.0.14"}}"#,
        )
        .unwrap();
        assert_eq!(grok_client_version(), "1.0.14");

        let _version = EnvGuard::set("CCP_GROK_CLIENT_VERSION", "1.0.15");
        assert_eq!(grok_client_version(), "1.0.15");
    }

    #[test]
    fn opencode_config_reads_file_and_env_precedence() {
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"opencode":{"apiKey":"file-key","baseUrl":"https://file.example/v1"}}"#,
        )
        .unwrap();
        let mut env = HashMap::new();
        let resolved = resolve_opencode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("file-key"));
        assert_eq!(resolved.api_key_source, Some("config.json"));
        assert_eq!(resolved.base_url, "https://file.example/v1");

        env.insert("OPENCODE_API_KEY".into(), "standard-key".into());
        let resolved = resolve_opencode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("standard-key"));
        assert_eq!(resolved.api_key_source, Some("OPENCODE_API_KEY"));

        env.insert("CCP_OPENCODE_API_KEY".into(), "ccp-key".into());
        env.insert(
            "CCP_OPENCODE_BASE_URL".into(),
            "https://env.example/v1".into(),
        );
        let resolved = resolve_opencode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("ccp-key"));
        assert_eq!(resolved.api_key_source, Some("CCP_OPENCODE_API_KEY"));
        assert_eq!(resolved.base_url, "https://env.example/v1");
    }

    #[test]
    fn commandcode_config_reads_file_and_env_precedence() {
        let config = tempfile::TempDir::new().unwrap();
        let mut env = HashMap::new();
        let (resolved, models_file) = resolve_commandcode_config(&env, config.path());
        assert_eq!(resolved.api_key, None);
        assert_eq!(resolved.base_url, "https://api.commandcode.ai/provider/v1");
        assert_eq!(models_file, None);

        std::fs::write(
            config.path().join("config.json"),
            r#"{"commandcode":{"apiKey":"file-key","modelsFile":"/file/models.json"}}"#,
        )
        .unwrap();
        let (resolved, models_file) = resolve_commandcode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("file-key"));
        assert_eq!(resolved.api_key_source, Some("config.json"));
        assert_eq!(models_file.as_deref(), Some("/file/models.json"));

        env.insert("CMD_API_KEY".into(), "standard-key".into());
        let (resolved, _) = resolve_commandcode_config(&env, config.path());
        assert_eq!(resolved.api_key_source, Some("CMD_API_KEY"));

        env.insert("CCP_COMMANDCODE_API_KEY".into(), "ccp-key".into());
        env.insert(
            "CCP_COMMANDCODE_MODELS_FILE".into(),
            "/env/models.json".into(),
        );
        let (resolved, models_file) = resolve_commandcode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("ccp-key"));
        assert_eq!(resolved.api_key_source, Some("CCP_COMMANDCODE_API_KEY"));
        assert_eq!(models_file.as_deref(), Some("/env/models.json"));
    }

    #[test]
    fn key_file_sits_between_env_keys_and_config() {
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"opencode":{"apiKey":"file-key"},"commandcode":{"apiKey":"file-key"}}"#,
        )
        .unwrap();
        let key_file = config.path().join("key");
        std::fs::write(&key_file, "secret-key\n").unwrap();
        let key_file = key_file.to_string_lossy().into_owned();
        let mut env = HashMap::from([
            ("CCP_OPENCODE_API_KEY_FILE".to_string(), key_file.clone()),
            ("CCP_COMMANDCODE_API_KEY_FILE".to_string(), key_file),
        ]);

        let resolved = resolve_opencode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("secret-key"));
        assert_eq!(resolved.api_key_source, Some("CCP_OPENCODE_API_KEY_FILE"));
        let (resolved, _) = resolve_commandcode_config(&env, config.path());
        assert_eq!(resolved.api_key.as_deref(), Some("secret-key"));
        assert_eq!(
            resolved.api_key_source,
            Some("CCP_COMMANDCODE_API_KEY_FILE")
        );

        env.insert("OPENCODE_API_KEY".into(), "standard-key".into());
        let resolved = resolve_opencode_config(&env, config.path());
        assert_eq!(resolved.api_key_source, Some("OPENCODE_API_KEY"));
    }

    #[test]
    fn missing_or_empty_key_file_falls_through_to_config() {
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"opencode":{"apiKey":"file-key"}}"#,
        )
        .unwrap();
        let empty = config.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        for path in [config.path().join("missing"), empty] {
            let env = HashMap::from([(
                "CCP_OPENCODE_API_KEY_FILE".to_string(),
                path.to_string_lossy().into_owned(),
            )]);
            let resolved = resolve_opencode_config(&env, config.path());
            assert_eq!(resolved.api_key_source, Some("config.json"), "{path:?}");
        }
    }

    #[test]
    fn bind_address_defaults_to_loopback() {
        let config = tempfile::TempDir::new().unwrap();
        let env = config_env(&config);

        assert_eq!(load_config_for_env(&env).bind_address, "127.0.0.1");
    }

    #[test]
    fn rotate_helper_file_configuration_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        assert_eq!(codex_rotate_helper_from_file(&path).unwrap(), None);
        for malformed in [
            r#"{"codex":{"rotateHelper":["/helper"]}"#,
            r#"{"codex":{"rotateHelper":"/helper"}}"#,
            "not JSON",
        ] {
            std::fs::write(&path, malformed).unwrap();
            assert!(codex_rotate_helper_from_file(&path).is_err());
        }
        std::fs::write(&path, r#"{"codex":{"rotateHelper":["/helper","rpc"]}}"#).unwrap();
        assert_eq!(
            codex_rotate_helper_from_file(&path).unwrap(),
            Some(vec!["/helper".to_owned(), "rpc".to_owned()])
        );
        std::fs::write(&path, r#"{"codex":{"transport":"websocket"}}"#).unwrap();
        assert_eq!(codex_rotate_helper_from_file(&path).unwrap(), None);
    }

    #[test]
    fn bind_address_reads_config_and_env_takes_precedence() {
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"bindAddress":"192.0.2.10"}"#,
        )
        .unwrap();
        let mut env = config_env(&config);

        assert_eq!(load_config_for_env(&env).bind_address, "192.0.2.10");
        env.insert("CCP_BIND_ADDRESS".to_string(), "0.0.0.0".to_string());
        assert_eq!(load_config_for_env(&env).bind_address, "0.0.0.0");
    }

    struct EnvGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let previous = std::env::var_os(key);
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, previous }
        }

        fn unset(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            unsafe {
                std::env::remove_var(key);
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match self.previous.take() {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    #[test]
    fn isolated_env_restores_an_exported_config_dir() {
        let _guard = ENV_LOCK.lock().unwrap();
        let exported = tempfile::TempDir::new().unwrap();
        let _exported_env = EnvGuard::set("CCP_CONFIG_DIR", exported.path());
        {
            let config = tempfile::TempDir::new().unwrap();
            let _env = isolated_env(&config);
            assert_eq!(paths::config_dir(), config.path());
        }
        assert_eq!(paths::config_dir(), exported.path());
    }

    #[test]
    fn codex_transport_defaults_to_auto() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        assert_eq!(codex_transport(), CodexTransport::Auto);
    }

    #[test]
    fn codex_transport_reads_env() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        let _transport = EnvGuard::set("CCP_CODEX_TRANSPORT", "auto");
        assert_eq!(codex_transport(), CodexTransport::Auto);
    }

    #[test]
    fn codex_transport_env_websocket() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        let _transport = EnvGuard::set("CCP_CODEX_TRANSPORT", "websocket");
        assert_eq!(codex_transport(), CodexTransport::WebSocket);
    }

    #[test]
    fn codex_transport_invalid_env_falls_back_to_auto() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        let _transport = EnvGuard::set("CCP_CODEX_TRANSPORT", "invalid");
        assert_eq!(codex_transport(), CodexTransport::Auto);
    }

    #[test]
    fn codex_transport_empty_env_falls_back_to_auto() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        let _transport = EnvGuard::set("CCP_CODEX_TRANSPORT", "");
        assert_eq!(codex_transport(), CodexTransport::Auto);
    }

    #[test]
    fn codex_transport_file_and_env_precedence() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        for (file_value, expected) in [
            ("http", CodexTransport::Http),
            ("websocket", CodexTransport::WebSocket),
            ("auto", CodexTransport::Auto),
        ] {
            std::fs::write(
                config.path().join("config.json"),
                serde_json::json!({"codex": {"transport": file_value}}).to_string(),
            )
            .unwrap();
            assert_eq!(codex_transport(), expected);
            for env_value in ["", "invalid"] {
                let _transport = EnvGuard::set("CCP_CODEX_TRANSPORT", env_value);
                assert_eq!(codex_transport(), expected);
            }
            for (env_value, expected) in [
                ("http", CodexTransport::Http),
                ("websocket", CodexTransport::WebSocket),
                ("auto", CodexTransport::Auto),
            ] {
                let _transport = EnvGuard::set("CCP_CODEX_TRANSPORT", env_value);
                assert_eq!(codex_transport(), expected);
            }
        }
    }

    #[test]
    fn codex_transport_invalid_or_empty_file_falls_back_to_auto() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        for value in ["", "invalid"] {
            std::fs::write(
                config.path().join("config.json"),
                serde_json::json!({"codex": {"transport": value}}).to_string(),
            )
            .unwrap();
            assert_eq!(codex_transport(), CodexTransport::Auto);
        }
    }

    #[test]
    fn codex_header_timeout_defaults_overrides_and_floors() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);

        assert_eq!(codex_header_timeout_ms(), CODEX_DEFAULT_HEADER_TIMEOUT_MS);
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"headerTimeoutMs":600000}}"#,
        )
        .unwrap();
        assert_eq!(codex_header_timeout_ms(), 600_000);
        {
            let _timeout_env = EnvGuard::set("CCP_CODEX_HEADER_TIMEOUT_MS", "120000");
            assert_eq!(codex_header_timeout_ms(), 120_000);
        }
        // Below the floor is ignored, not clamped: a value that small is a typo,
        // and clamping it would hide the typo behind a working default.
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"headerTimeoutMs":5}}"#,
        )
        .unwrap();
        assert_eq!(codex_header_timeout_ms(), CODEX_DEFAULT_HEADER_TIMEOUT_MS);
        let _timeout_env = EnvGuard::set("CCP_CODEX_HEADER_TIMEOUT_MS", "0");
        assert_eq!(codex_header_timeout_ms(), CODEX_DEFAULT_HEADER_TIMEOUT_MS);
    }

    #[test]
    fn parse_codex_transport_variants() {
        assert_eq!(parse_codex_transport("http"), Some(CodexTransport::Http));
        assert_eq!(
            parse_codex_transport("websocket"),
            Some(CodexTransport::WebSocket)
        );
        assert_eq!(parse_codex_transport("auto"), Some(CodexTransport::Auto));
        assert_eq!(parse_codex_transport(""), None);
        assert_eq!(parse_codex_transport("HTTP"), None);
        assert_eq!(parse_codex_transport("ws"), None);
    }

    #[test]
    fn codex_transport_as_str() {
        assert_eq!(CodexTransport::Http.as_str(), "http");
        assert_eq!(CodexTransport::WebSocket.as_str(), "websocket");
        assert_eq!(CodexTransport::Auto.as_str(), "auto");
    }

    #[test]
    fn log_env_presence_enables_legacy_verbose_and_stderr() {
        let config = tempfile::TempDir::new().unwrap();
        let mut env = config_env(&config);
        env.insert("CCP_LOG_VERBOSE".to_string(), "0".to_string());
        env.insert("CCP_LOG_STDERR".to_string(), String::new());

        let loaded = load_config_for_env(&env);
        assert!(loaded.log_verbose);
        assert!(loaded.log_stderr);
    }

    #[test]
    fn log_config_values_apply_without_env() {
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"log":{"verbose":true,"stderr":true}}"#,
        )
        .unwrap();
        let env = config_env(&config);

        let loaded = load_config_for_env(&env);
        assert!(loaded.log_verbose);
        assert!(loaded.log_stderr);
    }

    #[test]
    fn codex_responses_api_defaults_to_disabled() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);

        assert!(!codex_responses_api());
    }

    #[test]
    fn codex_responses_api_reads_config_and_env_takes_precedence() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"responsesApi":true}}"#,
        )
        .unwrap();
        let _env = isolated_env(&config);

        assert!(codex_responses_api());
        let _responses_env = EnvGuard::set("CCP_CODEX_RESPONSES_API", "false");
        assert!(!codex_responses_api());
    }

    #[test]
    fn codex_full_lane_defaults_off_reads_config_and_env_takes_precedence() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        assert!(!codex_full_lane());

        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"fullLane":true}}"#,
        )
        .unwrap();
        assert!(codex_full_lane());
        let _full_lane_env = EnvGuard::set("CCP_CODEX_FULL_LANE", "false");
        assert!(!codex_full_lane());
    }

    #[test]
    fn codex_full_lane_accepts_boolean_env_values() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        for value in ["1", "true", "TRUE", "yes"] {
            let _flag = EnvGuard::set("CCP_CODEX_FULL_LANE", value);
            assert!(codex_full_lane(), "{value}");
        }
        for value in ["0", "false", "no", "invalid", ""] {
            let _flag = EnvGuard::set("CCP_CODEX_FULL_LANE", value);
            assert!(!codex_full_lane(), "{value}");
        }
    }

    #[test]
    fn codex_responses_api_accepts_enabled_env_values() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);

        for value in ["1", "true", "TRUE", "yes"] {
            let _responses_env = EnvGuard::set("CCP_CODEX_RESPONSES_API", value);
            assert!(codex_responses_api(), "{value}");
        }
    }

    #[test]
    fn codex_images_api_defaults_to_disabled_and_env_overrides_config() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"imagesApi":true,"imagesBaseUrl":"https://chatgpt.com/backend-api/codex-custom"}}"#,
        )
        .unwrap();
        let _env = isolated_env(&config);

        assert!(codex_images_api());
        assert_eq!(
            codex_images_base_url(),
            "https://chatgpt.com/backend-api/codex-custom"
        );
        let _enabled_env = EnvGuard::set("CCP_CODEX_IMAGES_API", "false");
        let _base_env = EnvGuard::set(
            "CCP_CODEX_IMAGES_BASE_URL",
            "https://chatgpt.com/backend-api/codex",
        );
        assert!(!codex_images_api());
        assert_eq!(
            codex_images_base_url(),
            "https://chatgpt.com/backend-api/codex"
        );
    }

    #[test]
    fn codex_transcriptions_api_defaults_to_disabled_and_env_overrides_config() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"transcriptionsApi":true}}"#,
        )
        .unwrap();
        let _env = isolated_env(&config);

        assert!(codex_transcriptions_api());
        let _enabled_env = EnvGuard::set("CCP_CODEX_TRANSCRIPTIONS_API", "false");
        assert!(!codex_transcriptions_api());
    }

    #[test]
    fn codex_reasoning_summary_reads_config() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"reasoningSummary":"off"}}"#,
        )
        .unwrap();
        let _env = isolated_env(&config);

        assert_eq!(codex_reasoning_summary().as_deref(), Some("off"));
    }

    #[test]
    fn codex_reasoning_summary_env_overrides_config_and_empty_falls_through() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"reasoningSummary":"off"}}"#,
        )
        .unwrap();
        let _env = isolated_env(&config);
        {
            let _summary_env = EnvGuard::set("CCP_CODEX_REASONING_SUMMARY", "auto");
            assert_eq!(codex_reasoning_summary().as_deref(), Some("auto"));
        }
        {
            let _summary_env = EnvGuard::set("CCP_CODEX_REASONING_SUMMARY", "");
            assert_eq!(codex_reasoning_summary().as_deref(), Some("off"));
        }
    }

    #[test]
    fn auto_review_model_reads_top_level_config_and_env_takes_precedence() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        std::fs::write(
            config.path().join("config.json"),
            r#"{"autoReviewModel":"grok-4.5"}"#,
        )
        .unwrap();
        let _env = isolated_env(&config);

        assert_eq!(auto_review_model().as_deref(), Some("grok-4.5"));
        {
            let _model_env = EnvGuard::set("CCP_AUTO_REVIEW_MODEL", "gpt-5.6-terra");
            assert_eq!(auto_review_model().as_deref(), Some("gpt-5.6-terra"));
        }
        {
            let _model_env = EnvGuard::set("CCP_AUTO_REVIEW_MODEL", "");
            assert_eq!(auto_review_model().as_deref(), Some("grok-4.5"));
        }
    }

    #[test]
    fn auto_review_effort_reads_top_level_config_and_env_takes_precedence() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);
        let path = config.path().join("config.json");
        assert_eq!(auto_review_effort(), None);

        std::fs::write(&path, r#"{"autoReviewEffort":"medium"}"#).unwrap();
        assert_eq!(auto_review_effort().as_deref(), Some("medium"));
        for (raw, expected) in [("high", "high"), ("", "medium"), ("off", "medium")] {
            let _effort_env = EnvGuard::set("CCP_AUTO_REVIEW_EFFORT", raw);
            assert_eq!(auto_review_effort().as_deref(), Some(expected));
        }

        std::fs::write(
            &path,
            r#"{"autoReviewEffort":42,"autoReviewModel":"grok-4.5"}"#,
        )
        .unwrap();
        assert_eq!(auto_review_effort(), None);
        assert_eq!(auto_review_model().as_deref(), Some("grok-4.5"));
    }

    #[test]
    fn codex_server_compaction_defaults_and_overrides() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);

        assert!(!codex_server_compaction());
        {
            let _enabled_env = EnvGuard::set("CCP_CODEX_SERVER_COMPACTION", "on");
            assert!(codex_server_compaction());
        }
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"serverCompaction":true}}"#,
        )
        .unwrap();
        assert!(codex_server_compaction());
        let _disabled_env = EnvGuard::set("CCP_CODEX_SERVER_COMPACTION", "false");
        assert!(!codex_server_compaction());
    }

    #[test]
    fn codex_request_compression_defaults_and_overrides() {
        let _guard = ENV_LOCK.lock().unwrap();
        let config = tempfile::TempDir::new().unwrap();
        let _env = isolated_env(&config);

        assert!(!codex_request_compression());
        {
            let _enabled_env = EnvGuard::set("CCP_CODEX_REQUEST_COMPRESSION", "on");
            assert!(codex_request_compression());
        }
        std::fs::write(
            config.path().join("config.json"),
            r#"{"codex":{"requestCompression":true}}"#,
        )
        .unwrap();
        assert!(codex_request_compression());
        assert_eq!(codex_transport(), CodexTransport::Http);
        {
            let _transport_env = EnvGuard::set("CCP_CODEX_TRANSPORT", "auto");
            assert_eq!(codex_transport(), CodexTransport::Auto);
        }
        let _disabled_env = EnvGuard::set("CCP_CODEX_REQUEST_COMPRESSION", "false");
        assert!(!codex_request_compression());
        assert_eq!(codex_transport(), CodexTransport::Auto);
    }

    #[test]
    fn codex_append_instructions_file_reads_trimmed_text_or_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("steering.md");

        assert_eq!(read_codex_append_instructions(None).unwrap(), None);
        assert_eq!(
            read_codex_append_instructions(Some(std::ffi::OsStr::new(""))).unwrap(),
            None
        );
        assert!(read_codex_append_instructions(Some(path.as_os_str())).is_err());

        std::fs::write(&path, " \n\t\n").unwrap();
        assert_eq!(
            read_codex_append_instructions(Some(path.as_os_str())).unwrap(),
            None
        );

        std::fs::write(&path, "# Steering\n\nBe terse.\n").unwrap();
        assert_eq!(
            read_codex_append_instructions(Some(path.as_os_str()))
                .unwrap()
                .as_deref(),
            Some("# Steering\n\nBe terse.")
        );
    }
}
