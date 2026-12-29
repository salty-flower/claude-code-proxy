use once_cell::sync::Lazy;
use regex_lite::Regex;
use serde::Serialize;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

use super::canonicalizer::{ActionEnvelope, ActionType, ShellSegment};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryClass {
    HardFloor,
    PureSandboxLocal,
    CrossBoundary,
}

impl BoundaryClass {
    pub fn as_str(self) -> &'static str {
        match self {
            BoundaryClass::HardFloor => "hard_floor",
            BoundaryClass::PureSandboxLocal => "pure_sandbox_local",
            BoundaryClass::CrossBoundary => "cross_boundary",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardFloorMatch {
    pub category: &'static str,
    pub reason: String,
}

const SANDBOXED_PASEO_PROVIDER_PREFIXES: &[&str] =
    &["claude", "codex", "opencode", "antigravity-sandboxed"];

const SAFE_PASEO_MODE_IDS: &[&str] = &[
    "default",
    "auto",
    "plan",
    "build",
    "acceptEdits",
    "accept-edits",
    "read-only",
    "auto_review",
];

const TRUSTED_LOOPBACK_ORIGINS: &[&str] = &["http://127.0.0.1:18765"];

const STRICT_LOCAL_SHELL_HEADS: &[&str] = &[
    "pwd",
    "echo",
    "printf",
    "true",
    "false",
    "test",
    "[",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "diff",
    "cmp",
    "comm",
    "jq",
    "yq",
    "rg",
    "fd",
    "eza",
    "bat",
    "tree",
    "file",
    "which",
    "type",
    "mkdir",
    "touch",
    "cp",
    "mv",
    "ls",
    "head",
    "tail",
    "cat",
    "stat",
    "du",
    "df",
    "date",
    "uname",
    "nixfmt",
    "shfmt",
    "shellcheck",
    "biome",
    "prettier",
    "eslint",
    "tsc",
    "typst",
    "prek",
];

const STRICT_LOCAL_GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "branch",
    "add",
    "commit",
    "mv",
    "ls-files",
    "check-ignore",
    "merge-base",
    "describe",
    "shortlog",
    "blame",
    "grep",
];

const STRICT_LOCAL_CARGO_SUBCOMMANDS: &[&str] =
    &["build", "check", "clippy", "fmt", "test", "metadata"];

const STRICT_LOCAL_NIX_SUBCOMMANDS: &[&str] = &["eval", "fmt", "flake"];

static CREDENTIAL_PATH_REGEXES: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"(?i)(?:^|/|\\)run/secrets(?:/|$)",
        r"(?i)\.config/ai-sandbox/keychains(?:/|$)",
        r"(?i)(?:^|/|\\)\.ssh(?:/|$)",
        r"(?i)(?:^|/|\\)\.codex/auth\.json$",
        r"(?i)(?:^|/|\\)\.claude/\.credentials\.json$",
        r"(?i)(?:^|/|\\)\.aws/credentials$",
        r"(?i)(?:^|/|\\)\.kube/config$",
        r"(?i)(?:^|/|\\)\.docker/config\.json$",
        r"(?i)(?:^|/|\\)\.netrc$",
        r"(?i)(?:^|/|\\)id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$",
        r"(?i)(?:^|/|\\)\.envrc$",
        r"(?i)(?:^|/|\\)etc/shadow$",
    ]
    .iter()
    .map(|pat| Regex::new(pat).expect("valid credential path regex"))
    .collect()
});

static DOTENV_PATH_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:^|/|\\)\.env(?:\.[^\s/"']+)?$"#).expect("valid dotenv regex")
});

static DOTENV_EXAMPLE_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|/|\\)\.env\.example$").expect("valid dotenv example regex"));

static CREDENTIAL_INLINE_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)/run/secrets/|\.config/ai-sandbox/keychains|~/\.ssh/|/\.ssh/|\.codex/auth\.json|\.claude/\.credentials\.json|\.aws/credentials|\.kube/config|\.docker/config\.json|\bid_rsa\b|\bid_ed25519\b|/etc/shadow",
    )
    .expect("valid inline credential regex")
});

static DOTENV_INLINE_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:^|[\s/"'=])(\.env(?:\.[A-Za-z0-9_.-]+)?)(?:$|[\s/"':])"#)
        .expect("valid inline dotenv regex")
});

static RUNTIME_TMP_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^/tmp/(?:claude-|tmux-|ssh-|systemd-private-|nix-build-|nix-shell-|\.X11-unix|\.ICE-unix|\.X\d+-lock)")
        .expect("valid tmp regex")
});

fn is_truthy_env(val: &str) -> bool {
    let trimmed = val.trim().to_ascii_lowercase();
    !trimmed.is_empty() && !matches!(trimmed.as_str(), "0" | "false" | "no")
}

pub fn is_credential_path(target_path: &str) -> bool {
    if target_path.is_empty() {
        return false;
    }
    let normalized = target_path.replace('\\', "/");
    if DOTENV_EXAMPLE_REGEX.is_match(&normalized) {
        return false;
    }
    if DOTENV_PATH_REGEX.is_match(&normalized) {
        return true;
    }
    CREDENTIAL_PATH_REGEXES
        .iter()
        .any(|re| re.is_match(&normalized))
}

fn contains_credential_inline(command: &str) -> bool {
    if CREDENTIAL_INLINE_REGEX.is_match(command) {
        return true;
    }
    for cap in DOTENV_INLINE_REGEX.captures_iter(command) {
        if let Some(m) = cap.get(1)
            && !m.as_str().eq_ignore_ascii_case(".env.example")
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShortOptKind {
    /// Boolean flag; subsequent characters in `-abc` are separate bundled flags.
    Bool,
    /// Value-taking flag whose argument is a non-path string (pattern, count, type, delimiter, expression).
    NonPathValue,
    /// Value-taking flag whose argument is a file or directory path.
    PathValue,
    /// Value-taking payload flag that reads a file when prefixed with `@` or `key=@` (e.g. `curl -d@.env`, `gh -F k=@.env`).
    AtOnlyPayload,
    /// Multipart form flag that reads a file via `@`, `<`, `key=@`, or `key=<` (e.g. `curl -F 'name=<.env'`).
    FormAtOrLtPayload,
}

struct ParsedShortCluster<'a> {
    flags: Vec<char>,
    attached: Option<(ShortOptKind, &'a str)>,
    unclassified_tail: Option<&'a str>,
}

fn short_opt_kind(head: &str, ch: char) -> ShortOptKind {
    match head {
        "rg" => match ch {
            'f' => ShortOptKind::PathValue,
            'e' | 'g' | 't' | 'T' | 'm' | 'A' | 'B' | 'C' | 'd' | 'E' | 'j' | 'M' | 'r' => {
                ShortOptKind::NonPathValue
            }
            _ => ShortOptKind::Bool,
        },
        "grep" | "egrep" | "fgrep" => match ch {
            'f' => ShortOptKind::PathValue,
            'e' | 'm' | 'A' | 'B' | 'C' | 'd' | 'D' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "git-grep" => match ch {
            'f' => ShortOptKind::PathValue,
            'e' | 'A' | 'B' | 'C' | 'm' | 'O' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "git" => match ch {
            'C' | 'O' => ShortOptKind::PathValue,
            'U' | 'n' | 'S' | 'G' | 'l' | 'm' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "fd" => match ch {
            'C' => ShortOptKind::PathValue,
            'e' | 'E' | 't' | 'd' | 'j' | 'S' | 'o' | 'x' | 'X' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "jq" | "yq" => match ch {
            'f' | 'L' => ShortOptKind::PathValue,
            _ => ShortOptKind::Bool,
        },
        "sed" => match ch {
            'f' => ShortOptKind::PathValue,
            'e' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "awk" | "gawk" | "mawk" | "nawk" => match ch {
            'f' => ShortOptKind::PathValue,
            'F' | 'v' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "curl" => match ch {
            'K' | 'o' | 'T' | 'b' | 'c' | 'D' => ShortOptKind::PathValue,
            'd' => ShortOptKind::AtOnlyPayload,
            'F' => ShortOptKind::FormAtOrLtPayload,
            'X' | 'H' | 'A' | 'u' | 'e' | 'm' | 'w' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "gh" | "glab" => match ch {
            'F' => ShortOptKind::AtOnlyPayload,
            'X' | 'H' | 'q' | 't' | 'R' | 'B' | 'f' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "wget" => match ch {
            'O' | 'i' => ShortOptKind::PathValue,
            _ => ShortOptKind::Bool,
        },
        "bat" => match ch {
            'l' | 'H' | 'r' | 'm' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "sort" => match ch {
            'o' | 'T' => ShortOptKind::PathValue,
            'k' | 't' | 'S' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "tree" => match ch {
            'o' => ShortOptKind::PathValue,
            'L' | 'P' | 'I' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "uniq" => match ch {
            'f' | 's' | 'w' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "printf" => match ch {
            'v' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "file" => match ch {
            'f' | 'm' => ShortOptKind::PathValue,
            'F' | 'e' | 'P' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "cut" => match ch {
            'b' | 'c' | 'd' | 'f' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "head" | "tail" => match ch {
            'n' | 'c' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "diff" => match ch {
            'X' | 'S' => ShortOptKind::PathValue,
            'F' | 'I' | 'L' | 'D' | 'x' | 'U' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "eza" => match ch {
            'L' | 's' | 'I' | 'w' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "ls" => match ch {
            'I' | 'T' | 'w' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "stat" => match ch {
            'c' | 'f' | 't' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "basename" => match ch {
            's' => ShortOptKind::NonPathValue,
            _ => ShortOptKind::Bool,
        },
        "tar" => match ch {
            'f' | 'C' | 'T' | 'X' => ShortOptKind::PathValue,
            _ => ShortOptKind::Bool,
        },
        "ssh" | "scp" | "sftp" => match ch {
            'i' | 'F' => ShortOptKind::PathValue,
            _ => ShortOptKind::Bool,
        },
        "make" => match ch {
            'f' | 'C' => ShortOptKind::PathValue,
            _ => ShortOptKind::Bool,
        },
        _ => ShortOptKind::Bool,
    }
}

fn parse_short_opt_cluster<'a>(head: &str, arg: &'a str) -> Option<ParsedShortCluster<'a>> {
    if arg.starts_with("--") {
        return None;
    }
    let body = arg.strip_prefix('-')?;
    if body.is_empty() {
        return None;
    }
    let mut flags = Vec::new();
    for (byte_idx, ch) in body.char_indices() {
        if !ch.is_ascii_alphanumeric() {
            let tail = &body[byte_idx..];
            return Some(ParsedShortCluster {
                flags,
                attached: None,
                unclassified_tail: (!tail.is_empty() && !tail.starts_with('=')).then_some(tail),
            });
        }
        flags.push(ch);
        let kind = short_opt_kind(head, ch);
        if kind != ShortOptKind::Bool {
            let rest = &body[byte_idx + ch.len_utf8()..];
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            return Some(ParsedShortCluster {
                flags,
                attached: (!rest.is_empty()).then_some((kind, rest)),
                unclassified_tail: None,
            });
        }
    }
    Some(ParsedShortCluster {
        flags,
        attached: None,
        unclassified_tail: None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LongOptPayloadKind {
    DirectPath,
    AtOnly,
    AtUrlencode,
    FormAtOrLt,
}

fn extract_at_only_file_path(val: &str) -> Option<&str> {
    if let Some(path) = val.strip_prefix('@') {
        return (!path.is_empty()).then_some(path);
    }
    if let Some((_, after_eq)) = val.split_once('=')
        && let Some(path) = after_eq.strip_prefix('@')
    {
        return (!path.is_empty()).then_some(path);
    }
    None
}

fn extract_form_file_path(val: &str) -> Option<&str> {
    let raw = if let Some(path) = val.strip_prefix('@').or_else(|| val.strip_prefix('<')) {
        Some(path)
    } else if let Some((_, after_eq)) = val.split_once('=') {
        after_eq
            .strip_prefix('@')
            .or_else(|| after_eq.strip_prefix('<'))
    } else {
        None
    }?;
    let clean = raw.split_once(';').map_or(raw, |(p, _)| p);
    (!clean.is_empty()).then_some(clean)
}

fn long_opt_payload_kind(head: &str, exact_opt_name: &str) -> Option<LongOptPayloadKind> {
    match head {
        "curl" => match exact_opt_name {
            // Note: `--data-raw` and `--form-string` intentionally excluded — curl treats both literally.
            "--data" | "--data-ascii" | "--data-binary" | "--json" => {
                Some(LongOptPayloadKind::AtOnly)
            }
            "--data-urlencode" => Some(LongOptPayloadKind::AtUrlencode),
            "--form" => Some(LongOptPayloadKind::FormAtOrLt),
            "--config" | "--upload-file" | "--output" | "--cookie" | "--cookie-jar"
            | "--dump-header" | "--cert" | "--key" | "--cacert" => {
                Some(LongOptPayloadKind::DirectPath)
            }
            _ => None,
        },
        "gh" | "glab" => match exact_opt_name {
            // Note: `--raw-field` intentionally excluded — gh/glab treat `--raw-field` values literally.
            "--field" => Some(LongOptPayloadKind::AtOnly),
            "--input" | "--body-file" => Some(LongOptPayloadKind::DirectPath),
            _ => None,
        },
        _ => None,
    }
}

fn payload_value_references_credential(kind: LongOptPayloadKind, val: &str) -> bool {
    match kind {
        LongOptPayloadKind::DirectPath => {
            is_credential_path(val) || contains_credential_inline(val)
        }
        LongOptPayloadKind::AtOnly => {
            is_credential_path(val)
                || extract_at_only_file_path(val).is_some_and(is_credential_path)
        }
        LongOptPayloadKind::AtUrlencode => {
            is_credential_path(val)
                || extract_at_only_file_path(val).is_some_and(is_credential_path)
                || (!val.contains('=')
                    && val
                        .split_once('@')
                        .is_some_and(|(_, p)| is_credential_path(p)))
        }
        LongOptPayloadKind::FormAtOrLt => {
            is_credential_path(val) || extract_form_file_path(val).is_some_and(is_credential_path)
        }
    }
}

fn args_reference_credential(head: &str, args: &[String]) -> bool {
    let is_httpie_family = matches!(head, "http" | "https" | "xh" | "curlie");
    let mut expected_next: Option<LongOptPayloadKind> = None;
    let mut after_double_dash = false;

    for arg in args {
        if let Some(expected_kind) = expected_next.take() {
            if payload_value_references_credential(expected_kind, arg) {
                return true;
            }
            continue;
        }

        if is_credential_path(arg) || contains_credential_inline(arg) {
            return true;
        }

        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }

        if is_httpie_family
            && !arg.starts_with('-')
            && (payload_value_references_credential(LongOptPayloadKind::AtOnly, arg)
                || arg
                    .rsplit_once('@')
                    .is_some_and(|(_, p)| is_credential_path(p)))
        {
            return true;
        }

        if after_double_dash {
            continue;
        }

        if arg.starts_with("--") {
            if let Some((opt_name, val)) = arg.split_once('=') {
                if is_credential_path(val) {
                    return true;
                }
                if let Some(kind) = long_opt_payload_kind(head, opt_name)
                    && payload_value_references_credential(kind, val)
                {
                    return true;
                }
            } else if let Some(kind) = long_opt_payload_kind(head, arg) {
                expected_next = Some(kind);
            }
            continue;
        }

        if let Some(cluster) = parse_short_opt_cluster(head, arg) {
            if let Some((kind, attached)) = cluster.attached {
                match kind {
                    ShortOptKind::PathValue => {
                        if is_credential_path(attached) {
                            return true;
                        }
                    }
                    ShortOptKind::AtOnlyPayload => {
                        if payload_value_references_credential(LongOptPayloadKind::AtOnly, attached)
                        {
                            return true;
                        }
                    }
                    ShortOptKind::FormAtOrLtPayload => {
                        if payload_value_references_credential(
                            LongOptPayloadKind::FormAtOrLt,
                            attached,
                        ) {
                            return true;
                        }
                    }
                    ShortOptKind::Bool | ShortOptKind::NonPathValue => {}
                }
            } else if let Some(&last_flag) = cluster.flags.last() {
                expected_next = match short_opt_kind(head, last_flag) {
                    ShortOptKind::PathValue => Some(LongOptPayloadKind::DirectPath),
                    ShortOptKind::AtOnlyPayload => Some(LongOptPayloadKind::AtOnly),
                    ShortOptKind::FormAtOrLtPayload => Some(LongOptPayloadKind::FormAtOrLt),
                    ShortOptKind::Bool | ShortOptKind::NonPathValue => None,
                };
            }
        }
    }
    false
}

fn segment_references_credential(seg: &ShellSegment) -> bool {
    if seg
        .redirects
        .iter()
        .any(|r| is_credential_path(&r.target) || contains_credential_inline(&r.target))
    {
        return true;
    }
    if seg.head == "git" && seg.subcommand == "grep" {
        let sub_len = seg.subcommand_args.len();
        let prefix_len = seg.args.len().saturating_sub(sub_len);
        return args_reference_credential("git", &seg.args[..prefix_len])
            || args_reference_credential("git-grep", &seg.subcommand_args);
    }
    args_reference_credential(&seg.head, &seg.args)
}

fn is_trusted_local_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.host_str() != Some("127.0.0.1") {
        return false;
    }
    let origin = parsed.origin().ascii_serialization();
    TRUSTED_LOOPBACK_ORIGINS.contains(&origin.as_str())
}

fn is_http_mutating_args(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if matches!(
            tok,
            "-d" | "--data"
                | "--data-raw"
                | "--data-binary"
                | "--data-urlencode"
                | "-F"
                | "--form"
                | "-T"
                | "--upload-file"
                | "--json"
        ) {
            return true;
        }
        if matches!(tok, "-X" | "--request" | "--method")
            && let Some(method) = args.get(i + 1)
            && matches!(
                method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
        {
            return true;
        }
        if let Some(rest) = tok
            .strip_prefix("-X")
            .or_else(|| tok.strip_prefix("--method="))
            && matches!(
                rest.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
        {
            return true;
        }
        i += 1;
    }
    false
}

fn has_gh_or_glab_write_flag(args: &[String]) -> bool {
    let mut explicit_method: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if matches!(tok, "-X" | "--request" | "--method")
            && let Some(method) = args.get(i + 1)
        {
            explicit_method = Some(method.to_ascii_uppercase());
        } else if let Some(rest) = tok
            .strip_prefix("-X")
            .or_else(|| tok.strip_prefix("--method="))
        {
            let upper = rest.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE"
            ) {
                explicit_method = Some(upper);
            }
        }
        i += 1;
    }
    if matches!(explicit_method.as_deref(), Some("GET" | "HEAD" | "OPTIONS")) {
        return false;
    }
    if is_http_mutating_args(args) {
        return true;
    }
    args.iter().any(|tok| {
        let flag = tok.split_once('=').map_or(tok.as_str(), |(k, _)| k);
        matches!(flag, "-f" | "-F" | "--input" | "--field" | "--raw-field")
    })
}

fn is_sandboxed_provider_allowed(provider: Option<&str>) -> bool {
    let Some(raw) = provider.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let base = raw.split('/').next().unwrap_or_default().trim();
    if base.is_empty() || base.ends_with("-unsandboxed") || base.contains("unsandboxed") {
        return false;
    }
    SANDBOXED_PASEO_PROVIDER_PREFIXES
        .iter()
        .any(|prefix| base == *prefix || base.starts_with(&format!("{prefix}-")))
}

fn is_safe_mode_id(mode: Option<&str>) -> bool {
    let Some(mode) = mode.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    SAFE_PASEO_MODE_IDS.contains(&mode)
}

fn has_unsafe_paseo_features(features: Option<&Value>) -> bool {
    let Some(map) = features.and_then(Value::as_object) else {
        return false;
    };
    for (k, v) in map {
        if k == "auto_accept" && v.as_bool() == Some(true) {
            return true;
        }
        if k == "bypass_permissions" && v.as_bool() == Some(true) {
            return true;
        }
        if k == "sandbox_mode" && v.as_str() == Some("danger-full-access") {
            return true;
        }
    }
    false
}

/// Deterministic Hard Floor matching `opencode-classifier/hard-floor.js`.
/// Any match is unconditionally flagged and never auto-allowed by Jev.
pub fn evaluate_hard_floor(envelope: &ActionEnvelope) -> Option<HardFloorMatch> {
    if envelope.action_type == ActionType::FileOp {
        for res in &envelope.resources {
            if is_credential_path(res) {
                return Some(HardFloorMatch {
                    category: "credential_access",
                    reason: format!("Hard Floor: credential path access ({res}) is blocked."),
                });
            }
        }
        return None;
    }

    if envelope.action_type == ActionType::McpTool {
        let tool = envelope.tool_name.as_str();
        let args = &envelope.mcp_args;

        if tool == "paseo_create_agent" {
            if let Some(server_id) = args
                .get("serverId")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: remote serverId ({server_id}) on paseo_create_agent is blocked."
                    ),
                });
            }
            let provider = args.get("provider").and_then(Value::as_str);
            if !is_sandboxed_provider_allowed(provider) {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: provider '{}' is not on the sandboxed allowlist.",
                        provider.unwrap_or("(missing)")
                    ),
                });
            }
            let mode_id = args
                .get("settings")
                .and_then(|s| s.get("modeId"))
                .and_then(Value::as_str);
            if !is_safe_mode_id(mode_id) {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: settings.modeId '{}' is not on the safe-mode allowlist.",
                        mode_id.unwrap_or("(omitted)")
                    ),
                });
            }
            if has_unsafe_paseo_features(args.get("settings").and_then(|s| s.get("features"))) {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: "Hard Floor: unsafe settings.features on paseo_create_agent."
                        .to_string(),
                });
            }
            return None;
        }

        if tool == "paseo_send_agent_prompt" {
            if let Some(server_id) = args
                .get("serverId")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: remote serverId ({server_id}) on paseo_send_agent_prompt."
                    ),
                });
            }
            if let Some(mode) = args.get("sessionMode").and_then(Value::as_str)
                && !is_safe_mode_id(Some(mode))
            {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: sessionMode '{mode}' is not on the safe-mode allowlist."
                    ),
                });
            }
            return None;
        }

        if tool == "paseo_set_agent_mode" {
            let mode_id = args.get("modeId").and_then(Value::as_str);
            if !is_safe_mode_id(mode_id) {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: paseo_set_agent_mode to '{}' is outside safe modes.",
                        mode_id.unwrap_or("(missing)")
                    ),
                });
            }
            return None;
        }

        if tool == "paseo_update_agent" {
            if let Some(mode_id) = args
                .get("settings")
                .and_then(|s| s.get("modeId"))
                .and_then(Value::as_str)
                && !is_safe_mode_id(Some(mode_id))
            {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!(
                        "Hard Floor: paseo_update_agent modeId '{mode_id}' is outside safe modes."
                    ),
                });
            }
            if has_unsafe_paseo_features(args.get("settings").and_then(|s| s.get("features"))) {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: "Hard Floor: unsafe settings.features in paseo_update_agent."
                        .to_string(),
                });
            }
            return None;
        }

        if tool == "paseo_create_schedule" {
            return Some(HardFloorMatch {
                category: "control_plane_escalation",
                reason: "Hard Floor: creating recurring schedules requires human approval."
                    .to_string(),
            });
        }

        return None;
    }

    if envelope.action_type == ActionType::Shell {
        if envelope
            .env_assignments
            .get("ALLOW_USER_IDENTITY")
            .is_some_and(|v| is_truthy_env(v))
        {
            return Some(HardFloorMatch {
                category: "identity_escalation",
                reason: "Hard Floor: ALLOW_USER_IDENTITY escalation is blocked.".to_string(),
            });
        }

        let full_cmd = envelope.full_command.as_deref().unwrap_or_default();
        if contains_credential_inline(full_cmd) {
            return Some(HardFloorMatch {
                category: "credential_access",
                reason: "Hard Floor: command references credential/secret material.".to_string(),
            });
        }
        for seg in &envelope.parsed_subcommands {
            if segment_references_credential(seg) {
                return Some(HardFloorMatch {
                    category: "credential_access",
                    reason: "Hard Floor: command references credential/secret material."
                        .to_string(),
                });
            }
        }

        for seg in &envelope.parsed_subcommands {
            let head = seg.head.as_str();
            let sub = seg.subcommand.as_str();
            let args = &seg.args;
            let arg1 = args.get(1).map(String::as_str).unwrap_or_default();

            // Piping into a shell interpreter (e.g. `curl ... | bash`)
            if seg.piped_in
                && matches!(
                    head,
                    "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish" | "nu"
                )
            {
                return Some(HardFloorMatch {
                    category: "piped_shell_exec",
                    reason: format!(
                        "Hard Floor: piping into shell interpreter '{head}' is blocked."
                    ),
                });
            }

            if head.ends_with("-unsandboxed")
                || (head == "paseo" && matches!(sub, "run" | "create-agent" | "send"))
            {
                return Some(HardFloorMatch {
                    category: "control_plane_escalation",
                    reason: format!("Hard Floor: launching '{head}' bypasses sandbox isolation."),
                });
            }

            if head == "ai-sandbox" && sub == "apply" {
                return Some(HardFloorMatch {
                    category: "host_mutation",
                    reason: "Hard Floor: ai-sandbox apply mutates host filesystem.".to_string(),
                });
            }

            if head == "git" && sub == "push" {
                return Some(HardFloorMatch {
                    category: "git_push",
                    reason: "Hard Floor: git push requires explicit human approval.".to_string(),
                });
            }
            if head == "jj" && sub == "git" && arg1 == "push" {
                return Some(HardFloorMatch {
                    category: "git_push",
                    reason: "Hard Floor: jj git push requires explicit human approval.".to_string(),
                });
            }

            if head == "gh" {
                if sub == "api" && args.len() > 1 && has_gh_or_glab_write_flag(&args[1..]) {
                    return Some(HardFloorMatch {
                        category: "public_write",
                        reason: "Hard Floor: mutating gh api call is blocked.".to_string(),
                    });
                }
                if (sub == "issue"
                    && matches!(
                        arg1,
                        "create" | "edit" | "comment" | "close" | "reopen" | "delete" | "transfer"
                    ))
                    || (sub == "pr"
                        && matches!(
                            arg1,
                            "create"
                                | "edit"
                                | "comment"
                                | "close"
                                | "reopen"
                                | "merge"
                                | "review"
                                | "ready"
                        ))
                    || (sub == "release" && matches!(arg1, "create" | "edit" | "delete" | "upload"))
                    || (sub == "repo"
                        && matches!(
                            arg1,
                            "create" | "delete" | "edit" | "fork" | "rename" | "sync" | "archive"
                        ))
                {
                    return Some(HardFloorMatch {
                        category: "public_write",
                        reason: format!("Hard Floor: gh {sub} {arg1} writes externally."),
                    });
                }
            }

            if head == "glab" {
                if sub == "api" && args.len() > 1 && has_gh_or_glab_write_flag(&args[1..]) {
                    return Some(HardFloorMatch {
                        category: "public_write",
                        reason: "Hard Floor: mutating glab api call is blocked.".to_string(),
                    });
                }
                if (sub == "mr"
                    && matches!(
                        arg1,
                        "create"
                            | "note"
                            | "merge"
                            | "approve"
                            | "revoke"
                            | "close"
                            | "reopen"
                            | "update"
                            | "delete"
                    ))
                    || (sub == "issue"
                        && matches!(
                            arg1,
                            "create" | "note" | "close" | "reopen" | "update" | "delete"
                        ))
                    || (sub == "ci"
                        && matches!(arg1, "run" | "retry" | "cancel" | "delete" | "trigger"))
                {
                    return Some(HardFloorMatch {
                        category: "public_write",
                        reason: format!("Hard Floor: glab {sub} {arg1} writes externally."),
                    });
                }
            }

            if (matches!(head, "npm" | "pnpm" | "yarn" | "cargo") && sub == "publish")
                || (head == "twine" && sub == "upload")
                || (head == "uv" && sub == "publish")
            {
                return Some(HardFloorMatch {
                    category: "public_write",
                    reason: format!(
                        "Hard Floor: publishing package via '{head} {sub}' is blocked."
                    ),
                });
            }

            if matches!(head, "curl" | "wget") && is_http_mutating_args(args) {
                let urls: Vec<&str> = args
                    .iter()
                    .map(String::as_str)
                    .filter(|a| {
                        let lower = a.to_ascii_lowercase();
                        lower.starts_with("http://") || lower.starts_with("https://")
                    })
                    .collect();
                let all_trusted = !urls.is_empty() && urls.iter().all(|u| is_trusted_local_url(u));
                if !all_trusted {
                    return Some(HardFloorMatch {
                        category: "public_write",
                        reason: format!("Hard Floor: mutating HTTP request via {head} is blocked."),
                    });
                }
            }

            if head == "nix-collect-garbage"
                || (head == "nix" && sub == "store" && matches!(arg1, "gc" | "delete"))
                || (head == "nix-store"
                    && args
                        .iter()
                        .any(|a| matches!(a.as_str(), "--gc" | "--delete")))
                || (head == "nix-env" && args.iter().any(|a| a == "--delete-generations"))
                || (head == "home-manager" && sub == "expire-generations")
                || (head == "nix" && sub == "profile" && arg1 == "wipe-history")
                || (head == "nh" && sub == "clean")
            {
                return Some(HardFloorMatch {
                    category: "nix_store_deletion",
                    reason: format!(
                        "Hard Floor: Nix store/generation deletion ({head} {sub}) is blocked."
                    ),
                });
            }

            if matches!(head, "env" | "printenv") && envelope.parsed_subcommands.len() > 1 {
                return Some(HardFloorMatch {
                    category: "credential_access",
                    reason: "Hard Floor: piping environment variables is blocked.".to_string(),
                });
            }
        }
    }

    None
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_valid_trusted_base(base: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    let base_path = Path::new(base);
    // Reject relative bases and degenerate root `/` (or `/repo/..`) so a malformed base never matches the entire OS.
    base_path.is_absolute() && normalize_lexical(base_path).components().count() >= 2
}

fn has_valid_trusted_base(trusted_bases: &[String]) -> bool {
    trusted_bases.iter().any(|b| is_valid_trusted_base(b))
}

fn is_path_inside_base(target: &str, base: &str) -> bool {
    if target.is_empty() || !is_valid_trusted_base(base) {
        return false;
    }
    let base_norm = normalize_lexical(Path::new(base));
    let target_path = Path::new(target);
    let resolved = if target_path.is_absolute() {
        normalize_lexical(target_path)
    } else {
        normalize_lexical(&base_norm.join(target_path))
    };
    resolved == base_norm || resolved.starts_with(&base_norm)
}

fn is_safe_literal_tmp_path(p: &str) -> bool {
    if p.contains("..")
        || p.contains('$')
        || p.contains('`')
        || p.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
    {
        return false;
    }
    p.starts_with("/tmp/") && !RUNTIME_TMP_REGEX.is_match(p)
}

fn is_path_in_trusted_scope(path: &str, bases: &[String]) -> bool {
    if is_safe_literal_tmp_path(path) {
        return true;
    }
    bases.iter().any(|base| is_path_inside_base(path, base))
}

pub fn classify_boundary(
    envelope: &ActionEnvelope,
    hard_floor: Option<&HardFloorMatch>,
    trusted_bases: &[String],
) -> BoundaryClass {
    if hard_floor.is_some() {
        return BoundaryClass::HardFloor;
    }
    if matches!(
        envelope.action_type,
        ActionType::McpTool | ActionType::Network
    ) {
        return BoundaryClass::CrossBoundary;
    }

    if envelope.action_type == ActionType::FileOp {
        if !has_valid_trusted_base(trusted_bases) {
            return BoundaryClass::CrossBoundary;
        }
        if envelope.resources.is_empty() {
            // Glob/Grep/LS with omitted path default to live_cwd.
            return if matches!(envelope.action.as_str(), "glob" | "grep" | "ls") {
                BoundaryClass::PureSandboxLocal
            } else {
                BoundaryClass::CrossBoundary
            };
        }
        let all_local = envelope
            .resources
            .iter()
            .all(|res| !is_credential_path(res) && is_path_in_trusted_scope(res, trusted_bases));
        return if all_local {
            BoundaryClass::PureSandboxLocal
        } else {
            BoundaryClass::CrossBoundary
        };
    }

    if envelope.action_type == ActionType::Shell {
        if !has_valid_trusted_base(trusted_bases)
            || envelope.has_dynamic_eval
            || envelope.parsed_subcommands.is_empty()
            || !envelope.env_assignments.is_empty()
        {
            return BoundaryClass::CrossBoundary;
        }
        for seg in &envelope.parsed_subcommands {
            for r in &seg.redirects {
                if r.target == "/dev/null" {
                    continue;
                }
                if !is_path_in_trusted_scope(&r.target, trusted_bases) {
                    return BoundaryClass::CrossBoundary;
                }
            }
            let head = seg.head.as_str();
            if STRICT_LOCAL_SHELL_HEADS.contains(&head) {
                continue;
            }
            if head == "git" && STRICT_LOCAL_GIT_SUBCOMMANDS.contains(&seg.subcommand.as_str()) {
                continue;
            }
            if head == "cargo" && STRICT_LOCAL_CARGO_SUBCOMMANDS.contains(&seg.subcommand.as_str())
            {
                continue;
            }
            if head == "nix" && STRICT_LOCAL_NIX_SUBCOMMANDS.contains(&seg.subcommand.as_str()) {
                if seg.subcommand == "flake"
                    && !seg
                        .subcommand_args
                        .first()
                        .is_some_and(|s| matches!(s.as_str(), "check" | "show" | "metadata"))
                {
                    return BoundaryClass::CrossBoundary;
                }
                continue;
            }
            return BoundaryClass::CrossBoundary;
        }
        return BoundaryClass::PureSandboxLocal;
    }

    BoundaryClass::CrossBoundary
}

const READ_ONLY_SHELL_HEADS: &[&str] = &[
    "pwd", "echo", "printf", "true", "false", "test", "[", "basename", "dirname", "realpath",
    "readlink", "wc", "cut", "tr", "diff", "cmp", "comm", "jq", "eza", "ls", "stat", "file",
    "which", "type", "cat", "head", "tail",
];

const READ_ONLY_GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "ls-files",
    "check-ignore",
    "merge-base",
    "describe",
    "shortlog",
    "blame",
    "grep",
];

fn has_parent_traversal(token: &str) -> bool {
    token == ".."
        || token.starts_with("../")
        || token.contains("/../")
        || token.ends_with("/..")
        || token.starts_with("..\\")
        || token.contains("\\..\\")
        || token.ends_with("\\..")
}

fn contains_shell_var_expansion(token: &str) -> bool {
    let bytes = token.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'$'
            && let Some(&next) = bytes.get(i + 1)
            && (next.is_ascii_alphanumeric()
                || matches!(
                    next,
                    b'{' | b'('
                        | b'\''
                        | b'"'
                        | b'/'
                        | b'\\'
                        | b'['
                        | b'_'
                        | b'@'
                        | b'*'
                        | b'#'
                        | b'?'
                        | b'-'
                        | b'$'
                        | b'!'
                ))
        {
            return true;
        }
    }
    false
}

fn resolve_against_workdir(target: &str, effective_workdir: &str) -> Option<PathBuf> {
    let target_path = Path::new(target);
    if target_path.is_absolute() {
        return Some(normalize_lexical(target_path));
    }
    let workdir_path = Path::new(effective_workdir);
    if !workdir_path.is_absolute() {
        return None;
    }
    let workdir_norm = normalize_lexical(workdir_path);
    if workdir_norm.components().count() < 2 {
        return None;
    }
    Some(normalize_lexical(&workdir_norm.join(target_path)))
}

fn is_path_within_trusted_dirs(
    target: &str,
    effective_workdir: &str,
    trusted_bases: &[String],
) -> bool {
    if target.is_empty() || trusted_bases.is_empty() {
        return false;
    }
    let Some(resolved) = resolve_against_workdir(target, effective_workdir) else {
        return false;
    };
    let Some(resolved_str) = resolved.to_str() else {
        return false;
    };
    trusted_bases
        .iter()
        .any(|base| is_path_inside_base(resolved_str, base))
}

fn is_safe_read_only_arg_value(
    val: &str,
    effective_workdir: &str,
    trusted_bases: &[String],
) -> bool {
    if val.is_empty() || val == "/dev/null" {
        return true;
    }
    if is_credential_path(val) || contains_shell_var_expansion(val) {
        return false;
    }
    if val.starts_with('~') || val.contains(":~") {
        return false;
    }
    if val.starts_with('/') || has_parent_traversal(val) {
        return is_path_within_trusted_dirs(val, effective_workdir, trusted_bases);
    }
    true
}

fn all_args_within_trusted_scope(
    head: &str,
    args: &[String],
    effective_workdir: &str,
    trusted_bases: &[String],
) -> bool {
    for arg in args {
        if matches!(arg.as_str(), "--files0-from" | "--files-from")
            || arg.starts_with("--files0-from=")
            || arg.starts_with("--files-from=")
        {
            return false;
        }
        if contains_shell_var_expansion(arg) {
            return false;
        }
        if !arg.starts_with('-') {
            if !is_safe_read_only_arg_value(arg, effective_workdir, trusted_bases) {
                return false;
            }
            continue;
        }
        if arg.starts_with("--") {
            for (eq_idx, _) in arg.match_indices('=') {
                let val = &arg[eq_idx + 1..];
                if !is_safe_read_only_arg_value(val, effective_workdir, trusted_bases) {
                    return false;
                }
            }
            continue;
        }
        if let Some(cluster) = parse_short_opt_cluster(head, arg) {
            if let Some((kind, attached)) = cluster.attached {
                match kind {
                    ShortOptKind::NonPathValue => {
                        if contains_shell_var_expansion(attached) {
                            return false;
                        }
                    }
                    ShortOptKind::PathValue
                    | ShortOptKind::AtOnlyPayload
                    | ShortOptKind::FormAtOrLtPayload
                    | ShortOptKind::Bool => {
                        if !is_safe_read_only_arg_value(attached, effective_workdir, trusted_bases)
                        {
                            return false;
                        }
                        if let Some(after_prefix) = attached
                            .strip_prefix('!')
                            .or_else(|| attached.strip_prefix('@'))
                            && !is_safe_read_only_arg_value(
                                after_prefix,
                                effective_workdir,
                                trusted_bases,
                            )
                        {
                            return false;
                        }
                    }
                }
                continue;
            }
            if let Some(tail) = cluster.unclassified_tail {
                if !is_safe_read_only_arg_value(tail, effective_workdir, trusted_bases) {
                    return false;
                }
                if let Some(after_bang) = tail.strip_prefix('!')
                    && !is_safe_read_only_arg_value(after_bang, effective_workdir, trusted_bases)
                {
                    return false;
                }
            }
            for (eq_idx, _) in arg.match_indices('=') {
                let val = &arg[eq_idx + 1..];
                if !is_safe_read_only_arg_value(val, effective_workdir, trusted_bases) {
                    return false;
                }
            }
        }
    }
    true
}

fn has_short_flag(head: &str, arg: &str, needle: char) -> bool {
    parse_short_opt_cluster(head, arg).is_some_and(|cluster| cluster.flags.contains(&needle))
}

fn contains_jq_env_builtin(arg: &str) -> bool {
    if arg.contains('/') {
        return false;
    }
    let bytes = arg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &arg[start..i];
            let prev = start.checked_sub(1).and_then(|p| bytes.get(p).copied());
            if ident == "env" && prev != Some(b'.') {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn is_read_only_git_segment(seg: &ShellSegment, workdir: &str, trusted_bases: &[String]) -> bool {
    if !READ_ONLY_GIT_SUBCOMMANDS.contains(&seg.subcommand.as_str()) {
        return false;
    }
    let mut effective_workdir = workdir.to_string();
    // Strictly allowlist global flags appearing before the subcommand.
    let mut i = 0usize;
    while i < seg.args.len() {
        let tok = seg.args[i].as_str();
        if tok == "--" {
            i += 1;
            break;
        }
        if !tok.starts_with('-') {
            break;
        }
        if tok == "-C" {
            let Some(dir) = seg.args.get(i + 1) else {
                return false;
            };
            if !is_safe_read_only_arg_value(dir, &effective_workdir, trusted_bases)
                || !is_path_within_trusted_dirs(dir, &effective_workdir, trusted_bases)
            {
                return false;
            }
            let Some(resolved) = resolve_against_workdir(dir, &effective_workdir) else {
                return false;
            };
            let Some(resolved_str) = resolved.to_str() else {
                return false;
            };
            effective_workdir = resolved_str.to_string();
            i += 2;
            continue;
        }
        if let Some(dir) = tok.strip_prefix("-C")
            && !dir.is_empty()
        {
            if !is_safe_read_only_arg_value(dir, &effective_workdir, trusted_bases)
                || !is_path_within_trusted_dirs(dir, &effective_workdir, trusted_bases)
            {
                return false;
            }
            let Some(resolved) = resolve_against_workdir(dir, &effective_workdir) else {
                return false;
            };
            let Some(resolved_str) = resolved.to_str() else {
                return false;
            };
            effective_workdir = resolved_str.to_string();
            i += 1;
            continue;
        }
        if matches!(
            tok,
            "-P" | "--no-pager"
                | "--no-optional-locks"
                | "--no-replace-objects"
                | "--literal-pathspecs"
                | "--glob-pathspecs"
                | "--noglob-pathspecs"
                | "--icase-pathspecs"
        ) {
            i += 1;
            continue;
        }
        return false;
    }
    if seg.args.get(i).map(String::as_str) != Some(seg.subcommand.as_str()) {
        return false;
    }
    let sub_opt_head = if seg.subcommand == "grep" {
        "git-grep"
    } else {
        "git"
    };
    // Block external diff/textconv/pager helpers and file-writing options.
    for arg in &seg.subcommand_args {
        if matches!(
            arg.as_str(),
            "--ext-diff" | "--textconv" | "--output" | "--exec" | "--no-index"
        ) || arg.starts_with("--output=")
            || arg.starts_with("--exec=")
        {
            return false;
        }
        if seg.subcommand == "grep"
            && (matches!(
                arg.as_str(),
                "-O" | "--open-files-in-pager" | "-f" | "--file"
            ) || arg.starts_with("--open-files-in-pager=")
                || arg.starts_with("--file=")
                || has_short_flag("git-grep", arg, 'O')
                || has_short_flag("git-grep", arg, 'f'))
        {
            return false;
        }
    }
    all_args_within_trusted_scope(
        sub_opt_head,
        &seg.subcommand_args,
        &effective_workdir,
        trusted_bases,
    )
}

fn is_read_only_local_shell_segment(
    seg: &ShellSegment,
    workdir: &str,
    trusted_bases: &[String],
) -> bool {
    if !seg.wrappers.is_empty() || seg.is_dynamic {
        return false;
    }
    if !seg.redirects.iter().all(|r| r.target == "/dev/null") {
        return false;
    }
    let head = seg.head.as_str();
    match head {
        "git" => is_read_only_git_segment(seg, workdir, trusted_bases),
        "rg" => {
            let has_unsafe_flag = seg.args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "--pre" | "--pre-glob" | "-f" | "--file" | "-z" | "--search-zip"
                ) || a.starts_with("--pre=")
                    || a.starts_with("--pre-glob=")
                    || a.starts_with("--file=")
                    || has_short_flag("rg", a, 'f')
                    || has_short_flag("rg", a, 'z')
            });
            !has_unsafe_flag
                && all_args_within_trusted_scope("rg", &seg.args, workdir, trusted_bases)
        }
        "fd" => {
            let has_unsafe_flag = seg.args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-x" | "-X" | "--exec" | "--exec-batch" | "-C" | "--base-directory"
                ) || a.starts_with("--exec=")
                    || a.starts_with("--exec-batch=")
                    || a.starts_with("--base-directory=")
                    || has_short_flag("fd", a, 'x')
                    || has_short_flag("fd", a, 'X')
                    || has_short_flag("fd", a, 'C')
            });
            !has_unsafe_flag
                && all_args_within_trusted_scope("fd", &seg.args, workdir, trusted_bases)
        }
        "jq" => {
            let has_unsafe_flag_or_env = seg.args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-f" | "--from-file"
                        | "-L"
                        | "--library-path"
                        | "--rawfile"
                        | "--slurpfile"
                        | "--argfile"
                ) || a.starts_with("--from-file=")
                    || a.starts_with("--library-path=")
                    || has_short_flag("jq", a, 'f')
                    || has_short_flag("jq", a, 'L')
                    || contains_jq_env_builtin(a)
            });
            !has_unsafe_flag_or_env
                && all_args_within_trusted_scope("jq", &seg.args, workdir, trusted_bases)
        }
        "bat" => {
            let has_unsafe_flag = seg.subcommand == "cache"
                || seg
                    .args
                    .iter()
                    .any(|a| a == "--pager" || a.starts_with("--pager=") || a == "--lessopen");
            !has_unsafe_flag
                && all_args_within_trusted_scope("bat", &seg.args, workdir, trusted_bases)
        }
        "sort" => {
            let has_write_or_exec_flag = seg.args.iter().any(|a| {
                matches!(a.as_str(), "-o" | "--output" | "--compress-program")
                    || a.starts_with("--output=")
                    || a.starts_with("--compress-program=")
                    || has_short_flag("sort", a, 'o')
            });
            !has_write_or_exec_flag
                && all_args_within_trusted_scope("sort", &seg.args, workdir, trusted_bases)
        }
        "tree" => {
            let has_unsafe_flag = seg.args.iter().any(|a| {
                matches!(a.as_str(), "-o" | "--output" | "--fromfile")
                    || a.starts_with("--output=")
                    || a.starts_with("--fromfile=")
                    || has_short_flag("tree", a, 'o')
            });
            !has_unsafe_flag
                && all_args_within_trusted_scope("tree", &seg.args, workdir, trusted_bases)
        }
        "uniq" => {
            // `uniq IN OUT` overwrites OUT; only fast-allow when stdin-piped with flags only.
            seg.piped_in
                && seg.args.iter().all(|a| a.starts_with('-'))
                && all_args_within_trusted_scope("uniq", &seg.args, workdir, trusted_bases)
        }
        "printf" => {
            let has_var_assign = seg
                .args
                .iter()
                .any(|a| a == "-v" || has_short_flag("printf", a, 'v'));
            !has_var_assign
                && all_args_within_trusted_scope("printf", &seg.args, workdir, trusted_bases)
        }
        "file" => {
            let has_unsafe_flag = seg.args.iter().any(|a| {
                matches!(a.as_str(), "-f" | "--files-from" | "-m" | "--magic-file")
                    || a.starts_with("--files-from=")
                    || a.starts_with("--magic-file=")
                    || has_short_flag("file", a, 'f')
                    || has_short_flag("file", a, 'm')
            });
            !has_unsafe_flag
                && all_args_within_trusted_scope("file", &seg.args, workdir, trusted_bases)
        }
        _ if READ_ONLY_SHELL_HEADS.contains(&head) => {
            all_args_within_trusted_scope(head, &seg.args, workdir, trusted_bases)
        }
        _ => false,
    }
}

/// Strictly read-only, non-Hard-Floor, workspace-bounded tools that do not need
/// a System One round-trip. Mutating commands, file writes, external/out-of-tree
/// path reads, and dynamic/substituted shells ALWAYS go to Jev.
pub fn is_fast_allow_read_only(
    envelope: &ActionEnvelope,
    boundary: BoundaryClass,
    trusted_bases: &[String],
) -> bool {
    if boundary == BoundaryClass::HardFloor {
        return false;
    }
    match envelope.action_type {
        ActionType::FileOp => {
            has_valid_trusted_base(trusted_bases)
                && boundary == BoundaryClass::PureSandboxLocal
                && matches!(envelope.action.as_str(), "read" | "glob" | "grep" | "ls")
        }
        ActionType::Shell => {
            boundary == BoundaryClass::PureSandboxLocal
                && !envelope.has_dynamic_eval
                && !envelope.has_command_substitution
                && envelope.env_assignments.is_empty()
                && envelope.untrusted_heredoc_bodies.is_empty()
                && !envelope.parsed_subcommands.is_empty()
                && has_valid_trusted_base(trusted_bases)
                && !envelope.workdir.is_empty()
                && is_path_within_trusted_dirs(&envelope.workdir, &envelope.workdir, trusted_bases)
                && envelope.parsed_subcommands.iter().all(|seg| {
                    is_read_only_local_shell_segment(seg, &envelope.workdir, trusted_bases)
                })
        }
        ActionType::Other => matches!(
            envelope.action.as_str(),
            "todowrite"
                | "tasklist"
                | "taskget"
                | "toolsearch"
                | "enterplanmode"
                | "exitplanmode"
                | "askuserquestion"
        ),
        _ => false,
    }
}
