use once_cell::sync::Lazy;
use regex_lite::Regex;
use serde::Serialize;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

use super::canonicalizer::{ActionEnvelope, ActionType};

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
        matches!(tok.as_str(), "-f" | "-F" | "--input")
            || tok.starts_with("--field")
            || tok.starts_with("--raw-field")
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

fn is_path_inside_base(target: &str, base: &str) -> bool {
    if target.is_empty() || base.is_empty() {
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
        if envelope.resources.is_empty() {
            // Glob/Grep/LS with omitted path default to live_cwd.
            return if matches!(envelope.action.as_str(), "glob" | "grep" | "ls")
                && !trusted_bases.is_empty()
            {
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
        if envelope.has_dynamic_eval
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

/// Strictly read-only, non-Hard-Floor, workspace-bounded tools that do not need
/// a System One round-trip. Shell commands and file writes ALWAYS go to Jev.
pub fn is_fast_allow_read_only(envelope: &ActionEnvelope, boundary: BoundaryClass) -> bool {
    if boundary == BoundaryClass::HardFloor {
        return false;
    }
    match envelope.action_type {
        ActionType::FileOp => {
            boundary == BoundaryClass::PureSandboxLocal
                && matches!(envelope.action.as_str(), "read" | "glob" | "grep" | "ls")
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
