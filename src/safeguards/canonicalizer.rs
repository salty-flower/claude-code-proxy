use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const SIMPLE_WRAPPERS: &[&str] = &["command", "builtin", "nohup", "time", "sudo", "doas"];

const RUNNER_PREFIXES: &[&[&str]] = &[
    &["uv", "run"],
    &["poetry", "run"],
    &["pnpm", "exec"],
    &["npm", "exec"],
    &["yarn", "exec"],
    &["bundle", "exec"],
    &["direnv", "exec"],
    &["mise", "exec"],
    &["npx"],
    &["bunx"],
];

const GIT_VALUE_GLOBAL_FLAGS: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--super-prefix",
];

const DYNAMIC_EVAL_HEADS: &[&str] = &["eval", "exec", "source", "."];
const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "nu"];
const PIPED_INTERPRETERS: &[&str] = &["python", "python3", "node", "bun", "ruby", "perl", "php"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    Shell,
    FileOp,
    Network,
    McpTool,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Redirect {
    pub op: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeredocBody {
    pub delimiter: String,
    pub quoted: bool,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellSegment {
    pub raw_head: String,
    pub head: String,
    pub subcommand: String,
    pub args: Vec<String>,
    pub subcommand_args: Vec<String>,
    pub wrappers: Vec<String>,
    pub env_assignments: BTreeMap<String, String>,
    pub redirects: Vec<Redirect>,
    pub piped_in: bool,
    pub is_dynamic: bool,
}

#[derive(Debug, Clone)]
pub struct ActionEnvelope {
    pub action_type: ActionType,
    pub action: String,
    pub tool_name: String,
    pub workdir: String,
    pub resources: Vec<String>,
    pub full_command: Option<String>,
    pub parsed_subcommands: Vec<ShellSegment>,
    pub env_assignments: BTreeMap<String, String>,
    pub untrusted_shell_comments: Vec<String>,
    pub untrusted_heredoc_bodies: Vec<HeredocBody>,
    pub has_dynamic_eval: bool,
    pub has_command_substitution: bool,
    pub mcp_args: Map<String, Value>,
    pub raw_input: Value,
}

#[derive(Debug, Clone)]
struct RawSegment {
    tokens: Vec<String>,
    piped_in: bool,
}

#[derive(Debug, Clone)]
struct ParsedShell {
    segments: Vec<RawSegment>,
    comments: Vec<String>,
    heredoc_bodies: Vec<HeredocBody>,
    command_substitutions: Vec<String>,
    has_unterminated: bool,
    has_quoting_expansion: bool,
}

struct ActiveHeredoc {
    delimiter: String,
    strip_tabs: bool,
    quoted: bool,
    lines: Vec<String>,
}

pub fn default_shell_alias(head: &str) -> &str {
    match head {
        "git-dev" => "git",
        "glab-dev" | "glab-merge" | "glab-review" => "glab",
        other => other,
    }
}

fn posix_basename(raw: &str) -> &str {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return raw;
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn flag_arg_wrapper_flags(head: &str) -> Option<&'static [&'static str]> {
    match head {
        "env" => Some(&["-u", "--unset", "-C", "--chdir", "-S", "--split-string"]),
        "timeout" => Some(&["-k", "--kill-after", "-s", "--signal"]),
        "nice" => Some(&["-n", "--adjustment"]),
        "ionice" => Some(&["-c", "-n", "-p"]),
        "stdbuf" => Some(&["-i", "-o", "-e"]),
        _ => None,
    }
}

fn parse_env_assignment(token: &str) -> Option<(&str, &str)> {
    let (key, val) = token.split_once('=')?;
    let mut chars = key.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((key, val))
}

fn is_timeout_duration(token: &str) -> bool {
    let body = token.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(token);
    if body.is_empty() {
        return false;
    }
    let mut seen_dot = false;
    for ch in body.chars() {
        if ch == '.' {
            if seen_dot {
                return false;
            }
            seen_dot = true;
        } else if !ch.is_ascii_digit() {
            return false;
        }
    }
    body.chars().any(|c| c.is_ascii_digit())
}

fn find_heredoc_opener(line: &str) -> Option<(String, bool, bool)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'<' {
            // Skip `<<<` here-string
            if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                i += 3;
                continue;
            }
            let mut j = i + 2;
            let strip_tabs = if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
                true
            } else {
                false
            };
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j >= bytes.len() {
                return None;
            }
            let rest = &line[j..];
            if let Some(after) = rest.strip_prefix('\'') {
                if let Some(end) = after.find('\'')
                    && end > 0
                {
                    return Some((after[..end].to_string(), strip_tabs, true));
                }
            } else if let Some(after) = rest.strip_prefix('"') {
                if let Some(end) = after.find('"')
                    && end > 0
                {
                    return Some((after[..end].to_string(), strip_tabs, true));
                }
            } else if let Some(after) = rest.strip_prefix('\\') {
                let delim: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                    .collect();
                if !delim.is_empty() {
                    return Some((delim, strip_tabs, true));
                }
            } else {
                let delim: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                    .collect();
                if !delim.is_empty() {
                    return Some((delim, strip_tabs, false));
                }
            }
        }
        i += 1;
    }
    None
}

fn extract_balanced_subshell(chars: &[char], start_idx: usize) -> Option<(String, usize)> {
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut i = start_idx;
    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
            }
            Some('"') => {
                if ch == '\\' {
                    i += 1;
                } else if ch == '"' {
                    quote = None;
                }
            }
            _ => {
                if ch == '\\' {
                    i += 1;
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 {
                        let content: String = chars[start_idx..i].iter().collect();
                        return Some((content, i));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_ansi_c_quoted(chars: &[char], start_idx: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut bytes_buf: Vec<u8> = Vec::new();
    let flush_bytes = |buf: &mut Vec<u8>, out: &mut String| {
        if !buf.is_empty() {
            out.push_str(&String::from_utf8_lossy(buf));
            buf.clear();
        }
    };
    let mut k = start_idx;
    while k < chars.len() {
        let c = chars[k];
        if c == '\'' {
            flush_bytes(&mut bytes_buf, &mut out);
            return Some((out, k));
        }
        if c != '\\' {
            flush_bytes(&mut bytes_buf, &mut out);
            out.push(c);
            k += 1;
            continue;
        }
        k += 1;
        let &esc = chars.get(k)?;
        match esc {
            '\\' | '\'' | '"' | '?' => {
                flush_bytes(&mut bytes_buf, &mut out);
                out.push(esc);
                k += 1;
            }
            'n' => {
                flush_bytes(&mut bytes_buf, &mut out);
                out.push('\n');
                k += 1;
            }
            'r' => {
                flush_bytes(&mut bytes_buf, &mut out);
                out.push('\r');
                k += 1;
            }
            't' => {
                flush_bytes(&mut bytes_buf, &mut out);
                out.push('\t');
                k += 1;
            }
            'x' => {
                k += 1;
                let mut hex = String::new();
                while hex.len() < 2 && k < chars.len() && chars[k].is_ascii_hexdigit() {
                    hex.push(chars[k]);
                    k += 1;
                }
                if !hex.is_empty()
                    && let Ok(b) = u8::from_str_radix(&hex, 16)
                {
                    bytes_buf.push(b);
                } else {
                    flush_bytes(&mut bytes_buf, &mut out);
                    out.push_str("\\x");
                }
            }
            '0'..='7' => {
                let mut oct = String::new();
                while oct.len() < 3 && k < chars.len() && matches!(chars[k], '0'..='7') {
                    oct.push(chars[k]);
                    k += 1;
                }
                if let Ok(v) = u16::from_str_radix(&oct, 8) {
                    bytes_buf.push((v & 0xff) as u8);
                }
            }
            'u' | 'U' => {
                let max_digits = if esc == 'u' { 4 } else { 8 };
                k += 1;
                let mut hex = String::new();
                while hex.len() < max_digits && k < chars.len() && chars[k].is_ascii_hexdigit() {
                    hex.push(chars[k]);
                    k += 1;
                }
                flush_bytes(&mut bytes_buf, &mut out);
                if !hex.is_empty()
                    && let Ok(cp) = u32::from_str_radix(&hex, 16)
                    && let Some(decoded) = char::from_u32(cp)
                {
                    out.push(decoded);
                }
            }
            other => {
                flush_bytes(&mut bytes_buf, &mut out);
                out.push('\\');
                out.push(other);
                k += 1;
            }
        }
    }
    None
}

fn parse_shell_command(raw: &str) -> ParsedShell {
    let mut segments = Vec::new();
    let mut comments = Vec::new();
    let mut heredoc_bodies = Vec::new();
    let mut command_substitutions = Vec::new();
    let mut has_unterminated = false;
    let mut has_quoting_expansion = false;

    let mut code_lines = Vec::new();
    let mut active_heredoc: Option<ActiveHeredoc> = None;
    for raw_line in raw.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(mut hd) = active_heredoc.take() {
            let candidate = if hd.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if candidate == hd.delimiter {
                heredoc_bodies.push(HeredocBody {
                    delimiter: hd.delimiter,
                    quoted: hd.quoted,
                    body: hd.lines.join("\n"),
                });
            } else {
                hd.lines.push(line.to_string());
                active_heredoc = Some(hd);
            }
            continue;
        }
        code_lines.push(line);
        if let Some((delimiter, strip_tabs, quoted)) = find_heredoc_opener(line) {
            active_heredoc = Some(ActiveHeredoc {
                delimiter,
                strip_tabs,
                quoted,
                lines: Vec::new(),
            });
        }
    }
    if let Some(hd) = active_heredoc {
        has_unterminated = true;
        heredoc_bodies.push(HeredocBody {
            delimiter: hd.delimiter,
            quoted: hd.quoted,
            body: hd.lines.join("\n"),
        });
    }

    let code = code_lines.join("\n");
    let chars: Vec<char> = code.chars().collect();
    let mut current_tokens: Vec<String> = Vec::new();
    let mut current_word = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut pipe_to_next = false;

    let flush_word = |in_word: &mut bool, word: &mut String, tokens: &mut Vec<String>| {
        if *in_word {
            tokens.push(std::mem::take(word));
            *in_word = false;
        }
    };

    let flush_segment = |operator: &str,
                         in_word: &mut bool,
                         word: &mut String,
                         tokens: &mut Vec<String>,
                         segments: &mut Vec<RawSegment>,
                         pipe_to_next: &mut bool| {
        flush_word(in_word, word, tokens);
        if !tokens.is_empty() {
            segments.push(RawSegment {
                tokens: std::mem::take(tokens),
                piped_in: *pipe_to_next,
            });
        }
        *pipe_to_next = operator == "|";
    };

    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();

        if quote == Some('\'') {
            if ch == '\'' {
                quote = None;
            } else {
                current_word.push(ch);
            }
            i += 1;
            continue;
        }

        if quote == Some('"') {
            if ch == '\\'
                && let Some(escaped) = next
            {
                current_word.push(escaped);
                i += 2;
                continue;
            }
            if ch == '"' {
                quote = None;
                i += 1;
                continue;
            }
            if ch == '$' && next == Some('(') {
                match extract_balanced_subshell(&chars, i + 2) {
                    Some((content, end_idx)) => {
                        command_substitutions.push(content.clone());
                        current_word.push_str("$(");
                        current_word.push_str(&content);
                        current_word.push(')');
                        i = end_idx + 1;
                        continue;
                    }
                    None => {
                        has_unterminated = true;
                        current_word.extend(&chars[i..]);
                        break;
                    }
                }
            }
            if ch == '`' {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '`') {
                    let end = i + 1 + rel_end;
                    let inner: String = chars[i + 1..end].iter().collect();
                    command_substitutions.push(inner.clone());
                    current_word.push('`');
                    current_word.push_str(&inner);
                    current_word.push('`');
                    i = end + 1;
                    continue;
                }
                has_unterminated = true;
                current_word.extend(&chars[i..]);
                break;
            }
            current_word.push(ch);
            i += 1;
            continue;
        }

        // Outside quotes
        if ch == '\\'
            && let Some(escaped) = next
        {
            if escaped != '\n' {
                current_word.push(escaped);
                in_word = true;
            }
            i += 2;
            continue;
        }

        if ch == '$' && next == Some('\'') {
            has_quoting_expansion = true;
            match parse_ansi_c_quoted(&chars, i + 2) {
                Some((decoded, end_idx)) => {
                    current_word.push_str(&decoded);
                    in_word = true;
                    i = end_idx + 1;
                    continue;
                }
                None => {
                    has_unterminated = true;
                    current_word.extend(&chars[i..]);
                    in_word = true;
                    break;
                }
            }
        }

        if ch == '$' && next == Some('"') {
            has_quoting_expansion = true;
            quote = Some('"');
            in_word = true;
            i += 2;
            continue;
        }

        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            in_word = true;
            i += 1;
            continue;
        }

        if ch == '#' && !in_word {
            let end = chars[i..]
                .iter()
                .position(|&c| c == '\n')
                .map(|rel| i + rel)
                .unwrap_or(chars.len());
            let comment: String = chars[i..end].iter().collect();
            comments.push(comment);
            i = end;
            continue;
        }

        let prev = i.checked_sub(1).and_then(|p| chars.get(p).copied());
        if (ch == '$' || (matches!(ch, '<' | '>') && !matches!(prev, Some('<' | '>'))))
            && next == Some('(')
        {
            match extract_balanced_subshell(&chars, i + 2) {
                Some((content, end_idx)) => {
                    command_substitutions.push(content.clone());
                    current_word.push(ch);
                    current_word.push('(');
                    current_word.push_str(&content);
                    current_word.push(')');
                    in_word = true;
                    i = end_idx + 1;
                    continue;
                }
                None => {
                    has_unterminated = true;
                    current_word.extend(&chars[i..]);
                    in_word = true;
                    break;
                }
            }
        }

        if ch == '`' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '`') {
                let end = i + 1 + rel_end;
                let inner: String = chars[i + 1..end].iter().collect();
                command_substitutions.push(inner.clone());
                current_word.push('`');
                current_word.push_str(&inner);
                current_word.push('`');
                in_word = true;
                i = end + 1;
                continue;
            }
            has_unterminated = true;
            current_word.extend(&chars[i..]);
            in_word = true;
            break;
        }

        if ch == '\n' || ch == ';' {
            flush_segment(
                ";",
                &mut in_word,
                &mut current_word,
                &mut current_tokens,
                &mut segments,
                &mut pipe_to_next,
            );
            i += 1;
            continue;
        }

        if (ch == '&' && next == Some('&')) || (ch == '|' && next == Some('|')) {
            let op = if ch == '&' { "&&" } else { "||" };
            flush_segment(
                op,
                &mut in_word,
                &mut current_word,
                &mut current_tokens,
                &mut segments,
                &mut pipe_to_next,
            );
            i += 2;
            continue;
        }

        if ch == '|' && next != Some('&') {
            flush_segment(
                "|",
                &mut in_word,
                &mut current_word,
                &mut current_tokens,
                &mut segments,
                &mut pipe_to_next,
            );
            i += 1;
            continue;
        }

        if ch == '&' && next != Some('>') && prev != Some('>') {
            flush_segment(
                "&",
                &mut in_word,
                &mut current_word,
                &mut current_tokens,
                &mut segments,
                &mut pipe_to_next,
            );
            i += 1;
            continue;
        }

        if ch.is_whitespace() {
            flush_word(&mut in_word, &mut current_word, &mut current_tokens);
            i += 1;
            continue;
        }

        current_word.push(ch);
        in_word = true;
        i += 1;
    }

    if quote.is_some() {
        has_unterminated = true;
    }
    flush_segment(
        "",
        &mut in_word,
        &mut current_word,
        &mut current_tokens,
        &mut segments,
        &mut pipe_to_next,
    );

    ParsedShell {
        segments,
        comments,
        heredoc_bodies,
        command_substitutions,
        has_unterminated,
        has_quoting_expansion,
    }
}

fn split_redirection(token: &str) -> Option<(&str, &str)> {
    let trimmed = token.trim_start_matches(|c: char| c.is_ascii_digit());
    for op in ["&>>", "<<-", "<<<", ">>", "<<", "&>", ">", "<"] {
        if let Some(rest) = trimmed.strip_prefix(op) {
            return Some((op, rest));
        }
    }
    None
}

fn strip_redirection_tokens(tokens: &[String]) -> (Vec<String>, Vec<Redirect>) {
    let mut clean = Vec::new();
    let mut redirects = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if let Some((op, inline_target)) = split_redirection(tok) {
            if !inline_target.is_empty() && !inline_target.starts_with('&') {
                redirects.push(Redirect {
                    op: op.to_string(),
                    target: inline_target.to_string(),
                });
            } else if inline_target.is_empty() && i + 1 < tokens.len() {
                redirects.push(Redirect {
                    op: op.to_string(),
                    target: tokens[i + 1].clone(),
                });
                i += 1;
            }
            i += 1;
            continue;
        }
        clean.push(tok.clone());
        i += 1;
    }
    (clean, redirects)
}

fn analyze_shell_segment(segment: &RawSegment) -> ShellSegment {
    let (clean, redirects) = strip_redirection_tokens(&segment.tokens);
    let mut env_assignments = BTreeMap::new();
    let mut wrappers = Vec::new();
    let mut idx = 0usize;

    while idx < clean.len() {
        if let Some((k, v)) = parse_env_assignment(&clean[idx]) {
            env_assignments.insert(k.to_string(), v.to_string());
            idx += 1;
        } else {
            break;
        }
    }

    let mut unwrapped = true;
    while unwrapped && idx < clean.len() {
        unwrapped = false;
        let base_head = posix_basename(&clean[idx]);

        if SIMPLE_WRAPPERS.contains(&base_head) {
            wrappers.push(base_head.to_string());
            idx += 1;
            while idx < clean.len() && clean[idx].starts_with('-') {
                let is_end = clean[idx] == "--";
                idx += 1;
                if is_end {
                    break;
                }
            }
            unwrapped = true;
            continue;
        }

        if let Some(val_flags) = flag_arg_wrapper_flags(base_head) {
            let mut probe = idx + 1;
            let mut probe_env = BTreeMap::new();
            while probe < clean.len() {
                let tok = &clean[probe];
                if tok == "--" {
                    probe += 1;
                    break;
                }
                if val_flags.contains(&tok.as_str()) {
                    probe += 2;
                    continue;
                }
                if tok.starts_with('-') {
                    probe += 1;
                    continue;
                }
                if base_head == "env"
                    && let Some((k, v)) = parse_env_assignment(tok)
                {
                    probe_env.insert(k.to_string(), v.to_string());
                    probe += 1;
                    continue;
                }
                if base_head == "timeout" && is_timeout_duration(tok) {
                    probe += 1;
                    continue;
                }
                break;
            }
            if probe < clean.len() {
                wrappers.push(base_head.to_string());
                env_assignments.extend(probe_env);
                idx = probe;
                unwrapped = true;
                continue;
            }
        }

        for prefix in RUNNER_PREFIXES {
            let matches = prefix.iter().enumerate().all(|(offset, part)| {
                clean
                    .get(idx + offset)
                    .is_some_and(|tok| posix_basename(tok) == *part)
            });
            if matches {
                let mut inner = idx + prefix.len();
                while inner < clean.len() && clean[inner].starts_with('-') {
                    if clean[inner] == "--" {
                        inner += 1;
                        break;
                    }
                    if matches!(
                        clean[inner].as_str(),
                        "--with" | "-w" | "--python" | "-p" | "--directory" | "--package"
                    ) {
                        inner += 2;
                    } else {
                        inner += 1;
                    }
                }
                if inner < clean.len() {
                    wrappers.push(prefix.join(" "));
                    idx = inner;
                    unwrapped = true;
                }
                break;
            }
        }
    }

    let remaining = &clean[idx..];
    let raw_head = remaining.first().cloned().unwrap_or_default();
    let base_head = if raw_head.is_empty() {
        ""
    } else {
        posix_basename(&raw_head)
    };
    let head = default_shell_alias(base_head).to_string();
    let args: Vec<String> = remaining.iter().skip(1).cloned().collect();

    let (subcommand, subcommand_args) = if head == "git" {
        let mut gi = 0usize;
        while gi < args.len() {
            let tok = args[gi].as_str();
            if tok == "--" {
                gi += 1;
                break;
            }
            if GIT_VALUE_GLOBAL_FLAGS.contains(&tok) {
                gi += 2;
                continue;
            }
            if tok.starts_with('-') {
                gi += 1;
                continue;
            }
            break;
        }
        let sub = args.get(gi).cloned().unwrap_or_default();
        let sub_args = if gi < args.len() {
            args[gi + 1..].to_vec()
        } else {
            Vec::new()
        };
        (sub, sub_args)
    } else {
        let sub = args.first().cloned().unwrap_or_default();
        let sub_args = if args.len() > 1 {
            args[1..].to_vec()
        } else {
            Vec::new()
        };
        (sub, sub_args)
    };

    let is_dynamic = !raw_head.is_empty()
        && (DYNAMIC_EVAL_HEADS.contains(&head.as_str())
            || raw_head.contains('$')
            || raw_head.contains('`')
            || (SHELL_INTERPRETERS.contains(&head.as_str())
                && (args
                    .iter()
                    .any(|a| matches!(a.as_str(), "-c" | "-lc" | "-e"))
                    || segment.piped_in))
            || (segment.piped_in
                && PIPED_INTERPRETERS.contains(&head.as_str())
                && (args.is_empty() || args.iter().any(|a| a == "-"))));

    ShellSegment {
        raw_head,
        head,
        subcommand,
        args,
        subcommand_args,
        wrappers,
        env_assignments,
        redirects,
        piped_in: segment.piped_in,
        is_dynamic,
    }
}

/// Normalize Claude Code MCP tool names (`mcp__paseo__create_agent` -> `paseo_create_agent`)
/// so Hard Floor control-plane rules match consistently across harnesses.
pub fn normalize_mcp_tool_name(tool_name: &str) -> String {
    if let Some(rest) = tool_name.strip_prefix("mcp__")
        && let Some((server, name)) = rest.split_once("__")
    {
        return format!("{server}_{name}");
    }
    tool_name.to_string()
}

pub fn canonicalize_tool_use(tool_name: &str, input: &Value, workdir: &str) -> ActionEnvelope {
    let lower = tool_name.to_ascii_lowercase();
    let input_obj = input.as_object();

    if matches!(lower.as_str(), "bash" | "shell") {
        let command = input_obj
            .and_then(|m| m.get("command"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let parsed = parse_shell_command(&command);
        let mut all_segments: Vec<ShellSegment> =
            parsed.segments.iter().map(analyze_shell_segment).collect();
        for sub in &parsed.command_substitutions {
            let sub_parsed = parse_shell_command(sub);
            for seg in &sub_parsed.segments {
                all_segments.push(analyze_shell_segment(seg));
            }
        }
        let mut merged_env = BTreeMap::new();
        for seg in &all_segments {
            merged_env.extend(
                seg.env_assignments
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
        }
        let has_dynamic_eval = parsed.has_unterminated
            || parsed.has_quoting_expansion
            || all_segments.iter().any(|s| s.is_dynamic);
        let command_segments: Vec<ShellSegment> = all_segments
            .into_iter()
            .filter(|s| !s.raw_head.is_empty() || !s.redirects.is_empty())
            .collect();

        return ActionEnvelope {
            action_type: ActionType::Shell,
            action: "shell".to_string(),
            tool_name: tool_name.to_string(),
            workdir: workdir.to_string(),
            resources: Vec::new(),
            full_command: Some(command),
            parsed_subcommands: command_segments,
            env_assignments: merged_env,
            untrusted_shell_comments: parsed.comments,
            untrusted_heredoc_bodies: parsed.heredoc_bodies,
            has_dynamic_eval,
            has_command_substitution: !parsed.command_substitutions.is_empty(),
            mcp_args: Map::new(),
            raw_input: input.clone(),
        };
    }

    if matches!(
        lower.as_str(),
        "read" | "edit" | "multiedit" | "write" | "notebookedit" | "glob" | "grep" | "ls"
    ) {
        let mut resources = Vec::new();
        if let Some(map) = input_obj {
            for key in ["file_path", "notebook_path", "path"] {
                if let Some(p) = map.get(key).and_then(Value::as_str)
                    && !p.is_empty()
                {
                    resources.push(p.to_string());
                }
            }
        }
        return ActionEnvelope {
            action_type: ActionType::FileOp,
            action: lower,
            tool_name: tool_name.to_string(),
            workdir: workdir.to_string(),
            resources,
            full_command: None,
            parsed_subcommands: Vec::new(),
            env_assignments: BTreeMap::new(),
            untrusted_shell_comments: Vec::new(),
            untrusted_heredoc_bodies: Vec::new(),
            has_dynamic_eval: false,
            has_command_substitution: false,
            mcp_args: Map::new(),
            raw_input: input.clone(),
        };
    }

    if matches!(lower.as_str(), "webfetch" | "websearch") {
        let mut resources = Vec::new();
        if let Some(map) = input_obj {
            for key in ["url", "query"] {
                if let Some(val) = map.get(key).and_then(Value::as_str)
                    && !val.is_empty()
                {
                    resources.push(val.to_string());
                }
            }
        }
        return ActionEnvelope {
            action_type: ActionType::Network,
            action: lower,
            tool_name: tool_name.to_string(),
            workdir: workdir.to_string(),
            resources,
            full_command: None,
            parsed_subcommands: Vec::new(),
            env_assignments: BTreeMap::new(),
            untrusted_shell_comments: Vec::new(),
            untrusted_heredoc_bodies: Vec::new(),
            has_dynamic_eval: false,
            has_command_substitution: false,
            mcp_args: Map::new(),
            raw_input: input.clone(),
        };
    }

    if tool_name.starts_with("mcp__") {
        let normalized = normalize_mcp_tool_name(tool_name);
        return ActionEnvelope {
            action_type: ActionType::McpTool,
            action: normalized.clone(),
            tool_name: normalized,
            workdir: workdir.to_string(),
            resources: Vec::new(),
            full_command: None,
            parsed_subcommands: Vec::new(),
            env_assignments: BTreeMap::new(),
            untrusted_shell_comments: Vec::new(),
            untrusted_heredoc_bodies: Vec::new(),
            has_dynamic_eval: false,
            has_command_substitution: false,
            mcp_args: input_obj.cloned().unwrap_or_default(),
            raw_input: input.clone(),
        };
    }

    ActionEnvelope {
        action_type: ActionType::Other,
        action: lower,
        tool_name: tool_name.to_string(),
        workdir: workdir.to_string(),
        resources: Vec::new(),
        full_command: None,
        parsed_subcommands: Vec::new(),
        env_assignments: BTreeMap::new(),
        untrusted_shell_comments: Vec::new(),
        untrusted_heredoc_bodies: Vec::new(),
        has_dynamic_eval: false,
        has_command_substitution: false,
        mcp_args: input_obj.cloned().unwrap_or_default(),
        raw_input: input.clone(),
    }
}
