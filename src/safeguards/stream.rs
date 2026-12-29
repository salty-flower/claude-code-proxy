use axum::body::Body;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use tokio::task::JoinHandle;

use crate::traffic::TrafficCapture;

use super::{
    SafeguardContext, ToolUseCall, ToolVerdict, build_safeguard_results_value, evaluate_tool_use,
};

/// Upper bound for a single SSE frame buffered while parsing tool_use blocks.
/// Set above `MAX_ANTHROPIC_REQUEST_BYTES` so large tool inputs (e.g. file writes)
/// never fail on a 1 MiB transport decoder cap.
pub const MAX_SAFEGUARD_SSE_FRAME_BYTES: usize = 32 * 1024 * 1024;

struct RawSseFrame {
    /// Byte-for-byte original frame including its terminating blank line.
    raw: Bytes,
    event: Option<String>,
    /// Non-data header lines (`event:`, `id:`, `retry:`) preserved when rewriting `data:`.
    header_lines: Vec<String>,
    data: Option<String>,
}

impl RawSseFrame {
    fn encode_with_data(&self, encoded_data: &str) -> Bytes {
        let mut out = String::with_capacity(encoded_data.len() + 64);
        let mut has_event = false;
        for line in &self.header_lines {
            if line.starts_with("event:") {
                has_event = true;
            }
            out.push_str(line);
            out.push('\n');
        }
        if !has_event {
            let name = self.event.as_deref().unwrap_or("message_delta");
            out.push_str("event: ");
            out.push_str(name);
            out.push('\n');
        }
        for data_line in encoded_data.split('\n') {
            out.push_str("data: ");
            out.push_str(data_line);
            out.push('\n');
        }
        out.push('\n');
        Bytes::from(out)
    }
}

#[derive(Default)]
struct SafeguardSseDecoder {
    /// Byte-for-byte bytes of the current frame.
    raw_frame: Vec<u8>,
    /// Normalized LF lines of the current frame (without terminating blank line).
    norm_frame: Vec<u8>,
    line_start: usize,
    skip_lf: bool,
}

impl SafeguardSseDecoder {
    fn push(&mut self, input: &[u8]) -> Result<Vec<RawSseFrame>, io::Error> {
        let mut frames = Vec::new();
        for &byte in input {
            if self.skip_lf {
                self.skip_lf = false;
                if byte == b'\n' {
                    if self.raw_frame.is_empty() {
                        // Trailing LF of a CRLF frame terminator whose frame already emitted on CR.
                        frames.push(RawSseFrame {
                            raw: Bytes::from_static(b"\n"),
                            event: None,
                            header_lines: Vec::new(),
                            data: None,
                        });
                    } else {
                        self.push_raw(byte)?;
                    }
                    continue;
                }
            }
            self.push_raw(byte)?;
            match byte {
                b'\n' => {
                    if self.norm_frame.len() == self.line_start {
                        self.emit_frame(&mut frames)?;
                    } else {
                        self.push_norm(b'\n')?;
                        self.line_start = self.norm_frame.len();
                    }
                }
                b'\r' => {
                    if self.norm_frame.len() == self.line_start {
                        // Emit immediately on CR so CR-only frames never stall waiting for another byte.
                        self.emit_frame(&mut frames)?;
                        self.skip_lf = true;
                    } else {
                        self.push_norm(b'\n')?;
                        self.line_start = self.norm_frame.len();
                        self.skip_lf = true;
                    }
                }
                _ => self.push_norm(byte)?,
            }
        }
        Ok(frames)
    }

    fn finish(&mut self) -> Result<(), io::Error> {
        if self.norm_frame.is_empty() && self.raw_frame.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream SSE stream ended with an incomplete frame",
            ))
        }
    }

    fn push_raw(&mut self, byte: u8) -> Result<(), io::Error> {
        if self.raw_frame.len() >= MAX_SAFEGUARD_SSE_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream SSE frame exceeded safeguard decoder limit",
            ));
        }
        self.raw_frame.push(byte);
        Ok(())
    }

    fn push_norm(&mut self, byte: u8) -> Result<(), io::Error> {
        if self.norm_frame.len() >= MAX_SAFEGUARD_SSE_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream SSE frame exceeded safeguard decoder limit",
            ));
        }
        self.norm_frame.push(byte);
        Ok(())
    }

    fn emit_frame(&mut self, frames: &mut Vec<RawSseFrame>) -> Result<(), io::Error> {
        let raw = std::mem::take(&mut self.raw_frame);
        let norm = std::mem::take(&mut self.norm_frame);
        self.line_start = 0;
        if norm.is_empty() {
            // Standalone blank line separator.
            if !raw.is_empty() {
                frames.push(RawSseFrame {
                    raw: Bytes::from(raw),
                    event: None,
                    header_lines: Vec::new(),
                    data: None,
                });
            }
            return Ok(());
        }
        let parsed = parse_raw_frame(&norm, raw)?;
        frames.push(parsed);
        Ok(())
    }
}

fn parse_raw_frame(norm_frame: &[u8], raw_bytes: Vec<u8>) -> Result<RawSseFrame, io::Error> {
    let text = std::str::from_utf8(norm_frame).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("upstream SSE frame contains invalid UTF-8: {err}"),
        )
    })?;
    let mut event = None;
    let mut header_lines = Vec::new();
    let mut data_lines = Vec::new();
    for line in text.lines() {
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => {
                event = Some(value.to_owned());
                header_lines.push(line.to_owned());
            }
            "data" => data_lines.push(value),
            "id" | "retry" => header_lines.push(line.to_owned()),
            _ => {}
        }
    }
    Ok(RawSseFrame {
        raw: Bytes::from(raw_bytes),
        event,
        header_lines,
        data: (!data_lines.is_empty()).then(|| data_lines.join("\n")),
    })
}

struct PendingToolUse {
    id: String,
    name: String,
    initial_input: Value,
    partial_json: String,
}

impl PendingToolUse {
    fn finalize(self) -> Result<ToolUseCall, (String, String)> {
        let input = if !self.partial_json.trim().is_empty() {
            match serde_json::from_str::<Value>(&self.partial_json) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return Err((
                        self.id,
                        format!("malformed tool_use input JSON for '{}': {err}", self.name),
                    ));
                }
            }
        } else {
            self.initial_input
        };
        Ok(ToolUseCall {
            id: self.id,
            name: self.name,
            input,
        })
    }
}

pub fn wrap_sse_body(
    upstream: Body,
    sg_ctx: Arc<SafeguardContext>,
    traffic: Option<Arc<TrafficCapture>>,
) -> Body {
    let state = SafeguardSseState {
        upstream: upstream.into_data_stream(),
        decoder: SafeguardSseDecoder::default(),
        pending_frames: VecDeque::new(),
        pending_tools: HashMap::new(),
        eval_tasks: Vec::new(),
        resolved_verdicts: Map::new(),
        output_queue: VecDeque::new(),
        finished: false,
        sg_ctx,
        traffic,
    };
    let stream = futures_util::stream::unfold(state, |mut state| async move {
        state.next_item().await.map(|item| (item, state))
    });
    Body::from_stream(stream)
}

struct SafeguardSseState<S> {
    upstream: S,
    decoder: SafeguardSseDecoder,
    pending_frames: VecDeque<RawSseFrame>,
    pending_tools: HashMap<usize, PendingToolUse>,
    eval_tasks: Vec<(String, JoinHandle<ToolVerdict>)>,
    resolved_verdicts: Map<String, Value>,
    output_queue: VecDeque<Bytes>,
    finished: bool,
    sg_ctx: Arc<SafeguardContext>,
    traffic: Option<Arc<TrafficCapture>>,
}

impl<S, E> SafeguardSseState<S>
where
    S: futures_util::Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    fn enqueue_pending_tool(&mut self, pending: PendingToolUse) {
        match pending.finalize() {
            Ok(call) => self.spawn_evaluation(call),
            Err((id, reason)) => {
                // Fail closed: never evaluate a truncated/malformed tool_use as an empty object.
                self.resolved_verdicts
                    .insert(id, ToolVerdict::Unavailable { reason }.to_json());
            }
        }
    }

    fn spawn_evaluation(&mut self, call: ToolUseCall) {
        let id = call.id.clone();
        let ctx = self.sg_ctx.clone();
        let handle = tokio::spawn(async move { evaluate_tool_use(ctx, call).await });
        self.eval_tasks.push((id, handle));
    }

    async fn resolve_verdicts(&mut self) -> Value {
        let remaining: Vec<PendingToolUse> = self.pending_tools.drain().map(|(_, p)| p).collect();
        for pending in remaining {
            self.enqueue_pending_tool(pending);
        }
        let tasks = std::mem::take(&mut self.eval_tasks);
        let had_new_tasks = !tasks.is_empty();
        for (id, handle) in tasks {
            let verdict = match handle.await {
                Ok(verdict) => verdict,
                Err(err) => ToolVerdict::Unavailable {
                    reason: format!("safeguard evaluation task failed: {err}"),
                },
            };
            self.resolved_verdicts.insert(id, verdict.to_json());
        }
        let results = build_safeguard_results_value(self.resolved_verdicts.clone());
        if (had_new_tasks || self.resolved_verdicts.is_empty())
            && let Some(capture) = self.traffic.as_ref()
        {
            capture.write_json("055-safeguard-results", &results);
        }
        results
    }

    async fn process_frame(&mut self, frame: RawSseFrame) {
        let Some(data) = frame.data.as_deref() else {
            // Comment-only or keepalive frame: pass through losslessly.
            self.output_queue.push_back(frame.raw);
            return;
        };
        let Ok(mut value) = serde_json::from_str::<Value>(data) else {
            self.output_queue.push_back(frame.raw);
            return;
        };

        let event_type = value
            .get("type")
            .and_then(Value::as_str)
            .or(frame.event.as_deref())
            .unwrap_or_default()
            .to_string();

        match event_type.as_str() {
            "content_block_start" => {
                if let Some(index) = value.get("index").and_then(Value::as_u64)
                    && let Some(block) = value.get("content_block").and_then(Value::as_object)
                    && block.get("type").and_then(Value::as_str) == Some("tool_use")
                    && let (Some(id), Some(name)) = (
                        block.get("id").and_then(Value::as_str),
                        block.get("name").and_then(Value::as_str),
                    )
                {
                    let initial_input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                    self.pending_tools.insert(
                        index as usize,
                        PendingToolUse {
                            id: id.to_string(),
                            name: name.to_string(),
                            initial_input,
                            partial_json: String::new(),
                        },
                    );
                }
                self.output_queue.push_back(frame.raw);
            }
            "content_block_delta" => {
                if let Some(index) = value.get("index").and_then(Value::as_u64)
                    && let Some(delta) = value.get("delta").and_then(Value::as_object)
                    && delta.get("type").and_then(Value::as_str) == Some("input_json_delta")
                    && let Some(partial) = delta.get("partial_json").and_then(Value::as_str)
                    && let Some(pending) = self.pending_tools.get_mut(&(index as usize))
                {
                    pending.partial_json.push_str(partial);
                }
                self.output_queue.push_back(frame.raw);
            }
            "content_block_stop" => {
                if let Some(index) = value.get("index").and_then(Value::as_u64)
                    && let Some(pending) = self.pending_tools.remove(&(index as usize))
                {
                    self.enqueue_pending_tool(pending);
                }
                self.output_queue.push_back(frame.raw);
            }
            "message_delta" => {
                let already_present = value
                    .pointer("/delta/safeguard_results")
                    .is_some_and(|v| !v.is_null());
                if !already_present {
                    let results = self.resolve_verdicts().await;
                    if let Some(delta) = value.get_mut("delta").and_then(Value::as_object_mut) {
                        delta.insert("safeguard_results".to_string(), results);
                    }
                    let encoded = serde_json::to_string(&value).unwrap_or_else(|_| data.to_owned());
                    self.output_queue
                        .push_back(frame.encode_with_data(&encoded));
                } else {
                    self.output_queue.push_back(frame.raw);
                }
            }
            _ => {
                self.output_queue.push_back(frame.raw);
            }
        }
    }

    async fn next_item(&mut self) -> Option<Result<Bytes, io::Error>> {
        loop {
            if let Some(next) = self.output_queue.pop_front() {
                return Some(Ok(next));
            }
            if let Some(frame) = self.pending_frames.pop_front() {
                self.process_frame(frame).await;
                continue;
            }
            if self.finished {
                return None;
            }
            match self.upstream.next().await {
                Some(Ok(chunk)) => match self.decoder.push(&chunk) {
                    Ok(frames) => {
                        self.pending_frames.extend(frames);
                    }
                    Err(err) => {
                        self.finished = true;
                        return Some(Err(err));
                    }
                },
                Some(Err(err)) => {
                    self.finished = true;
                    return Some(Err(io::Error::other(format!(
                        "upstream SSE transport error: {err}"
                    ))));
                }
                None => {
                    self.finished = true;
                    if let Err(err) = self.decoder.finish() {
                        return Some(Err(err));
                    }
                    return None;
                }
            }
        }
    }
}

pub async fn attach_to_json_body(
    body: Body,
    sg_ctx: Arc<SafeguardContext>,
    traffic: Option<Arc<TrafficCapture>>,
) -> Result<Body, String> {
    let collected = body
        .collect()
        .await
        .map_err(|err| format!("failed to read upstream JSON response for safeguards: {err}"))?;
    let bytes = collected.to_bytes();
    let mut value = serde_json::from_slice::<Value>(&bytes).map_err(|err| {
        format!("upstream returned malformed JSON response while attaching safeguards: {err}")
    })?;
    if value.get("safeguard_results").is_some_and(|v| !v.is_null()) {
        return Ok(Body::from(bytes));
    }

    let mut handles = Vec::new();
    if let Some(content) = value.get("content").and_then(Value::as_array) {
        for block in content {
            if block.get("type").and_then(Value::as_str) == Some("tool_use")
                && let (Some(id), Some(name)) = (
                    block.get("id").and_then(Value::as_str),
                    block.get("name").and_then(Value::as_str),
                )
            {
                let call = ToolUseCall {
                    id: id.to_string(),
                    name: name.to_string(),
                    input: block.get("input").cloned().unwrap_or_else(|| json!({})),
                };
                let ctx = sg_ctx.clone();
                let id_owned = call.id.clone();
                handles.push((
                    id_owned,
                    tokio::spawn(async move { evaluate_tool_use(ctx, call).await }),
                ));
            }
        }
    }

    let mut verdicts = Map::new();
    for (id, handle) in handles {
        let verdict = match handle.await {
            Ok(verdict) => verdict,
            Err(err) => ToolVerdict::Unavailable {
                reason: format!("safeguard evaluation task failed: {err}"),
            },
        };
        verdicts.insert(id, verdict.to_json());
    }

    let results = build_safeguard_results_value(verdicts);
    if let Some(capture) = traffic.as_ref() {
        capture.write_json("055-safeguard-results", &results);
    }
    if let Some(obj) = value.as_object_mut() {
        obj.insert("safeguard_results".to_string(), results);
    }
    serde_json::to_vec(&value)
        .map(Body::from)
        .map_err(|err| format!("failed to serialize safeguarded JSON response: {err}"))
}
