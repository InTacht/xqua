//! Bounded finite-state model checker (`kind = "spec"` and frontier-batched `kind = "harness"`).

use std::{
    collections::{BTreeSet, VecDeque},
    io::Write,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_build::{ProcessOutcome, TracedEphemeralOutcome, default_env};
use xqua_cas::{
    Cas, canonical_json,
    hash::{hash, hex_encode},
};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, ReadPatchStatus, Result};
use xqua_workspace::{ProveModelKind, ProveModelSearch, ProveModelSpec, ProveTargetKind};

use crate::{
    corpus::{record_model_certificate, target_slug},
    model::{
        MAX_MODEL_BATCH_STATES, MAX_MODEL_DEPTH, MAX_MODEL_STATES, MAX_PROVE_TIMEOUT_MS,
        MIN_PROVE_TIMEOUT_MS, ModelCertificateRecord, ModelCounterexample, ModelIndexEntry,
        ModelOutcomeStatus, ModelTargetReport, ModelTraceStep, ProveEnv, binary_ro_paths,
        materialize_prove_read_patch, run_traced_with_timeout,
    },
};

const MODEL_SPEC_SCHEMA: &str = "xqua.model_spec.v1";
const MODEL_CERT_SCHEMA: &str = "xqua.prove_model_cert.v1";
const MAX_EXPR_DEPTH: usize = 64;

/// Declarative JSON model specification (`kind = "spec"`, schema `"xqua.model_spec.v1"`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpecDoc {
    pub schema: String,
    pub name: String,
    pub initial_states: Vec<Value>,
    #[serde(default)]
    pub invariants: Vec<ModelInvariant>,
    #[serde(default)]
    pub transitions: Vec<ModelTransition>,
    #[serde(default)]
    pub terminal: Option<Value>,
}

/// Named safety invariant inside [`ModelSpecDoc`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInvariant {
    pub name: String,
    pub expr: Value,
}

/// Named guarded transition inside [`ModelSpecDoc`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTransition {
    pub name: String,
    #[serde(default)]
    pub guard: Option<Value>,
    pub next: Value,
}

#[derive(Debug, Deserialize)]
struct HarnessInitResp {
    states: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct HarnessStepResp {
    results: Vec<HarnessStepItem>,
}

#[derive(Debug, Deserialize)]
struct HarnessStepItem {
    #[serde(default)]
    invariant_violated: Option<String>,
    #[serde(default)]
    terminal: bool,
    #[serde(default)]
    next: Vec<HarnessNextTransition>,
}

#[derive(Debug, Deserialize)]
struct HarnessNextTransition {
    action: String,
    state: Value,
}

#[derive(Debug, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum HarnessReq<'a> {
    Init,
    Step { states: &'a [Value] },
}

fn spec_invalid(msg: impl Into<String>) -> Error {
    Error::operational("prove.model_spec_invalid", msg)
}

fn harness_corrupt(msg: impl Into<String>) -> Error {
    Error::invariant("prove.model_harness_corrupt", msg)
}

fn state_hash(state: &Value) -> Result<String> {
    if !state.is_object() {
        return Err(spec_invalid("model state must be a JSON object"));
    }
    let canon = canonical_json(state)?;
    Ok(hex_encode(&hash("xqua/prove-model-state/v1", &[&canon])))
}

fn resolve_var<'a>(state: &'a Value, path: &str) -> Result<&'a Value> {
    let mut cur = state;
    for part in path.split('.') {
        if part.is_empty() {
            return Err(spec_invalid(format!("invalid variable path {path:?}")));
        }
        cur = cur.get(part).ok_or_else(|| {
            spec_invalid(format!("missing state field {part:?} in path {path:?}"))
        })?;
    }
    Ok(cur)
}

fn eval_pair<'a>(val: &'a Value, op: &str) -> Result<(&'a Value, &'a Value)> {
    let arr = val
        .as_array()
        .ok_or_else(|| spec_invalid(format!("operator {op:?} expects a 2-element array")))?;
    if arr.len() != 2 {
        return Err(spec_invalid(format!(
            "operator {op:?} expects 2 operands, got {}",
            arr.len()
        )));
    }
    Ok((&arr[0], &arr[1]))
}

fn eval_bool(expr: &Value, state: &Value, depth: usize) -> Result<bool> {
    match eval_expr(expr, state, depth)? {
        Value::Bool(b) => Ok(b),
        other => Err(spec_invalid(format!(
            "expected boolean expression result, got {other}"
        ))),
    }
}

fn eval_i64(expr: &Value, state: &Value, depth: usize) -> Result<i64> {
    match eval_expr(expr, state, depth)? {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| spec_invalid(format!("expected i64 integer, got {n}"))),
        other => Err(spec_invalid(format!(
            "expected integer expression result, got {other}"
        ))),
    }
}

/// Pure deterministic evaluator for [`ModelSpecDoc`] expressions (`depth <= 64`, checked `i64`).
pub fn eval_expr(expr: &Value, state: &Value, depth: usize) -> Result<Value> {
    if depth > MAX_EXPR_DEPTH {
        return Err(spec_invalid(format!(
            "model expression exceeded maximum depth {MAX_EXPR_DEPTH}"
        )));
    }
    if let Value::Array(items) = expr {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(eval_expr(item, state, depth + 1)?);
        }
        return Ok(Value::Array(out));
    }
    let map = expr
        .as_object()
        .ok_or_else(|| spec_invalid("model expression must be a JSON object or array"))?;
    if map.len() != 1 {
        return Err(spec_invalid(format!(
            "model expression object must have exactly 1 operator key, got {}",
            map.len()
        )));
    }
    let (op, arg) = map.iter().next().expect("len == 1");
    match op.as_str() {
        "lit" => Ok(arg.clone()),
        "var" => {
            let path = arg
                .as_str()
                .ok_or_else(|| spec_invalid("operator \"var\" expects a string field path"))?;
            Ok(resolve_var(state, path)?.clone())
        }
        "eq" => {
            let (a, b) = eval_pair(arg, "eq")?;
            let lhs = eval_expr(a, state, depth + 1)?;
            let rhs = eval_expr(b, state, depth + 1)?;
            Ok(Value::Bool(lhs == rhs))
        }
        "ne" => {
            let (a, b) = eval_pair(arg, "ne")?;
            let lhs = eval_expr(a, state, depth + 1)?;
            let rhs = eval_expr(b, state, depth + 1)?;
            Ok(Value::Bool(lhs != rhs))
        }
        "lt" => {
            let (a, b) = eval_pair(arg, "lt")?;
            let lhs = eval_i64(a, state, depth + 1)?;
            let rhs = eval_i64(b, state, depth + 1)?;
            Ok(Value::Bool(lhs < rhs))
        }
        "le" => {
            let (a, b) = eval_pair(arg, "le")?;
            let lhs = eval_i64(a, state, depth + 1)?;
            let rhs = eval_i64(b, state, depth + 1)?;
            Ok(Value::Bool(lhs <= rhs))
        }
        "gt" => {
            let (a, b) = eval_pair(arg, "gt")?;
            let lhs = eval_i64(a, state, depth + 1)?;
            let rhs = eval_i64(b, state, depth + 1)?;
            Ok(Value::Bool(lhs > rhs))
        }
        "ge" => {
            let (a, b) = eval_pair(arg, "ge")?;
            let lhs = eval_i64(a, state, depth + 1)?;
            let rhs = eval_i64(b, state, depth + 1)?;
            Ok(Value::Bool(lhs >= rhs))
        }
        "and" => {
            let items = arg
                .as_array()
                .ok_or_else(|| spec_invalid("operator \"and\" expects an array"))?;
            for item in items {
                if !eval_bool(item, state, depth + 1)? {
                    return Ok(Value::Bool(false));
                }
            }
            Ok(Value::Bool(true))
        }
        "or" => {
            let items = arg
                .as_array()
                .ok_or_else(|| spec_invalid("operator \"or\" expects an array"))?;
            for item in items {
                if eval_bool(item, state, depth + 1)? {
                    return Ok(Value::Bool(true));
                }
            }
            Ok(Value::Bool(false))
        }
        "not" => Ok(Value::Bool(!eval_bool(arg, state, depth + 1)?)),
        "implies" => {
            let (a, b) = eval_pair(arg, "implies")?;
            if !eval_bool(a, state, depth + 1)? {
                Ok(Value::Bool(true))
            } else {
                Ok(Value::Bool(eval_bool(b, state, depth + 1)?))
            }
        }
        "in" => {
            let (elem_expr, container_expr) = eval_pair(arg, "in")?;
            let elem = eval_expr(elem_expr, state, depth + 1)?;
            let container = eval_expr(container_expr, state, depth + 1)?;
            match container {
                Value::Array(arr) => Ok(Value::Bool(arr.contains(&elem))),
                Value::Object(obj) => {
                    let key = elem.as_str().ok_or_else(|| {
                        spec_invalid("operator \"in\" against an object requires a string key")
                    })?;
                    Ok(Value::Bool(obj.contains_key(key)))
                }
                _ => Err(spec_invalid(
                    "operator \"in\" requires an array or object container",
                )),
            }
        }
        "len" => {
            let val = eval_expr(arg, state, depth + 1)?;
            let len = match val {
                Value::Array(arr) => arr.len(),
                Value::Object(obj) => obj.len(),
                Value::String(s) => s.len(),
                _ => {
                    return Err(spec_invalid(
                        "operator \"len\" expects an array, object, or string",
                    ));
                }
            };
            let len_i64 =
                i64::try_from(len).map_err(|_| spec_invalid("length exceeds i64::MAX"))?;
            Ok(Value::Number(len_i64.into()))
        }
        "add" => {
            let (a, b) = eval_pair(arg, "add")?;
            let lhs = eval_i64(a, state, depth + 1)?;
            let rhs = eval_i64(b, state, depth + 1)?;
            let sum = lhs
                .checked_add(rhs)
                .ok_or_else(|| spec_invalid("integer overflow in \"add\""))?;
            Ok(Value::Number(sum.into()))
        }
        "sub" => {
            let (a, b) = eval_pair(arg, "sub")?;
            let lhs = eval_i64(a, state, depth + 1)?;
            let rhs = eval_i64(b, state, depth + 1)?;
            let diff = lhs
                .checked_sub(rhs)
                .ok_or_else(|| spec_invalid("integer overflow in \"sub\""))?;
            Ok(Value::Number(diff.into()))
        }
        "obj" => {
            let fields = arg
                .as_object()
                .ok_or_else(|| spec_invalid("operator \"obj\" expects a field map"))?;
            let mut out = serde_json::Map::new();
            for (k, v_expr) in fields {
                out.insert(k.clone(), eval_expr(v_expr, state, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        other => Err(spec_invalid(format!(
            "unknown model expression operator {other:?}"
        ))),
    }
}

struct ExplorerNode {
    depth: usize,
    action: String,
    state_hash: String,
    state: Value,
    parent: Option<usize>,
}

fn reconstruct_trace(nodes: &[ExplorerNode], end_idx: usize) -> Vec<ModelTraceStep> {
    let mut rev = Vec::new();
    let mut cur = Some(end_idx);
    while let Some(idx) = cur {
        let node = &nodes[idx];
        rev.push(ModelTraceStep {
            depth: node.depth,
            action: node.action.clone(),
            state_hash: node.state_hash.clone(),
            state: node.state.clone(),
        });
        cur = node.parent;
    }
    rev.reverse();
    rev
}

struct ExplorationResult {
    status: ModelOutcomeStatus,
    passed: bool,
    states_explored: usize,
    transitions_taken: usize,
    max_depth_reached: usize,
    counterexample: Option<ModelCounterexample>,
}

trait ModelStepper {
    fn init_states(&mut self) -> Result<Vec<Value>>;
    fn step_batch(&mut self, states: &[Value]) -> Result<Vec<HarnessStepItem>>;
}

struct SpecStepper {
    doc: ModelSpecDoc,
}

impl SpecStepper {
    fn new(doc: ModelSpecDoc) -> Result<Self> {
        if doc.schema != MODEL_SPEC_SCHEMA {
            return Err(spec_invalid(format!(
                "invalid model spec schema {:?}; expected {MODEL_SPEC_SCHEMA:?}",
                doc.schema
            )));
        }
        if doc.initial_states.is_empty() {
            return Err(spec_invalid("model spec initial_states must not be empty"));
        }
        for s in &doc.initial_states {
            if !s.is_object() {
                return Err(spec_invalid("every initial state must be a JSON object"));
            }
        }
        Ok(Self { doc })
    }

    fn check_invariants(&self, state: &Value) -> Result<Option<String>> {
        for inv in &self.doc.invariants {
            if !eval_bool(&inv.expr, state, 0)? {
                return Ok(Some(inv.name.clone()));
            }
        }
        Ok(None)
    }

    fn eval_next_states(&self, next_expr: &Value, state: &Value) -> Result<Vec<Value>> {
        // Support either an expression (`{ "obj": ... }`) or a raw object template mapping field -> expr.
        let val = if let Some(map) = next_expr.as_object()
            && map.len() == 1
            && matches!(
                map.keys().next().map(String::as_str),
                Some("obj" | "lit" | "var")
            ) {
            eval_expr(next_expr, state, 0)?
        } else if let Some(map) = next_expr.as_object() {
            let mut out = serde_json::Map::new();
            for (k, v_expr) in map {
                out.insert(k.clone(), eval_expr(v_expr, state, 0)?);
            }
            Value::Object(out)
        } else {
            eval_expr(next_expr, state, 0)?
        };
        match val {
            Value::Object(_) => Ok(vec![val]),
            Value::Array(arr) => {
                for item in &arr {
                    if !item.is_object() {
                        return Err(spec_invalid(
                            "transition next array must contain only JSON object states",
                        ));
                    }
                }
                Ok(arr)
            }
            _ => Err(spec_invalid(
                "transition next expression must evaluate to an object or array of objects",
            )),
        }
    }
}

impl ModelStepper for SpecStepper {
    fn init_states(&mut self) -> Result<Vec<Value>> {
        Ok(self.doc.initial_states.clone())
    }

    fn step_batch(&mut self, states: &[Value]) -> Result<Vec<HarnessStepItem>> {
        let mut results = Vec::with_capacity(states.len());
        for state in states {
            if let Some(inv) = self.check_invariants(state)? {
                results.push(HarnessStepItem {
                    invariant_violated: Some(inv),
                    terminal: false,
                    next: Vec::new(),
                });
                continue;
            }
            let terminal = match &self.doc.terminal {
                Some(expr) => eval_bool(expr, state, 0)?,
                None => false,
            };
            let mut next = Vec::new();
            if !terminal {
                for tr in &self.doc.transitions {
                    let enabled = match &tr.guard {
                        Some(guard) => eval_bool(guard, state, 0)?,
                        None => true,
                    };
                    if enabled {
                        for next_state in self.eval_next_states(&tr.next, state)? {
                            next.push(HarnessNextTransition {
                                action: tr.name.clone(),
                                state: next_state,
                            });
                        }
                    }
                }
            }
            results.push(HarnessStepItem {
                invariant_violated: None,
                terminal,
                next,
            });
        }
        Ok(results)
    }
}

struct HarnessTraceSummary {
    sandbox: String,
    net_enforced: bool,
    read_patch_status: String,
    read_patch_backend: String,
    read_patch_blob: Option<String>,
    impurities: Vec<String>,
}

struct HarnessStepper<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    env: &'a ProveEnv,
    cas: &'a Cas<'a>,
    spec: &'a ProveModelSpec,
    binary: &'a Path,
    argv: Vec<String>,
    scratch_dir: PathBuf,
    ro_paths: Vec<PathBuf>,
    timeout_ms: u64,
    trace_summary: HarnessTraceSummary,
}

impl<'a> HarnessStepper<'a> {
    fn invoke_req(&mut self, req: &HarnessReq<'_>) -> Result<Vec<u8>> {
        let req_path = self.scratch_dir.join("model_req.json");
        let resp_path = self.scratch_dir.join("model_resp.json");
        let _ = self.host.fs.remove_file(&resp_path);

        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| Error::operational("prove.model_req_encode", e.to_string()))?;
        let mut writer = self
            .host
            .fs
            .create_writer(&req_path, FileMode::Private)
            .map_err(|e| Error::from_io("prove.model_req_write", e))?;
        writer
            .write_all(&req_bytes)
            .map_err(|e| Error::from_io("prove.model_req_write", e))?;

        let mut child_env = default_env(&self.env.extra_env);
        xqua_os::env_upsert(
            &mut child_env,
            "XQUA_PROVE_MODEL_REQ",
            req_path.to_string_lossy().into_owned(),
        );
        xqua_os::env_upsert(
            &mut child_env,
            "XQUA_PROVE_MODEL_RESP",
            resp_path.to_string_lossy().into_owned(),
        );
        xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_TARGET", self.spec.name.clone());

        let (traced, t0) = run_traced_with_timeout(
            self.home,
            self.host,
            self.env,
            self.binary,
            &self.argv,
            &self.env.ws_root,
            &child_env,
            &self.scratch_dir,
            &self.ro_paths,
            std::slice::from_ref(&self.scratch_dir),
            self.timeout_ms,
            true,
        )?;
        self.record_trace(t0, &traced)?;

        if !matches!(traced.outcome.outcome, ProcessOutcome::Exited { exit: 0 }) {
            let stderr = String::from_utf8_lossy(&traced.outcome.stderr);
            return Err(harness_corrupt(format!(
                "model harness {:?} exited with {}: {}",
                self.spec.name,
                traced.outcome.outcome.exit_code(),
                stderr.trim()
            )));
        }

        self.host.fs.read(&resp_path).map_err(|e| {
            harness_corrupt(format!(
                "model harness {:?} did not write XQUA_PROVE_MODEL_RESP: {e}",
                self.spec.name
            ))
        })
    }

    fn record_trace(
        &mut self,
        t0: xqua_build::CaptureClock,
        traced: &TracedEphemeralOutcome,
    ) -> Result<()> {
        self.trace_summary.sandbox = traced.outcome.sandbox.clone();
        self.trace_summary.net_enforced = traced.sandbox_status.net_enforced();
        let allowed_rw = [self.scratch_dir.as_path()];
        let (captured, impurities) = materialize_prove_read_patch(
            self.home,
            &self.env.ws_root,
            &self.scratch_dir,
            &self.ro_paths,
            &allowed_rw,
            t0,
            self.env.read_patch,
            traced,
            true,
        )?;
        self.trace_summary.read_patch_status = captured.status.as_str().to_string();
        self.trace_summary.read_patch_backend = captured.backend.label().to_string();
        for imp in impurities {
            if !self.trace_summary.impurities.contains(&imp) {
                self.trace_summary.impurities.push(imp);
            }
        }
        if captured.status == ReadPatchStatus::Verified
            && self.trace_summary.read_patch_blob.is_none()
            && let Some(patch) = &captured.patch
        {
            let json_bytes = canonical_json(patch)?;
            let blob = self.cas.put_blob(&json_bytes)?;
            self.trace_summary.read_patch_blob = Some(blob.as_str().to_string());
        }
        Ok(())
    }
}

impl ModelStepper for HarnessStepper<'_> {
    fn init_states(&mut self) -> Result<Vec<Value>> {
        let bytes = self.invoke_req(&HarnessReq::Init)?;
        let resp: HarnessInitResp = serde_json::from_slice(&bytes)
            .map_err(|e| harness_corrupt(format!("malformed model harness init JSON: {e}")))?;
        if resp.states.is_empty() {
            return Err(harness_corrupt("model harness init returned zero states"));
        }
        for s in &resp.states {
            if !s.is_object() {
                return Err(harness_corrupt(
                    "model harness init state must be a JSON object",
                ));
            }
        }
        Ok(resp.states)
    }

    fn step_batch(&mut self, states: &[Value]) -> Result<Vec<HarnessStepItem>> {
        let bytes = self.invoke_req(&HarnessReq::Step { states })?;
        let resp: HarnessStepResp = serde_json::from_slice(&bytes)
            .map_err(|e| harness_corrupt(format!("malformed model harness step JSON: {e}")))?;
        if resp.results.len() != states.len() {
            return Err(harness_corrupt(format!(
                "model harness step returned {} results for {} states",
                resp.results.len(),
                states.len()
            )));
        }
        for item in &resp.results {
            for tr in &item.next {
                if !tr.state.is_object() {
                    return Err(harness_corrupt(
                        "model harness transition state must be a JSON object",
                    ));
                }
            }
        }
        Ok(resp.results)
    }
}

fn explore_model(
    stepper: &mut dyn ModelStepper,
    search: ProveModelSearch,
    max_states: usize,
    max_depth: usize,
    check_deadlock: bool,
) -> Result<ExplorationResult> {
    let init_states = stepper.init_states()?;
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut nodes: Vec<ExplorerNode> = Vec::new();
    let mut bfs_queue: VecDeque<usize> = VecDeque::new();
    let mut dfs_stack: Vec<usize> = Vec::new();
    let mut transitions_taken = 0usize;
    let mut max_depth_reached = 0usize;
    let mut bounded_hit = false;

    for state in init_states {
        let hash = state_hash(&state)?;
        if visited.contains(&hash) {
            continue;
        }
        if visited.len() >= max_states {
            bounded_hit = true;
            break;
        }
        visited.insert(hash.clone());
        let idx = nodes.len();
        nodes.push(ExplorerNode {
            depth: 0,
            action: "init".to_string(),
            state_hash: hash,
            state,
            parent: None,
        });
        match search {
            ProveModelSearch::Bfs => bfs_queue.push_back(idx),
            ProveModelSearch::Dfs => dfs_stack.push(idx),
        }
    }

    loop {
        if xqua_os::termination_requested() {
            bounded_hit = true;
            break;
        }
        let mut batch_indices = Vec::new();
        while batch_indices.len() < MAX_MODEL_BATCH_STATES {
            let next_idx = match search {
                ProveModelSearch::Bfs => bfs_queue.pop_front(),
                ProveModelSearch::Dfs => dfs_stack.pop(),
            };
            let Some(idx) = next_idx else {
                break;
            };
            if nodes[idx].depth >= max_depth {
                // Unexpanded boundary state: never trigger a false deadlock here.
                bounded_hit = true;
                max_depth_reached = max_depth_reached.max(nodes[idx].depth);
                continue;
            }
            batch_indices.push(idx);
        }

        if batch_indices.is_empty() {
            let more = match search {
                ProveModelSearch::Bfs => !bfs_queue.is_empty(),
                ProveModelSearch::Dfs => !dfs_stack.is_empty(),
            };
            if !more {
                break;
            }
            continue;
        }

        let batch_states: Vec<Value> = batch_indices
            .iter()
            .map(|&idx| nodes[idx].state.clone())
            .collect();
        let results = stepper.step_batch(&batch_states)?;

        for (pos, res) in results.into_iter().enumerate() {
            let parent_idx = batch_indices[pos];
            let parent_depth = nodes[parent_idx].depth;

            if let Some(inv_name) = res.invariant_violated {
                return Ok(ExplorationResult {
                    status: ModelOutcomeStatus::Counterexample,
                    passed: false,
                    states_explored: visited.len(),
                    transitions_taken,
                    max_depth_reached: max_depth_reached.max(parent_depth),
                    counterexample: Some(ModelCounterexample {
                        kind: "invariant".to_string(),
                        invariant: Some(inv_name),
                        depth: parent_depth,
                        trace: reconstruct_trace(&nodes, parent_idx),
                    }),
                });
            }

            if check_deadlock && !res.terminal && res.next.is_empty() {
                return Ok(ExplorationResult {
                    status: ModelOutcomeStatus::Counterexample,
                    passed: false,
                    states_explored: visited.len(),
                    transitions_taken,
                    max_depth_reached: max_depth_reached.max(parent_depth),
                    counterexample: Some(ModelCounterexample {
                        kind: "deadlock".to_string(),
                        invariant: None,
                        depth: parent_depth,
                        trace: reconstruct_trace(&nodes, parent_idx),
                    }),
                });
            }

            let mut pushed_children = Vec::new();
            for tr in res.next {
                transitions_taken += 1;
                let next_hash = state_hash(&tr.state)?;
                if visited.contains(&next_hash) {
                    continue;
                }
                if visited.len() >= max_states {
                    bounded_hit = true;
                    break;
                }
                visited.insert(next_hash.clone());
                let child_depth = parent_depth + 1;
                max_depth_reached = max_depth_reached.max(child_depth);
                let child_idx = nodes.len();
                nodes.push(ExplorerNode {
                    depth: child_depth,
                    action: tr.action,
                    state_hash: next_hash,
                    state: tr.state,
                    parent: Some(parent_idx),
                });
                pushed_children.push(child_idx);
            }

            match search {
                ProveModelSearch::Bfs => {
                    for child_idx in pushed_children {
                        bfs_queue.push_back(child_idx);
                    }
                }
                ProveModelSearch::Dfs => {
                    for child_idx in pushed_children.into_iter().rev() {
                        dfs_stack.push(child_idx);
                    }
                }
            }
        }
    }

    let status = if bounded_hit {
        ModelOutcomeStatus::Bounded
    } else {
        ModelOutcomeStatus::Exhaustive
    };
    Ok(ExplorationResult {
        status,
        passed: true,
        states_explored: visited.len(),
        transitions_taken,
        max_depth_reached,
        counterexample: None,
    })
}

fn harness_argv(spec: &ProveModelSpec, binary: &Path) -> Vec<String> {
    let mut argv = vec![binary.to_string_lossy().into_owned()];
    match spec.target_kind {
        ProveTargetKind::Bin => {}
        ProveTargetKind::Test | ProveTargetKind::Lib => {
            if let Some(entry) = &spec.entry {
                argv.push("--exact".to_string());
                argv.push(entry.clone());
            }
            argv.push("--nocapture".to_string());
        }
    }
    argv
}

/// Execute one `[[prove.model]]` target (`kind = "spec"` or `"harness"`), caching verified
/// certificates in CAS and `<home>/prove/model/<ws_key>.json`.
#[allow(clippy::too_many_arguments)]
pub fn run_model_target(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    spec: &ProveModelSpec,
    binary: Option<&Path>,
    max_states_override: Option<usize>,
    max_depth_override: Option<usize>,
    search_override: Option<ProveModelSearch>,
    check_deadlock_override: Option<bool>,
    no_cache: bool,
) -> Result<ModelTargetReport> {
    let start_ns = host.clock.mono_ns();
    let max_states = max_states_override
        .unwrap_or(spec.max_states)
        .clamp(1, MAX_MODEL_STATES);
    let max_depth = max_depth_override
        .unwrap_or(spec.max_depth)
        .clamp(1, MAX_MODEL_DEPTH);
    let search = search_override.unwrap_or(spec.search);
    let check_deadlock = check_deadlock_override.unwrap_or(spec.check_deadlock);
    let timeout_ms = spec
        .timeout_ms
        .clamp(MIN_PROVE_TIMEOUT_MS, MAX_PROVE_TIMEOUT_MS);

    let cas = Cas::new(home, host);
    let artifact_bytes = match spec.kind {
        ProveModelKind::Spec => {
            let rel = spec
                .spec
                .as_deref()
                .ok_or_else(|| spec_invalid("kind = \"spec\" requires `spec` path"))?;
            let path = env.ws_root.join(rel);
            host.fs.read(&path).map_err(|e| {
                spec_invalid(format!("failed to read model spec {}: {e}", path.display()))
            })?
        }
        ProveModelKind::Harness => {
            let bin = binary.ok_or_else(|| {
                Error::operational(
                    "prove.missing_binary",
                    format!(
                        "compiled binary for model target {:?} was not provided",
                        spec.name
                    ),
                )
            })?;
            host.fs
                .read(bin)
                .map_err(|e| Error::from_io("prove.model_binary_read", e))?
        }
    };

    let artifact_digest = hex_encode(&hash("xqua/prove-model-artifact/v1", &[&artifact_bytes]));
    let key_input = canonical_json(&serde_json::json!({
        "target": &spec.name,
        "kind": spec.kind.as_str(),
        "artifact": &artifact_digest,
        "max_states": max_states,
        "max_depth": max_depth,
        "search": search.as_str(),
        "check_deadlock": check_deadlock,
        "sandbox": env.sandbox.as_str(),
        "read_patch": env.read_patch.as_str(),
    }))?;
    let cert_key = hex_encode(&hash("xqua/prove-model-cert/v1", &[&key_input]));

    if !no_cache
        && let Ok(record_bytes) = cas.get_record(&cert_key)
        && let Ok(record) = serde_json::from_slice::<ModelCertificateRecord>(&record_bytes)
        && record.schema == MODEL_CERT_SCHEMA
        && record.v == 1
        && record.kind == "model_cert"
        && record.key == cert_key
    {
        let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
        return Ok(ModelTargetReport {
            target: spec.name.clone(),
            kind: spec.kind.as_str().to_string(),
            search: search.as_str().to_string(),
            status: record.status,
            passed: record.passed,
            replayed: true,
            states_explored: record.states_explored,
            transitions_taken: record.transitions_taken,
            max_depth_reached: record.max_depth_reached,
            max_states_bound: record.max_states_bound,
            max_depth_bound: record.max_depth_bound,
            check_deadlock: record.check_deadlock,
            counterexample: record.counterexample,
            cert_record: Some(cert_key),
            trace_blob: record.trace_blob,
            sandbox: record.sandbox,
            net_enforced: record.net_enforced,
            read_patch_status: record.read_patch_status,
            read_patch_backend: record.read_patch_backend,
            read_patch_blob: record.read_patch_blob,
            impurities: Vec::new(),
            duration_ms,
        });
    }

    let (result, trace_summary) = match spec.kind {
        ProveModelKind::Spec => {
            let doc: ModelSpecDoc = serde_json::from_slice(&artifact_bytes)
                .map_err(|e| spec_invalid(format!("malformed model spec JSON: {e}")))?;
            let mut stepper = SpecStepper::new(doc)?;
            let res = explore_model(&mut stepper, search, max_states, max_depth, check_deadlock)?;
            let summary = HarnessTraceSummary {
                sandbox: "in_process".to_string(),
                net_enforced: true,
                read_patch_status: "off".to_string(),
                read_patch_backend: "in_process".to_string(),
                read_patch_blob: None,
                impurities: Vec::new(),
            };
            (res, summary)
        }
        ProveModelKind::Harness => {
            let bin = binary.expect("checked above");
            let slug = target_slug(&spec.name)?;
            let scratch_dir = home
                .path("build/scratch")
                .join(format!("prove-model-{}-{slug}", env.ws_key));
            host.fs
                .create_dir_all(&scratch_dir)
                .map_err(|e| Error::from_io("prove.scratch", e))?;
            let ro_paths = binary_ro_paths(env, bin);
            let mut stepper = HarnessStepper {
                home,
                host,
                env,
                cas: &cas,
                spec,
                binary: bin,
                argv: harness_argv(spec, bin),
                scratch_dir,
                ro_paths,
                timeout_ms,
                trace_summary: HarnessTraceSummary {
                    sandbox: env.sandbox.as_str().to_string(),
                    net_enforced: false,
                    read_patch_status: env.read_patch.as_str().to_string(),
                    read_patch_backend: "unsupported".to_string(),
                    read_patch_blob: None,
                    impurities: Vec::new(),
                },
            };
            let res = explore_model(&mut stepper, search, max_states, max_depth, check_deadlock)?;
            (res, stepper.trace_summary)
        }
    };

    let (trace_blob, trace_size) = if let Some(ce) = &result.counterexample {
        let ce_bytes = canonical_json(ce)?;
        let blob = cas.put_blob(&ce_bytes)?;
        (Some(blob.as_str().to_string()), ce_bytes.len() as u64)
    } else {
        (None, 0)
    };

    let now_ms = host.clock.wall_ms();
    let record = ModelCertificateRecord {
        schema: MODEL_CERT_SCHEMA.to_string(),
        v: 1,
        kind: "model_cert".to_string(),
        key: cert_key.clone(),
        target: spec.name.clone(),
        target_kind: spec.kind.as_str().to_string(),
        search: search.as_str().to_string(),
        status: result.status,
        passed: result.passed,
        states_explored: result.states_explored,
        transitions_taken: result.transitions_taken,
        max_depth_reached: result.max_depth_reached,
        max_states_bound: max_states,
        max_depth_bound: max_depth,
        check_deadlock,
        counterexample: result.counterexample.clone(),
        trace_blob: trace_blob.clone(),
        sandbox: trace_summary.sandbox.clone(),
        net_enforced: trace_summary.net_enforced,
        read_patch_status: trace_summary.read_patch_status.clone(),
        read_patch_backend: trace_summary.read_patch_backend.clone(),
        read_patch_blob: trace_summary.read_patch_blob.clone(),
        created_at_ms: now_ms,
    };
    let payload = canonical_json(&record)?;
    cas.put_record(&cert_key, &payload)?;
    let rp_blob_hex = trace_summary.read_patch_blob.clone().unwrap_or_default();
    let rp_size = if !rp_blob_hex.is_empty() {
        let key = xqua_cas::BlobKey::parse(&rp_blob_hex)?;
        cas.get_blob(&key).map_or(0, |b| b.len() as u64)
    } else {
        0
    };
    record_model_certificate(
        home,
        host,
        &env.ws_key,
        ModelIndexEntry {
            key: cert_key.clone(),
            trace_blob: trace_blob.clone(),
            trace_size,
            read_patch_blob: rp_blob_hex,
            read_patch_size: rp_size,
            created_at_ms: now_ms,
        },
    )?;

    let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    Ok(ModelTargetReport {
        target: spec.name.clone(),
        kind: spec.kind.as_str().to_string(),
        search: search.as_str().to_string(),
        status: result.status,
        passed: result.passed,
        replayed: false,
        states_explored: result.states_explored,
        transitions_taken: result.transitions_taken,
        max_depth_reached: result.max_depth_reached,
        max_states_bound: max_states,
        max_depth_bound: max_depth,
        check_deadlock,
        counterexample: result.counterexample,
        cert_record: Some(cert_key),
        trace_blob,
        sandbox: trace_summary.sandbox,
        net_enforced: trace_summary.net_enforced,
        read_patch_status: trace_summary.read_patch_status,
        read_patch_backend: trace_summary.read_patch_backend,
        read_patch_blob: trace_summary.read_patch_blob,
        impurities: trace_summary.impurities,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xqua_workspace::ProveModelSearch;

    use super::{
        ModelInvariant, ModelSpecDoc, ModelTransition, SpecStepper, eval_expr, explore_model,
    };
    use crate::model::ModelOutcomeStatus;

    fn counter_spec(max_val: i64, stop_at: Option<i64>) -> ModelSpecDoc {
        let mut transitions = vec![ModelTransition {
            name: "inc".to_string(),
            guard: Some(json!({ "lt": [{ "var": "x" }, { "lit": max_val }] })),
            next: json!({ "obj": { "x": { "add": [{ "var": "x" }, { "lit": 1 }] } } }),
        }];
        if let Some(s) = stop_at {
            transitions[0].guard = Some(json!({ "lt": [{ "var": "x" }, { "lit": s }] }));
        }
        ModelSpecDoc {
            schema: "xqua.model_spec.v1".to_string(),
            name: "counter".to_string(),
            initial_states: vec![json!({ "x": 0 })],
            invariants: vec![ModelInvariant {
                name: "x_nonneg".to_string(),
                expr: json!({ "ge": [{ "var": "x" }, { "lit": 0 }] }),
            }],
            transitions,
            terminal: None,
        }
    }

    #[test]
    fn eval_expr_handles_ops_and_rejects_overflow_or_deep_recursion() {
        let state = json!({ "a": { "b": 10 }, "xs": [1, 2, 3] });
        assert_eq!(
            eval_expr(&json!({ "implies": [{ "eq": [{ "var": "a.b" }, { "lit": 10 }] }, { "in": [{ "lit": 2 }, { "var": "xs" }] }] }), &state, 0).unwrap(),
            json!(true)
        );
        assert_eq!(
            eval_expr(&json!({ "len": { "var": "xs" } }), &state, 0).unwrap(),
            json!(3)
        );
        let overflow = eval_expr(
            &json!({ "add": [{ "lit": i64::MAX }, { "lit": 1 }] }),
            &state,
            0,
        );
        assert_eq!(overflow.unwrap_err().code, "prove.model_spec_invalid");

        let mut deep = json!({ "lit": true });
        for _ in 0..70 {
            deep = json!({ "not": deep });
        }
        assert_eq!(
            eval_expr(&deep, &state, 0).unwrap_err().code,
            "prove.model_spec_invalid"
        );
    }

    #[test]
    fn explore_exhaustive_and_bounded_depth_never_false_deadlocks() {
        // With max_depth = 3 and unbounded transitions (max_val = 10), depth == 3 is unexpanded -> Bounded, not deadlock.
        let mut stepper = SpecStepper::new(counter_spec(10, None)).unwrap();
        let res = explore_model(&mut stepper, ProveModelSearch::Bfs, 100, 3, true).unwrap();
        assert_eq!(res.status, ModelOutcomeStatus::Bounded);
        assert!(res.passed);
        assert_eq!(res.max_depth_reached, 3);

        // With stop_at = 2 and max_depth = 10, state x=2 has depth 2 < 10 and no transitions -> Deadlock!
        let mut dead_stepper = SpecStepper::new(counter_spec(10, Some(2))).unwrap();
        let dead_res =
            explore_model(&mut dead_stepper, ProveModelSearch::Bfs, 100, 10, true).unwrap();
        assert_eq!(dead_res.status, ModelOutcomeStatus::Counterexample);
        assert!(!dead_res.passed);
        let ce = dead_res.counterexample.unwrap();
        assert_eq!(ce.kind, "deadlock");
        assert_eq!(ce.depth, 2);

        // With check_deadlock = false, same model is Exhaustive.
        let mut ok_stepper = SpecStepper::new(counter_spec(10, Some(2))).unwrap();
        let ok_res = explore_model(&mut ok_stepper, ProveModelSearch::Dfs, 100, 10, false).unwrap();
        assert_eq!(ok_res.status, ModelOutcomeStatus::Exhaustive);
        assert!(ok_res.passed);
    }

    #[test]
    fn bfs_finds_shortest_invariant_counterexample() {
        let doc = ModelSpecDoc {
            schema: "xqua.model_spec.v1".to_string(),
            name: "bad".to_string(),
            initial_states: vec![json!({ "x": 0 })],
            invariants: vec![ModelInvariant {
                name: "x_lt_2".to_string(),
                expr: json!({ "lt": [{ "var": "x" }, { "lit": 2 }] }),
            }],
            transitions: vec![
                ModelTransition {
                    name: "step1".to_string(),
                    guard: None,
                    next: json!({ "obj": { "x": { "add": [{ "var": "x" }, { "lit": 1 }] } } }),
                },
                ModelTransition {
                    name: "jump2".to_string(),
                    guard: None,
                    next: json!({ "obj": { "x": { "add": [{ "var": "x" }, { "lit": 2 }] } } }),
                },
            ],
            terminal: None,
        };
        let mut stepper = SpecStepper::new(doc).unwrap();
        let res = explore_model(&mut stepper, ProveModelSearch::Bfs, 100, 10, false).unwrap();
        assert_eq!(res.status, ModelOutcomeStatus::Counterexample);
        let ce = res.counterexample.unwrap();
        assert_eq!(ce.kind, "invariant");
        assert_eq!(ce.invariant.as_deref(), Some("x_lt_2"));
        assert_eq!(ce.depth, 1);
        assert_eq!(ce.trace.len(), 2);
        assert_eq!(ce.trace[1].action, "jump2");
    }
}
