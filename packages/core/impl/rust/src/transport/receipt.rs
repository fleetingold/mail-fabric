// End-to-end receipt state machine, matching the Node/Go P2 semantics.
//
// A receipt is a signed envelope with topic=receipt (frozen protocol §7). This
// module validates the receipt through the same certificate/SAK chain as any
// other envelope, then applies a monotonic per-message state transition:
//
//   accepted -> delivered -> consumed
//   accepted/delivered -> failed | expired | rejected | revoked
//
// Terminal states never transition again. The same receipt id is idempotent
// (no second update); an illegal/backwards transition is rejected without
// touching the persisted state. A signature/chain failure never updates state.
//
// State lives under `<state-dir>/receipts/<msg_id>.json` and is written with
// tmp-file + fsync + atomic rename.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::json::{format_timestamp, is_uuidv7, parse_timestamp, strict_validate};
use super::outbox::{atomic_write_json, Outbox};
use super::protocol;
use super::trust::{validate_envelope_chain, TrustStore};
use super::{Error, Result};

pub const RECEIPTS_DIR: &str = "receipts";
pub const RECEIPT_STATES: [&str; 7] = [
    "accepted",
    "delivered",
    "consumed",
    "failed",
    "expired",
    "rejected",
    "revoked",
];
const TERMINAL: [&str; 5] = ["consumed", "failed", "expired", "rejected", "revoked"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptHistory {
    pub state: String,
    pub at: String,
    pub receipt_id: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeenReceipt {
    pub key: String,
    pub realm: String,
    pub id: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptState {
    pub v: i64,
    #[serde(rename = "type")]
    pub record_type: String,
    pub msg_id: String,
    pub state: String,
    pub updated_at: String,
    pub history: Vec<ReceiptHistory>,
    pub seen_receipts: Vec<SeenReceipt>,
}

fn receipt_error(message: impl Into<String>, code: &str) -> Error {
    Error::new(code, message.into())
}

fn valid_state(state: &str) -> bool {
    RECEIPT_STATES.contains(&state)
}

fn is_terminal(state: &str) -> bool {
    TERMINAL.contains(&state)
}

fn requires_code(state: &str) -> bool {
    matches!(state, "failed" | "rejected" | "expired" | "revoked")
}

fn legal_transition(from: &str, to: &str) -> bool {
    match from {
        "accepted" => matches!(to, "delivered" | "failed" | "expired" | "rejected" | "revoked"),
        "delivered" => matches!(to, "consumed" | "failed" | "expired" | "revoked"),
        _ => false,
    }
}

fn validate_state(document: &ReceiptState) -> Result<()> {
    if document.v != 0 || document.record_type != "receipt-state" {
        return Err(receipt_error(
            "unsupported receipt state document",
            "E_INTERNAL",
        ));
    }
    if !is_uuidv7(&document.msg_id) {
        return Err(receipt_error(
            "receipt state has an invalid msg_id",
            "E_INTERNAL",
        ));
    }
    if !valid_state(&document.state) {
        return Err(receipt_error(
            "receipt state has an invalid state",
            "E_INTERNAL",
        ));
    }
    if parse_timestamp(&document.updated_at).is_none() {
        return Err(receipt_error(
            "receipt state has an invalid updated_at",
            "E_INTERNAL",
        ));
    }
    Ok(())
}

fn same_address(left: Option<&Value>, right: Option<&Value>) -> bool {
    let field = |value: Option<&Value>, name: &str| {
        value
            .and_then(Value::as_object)
            .and_then(|object| object.get(name))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    field(left, "realm") == field(right, "realm")
        && field(left, "kind") == field(right, "kind")
        && field(left, "id") == field(right, "id")
}

pub struct ReceiptStore {
    dir: PathBuf,
    outbox: Outbox,
}

impl ReceiptStore {
    pub fn new(state_dir: &str) -> Result<Self> {
        if state_dir.is_empty() {
            return Err(receipt_error(
                "receipt state directory is required",
                "E_PROTO",
            ));
        }
        Ok(Self {
            dir: Path::new(state_dir).join(RECEIPTS_DIR),
            outbox: Outbox::new(state_dir)?,
        })
    }

    fn file_for(&self, msg_id: &str) -> Result<PathBuf> {
        if !is_uuidv7(msg_id) {
            return Err(receipt_error("invalid message id", "E_PROTO"));
        }
        Ok(self.dir.join(format!("{msg_id}.json")))
    }

    pub fn get(&self, msg_id: &str) -> Result<Option<ReceiptState>> {
        let file = self.file_for(msg_id)?;
        let data = match fs::read(&file) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(receipt_error(
                    format!("cannot read receipt state: {err}"),
                    "E_INTERNAL",
                ))
            }
        };
        strict_validate(&data).map_err(|err| {
            receipt_error(format!("receipt state is corrupt: {err}"), "E_INTERNAL")
        })?;
        let document: ReceiptState = serde_json::from_slice(&data).map_err(|err| {
            receipt_error(format!("receipt state is corrupt: {err}"), "E_INTERNAL")
        })?;
        validate_state(&document)?;
        Ok(Some(document))
    }

    fn save(&self, mut document: ReceiptState, now: i64) -> Result<ReceiptState> {
        document.updated_at = format_timestamp(now);
        validate_state(&document)?;
        let file = self.file_for(&document.msg_id)?;
        let value = serde_json::to_value(&document).map_err(|err| {
            receipt_error(format!("cannot encode receipt state: {err}"), "E_INTERNAL")
        })?;
        atomic_write_json(&file, &value)?;
        Ok(document)
    }

    pub fn ensure_accepted(&self, msg_id: &str, now: i64) -> Result<ReceiptState> {
        if let Some(existing) = self.get(msg_id)? {
            return Ok(existing);
        }
        let at = format_timestamp(now);
        let document = ReceiptState {
            v: 0,
            record_type: "receipt-state".to_string(),
            msg_id: msg_id.to_string(),
            state: "accepted".to_string(),
            updated_at: at.clone(),
            history: vec![ReceiptHistory {
                state: "accepted".to_string(),
                at,
                receipt_id: None,
                code: None,
            }],
            seen_receipts: Vec::new(),
        };
        self.save(document, now)
    }

    pub fn apply(&self, receipt_raw: &[u8], trust: &TrustStore, now: i64) -> Result<Value> {
        strict_validate(receipt_raw)
            .map_err(|err| receipt_error(format!("receipt is not strict JSON: {err}"), "E_PROTO"))?;
        let receipt: Value = serde_json::from_slice(receipt_raw)
            .map_err(|err| receipt_error(format!("receipt must be an object: {err}"), "E_PROTO"))?;
        if !receipt.is_object() {
            return Err(receipt_error("receipt must be an object", "E_PROTO"));
        }
        let admission = validate_envelope_chain(receipt_raw, trust, now)
            .map_err(|reject| {
                receipt_error(
                    format!("receipt rejected: {} {}", reject.code, reject.message),
                    &reject.code,
                )
            })?;
        if receipt.get("topic").and_then(Value::as_str) != Some("receipt") {
            return Err(receipt_error("receipt topic must be receipt", "E_PROTO"));
        }
        let headers = receipt
            .get("headers")
            .and_then(Value::as_object)
            .ok_or_else(|| receipt_error("receipt headers are required", "E_PROTO"))?;
        let receipt_for = headers
            .get("receipt_for")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !is_uuidv7(receipt_for) {
            return Err(receipt_error("receipt_for must be a UUIDv7", "E_PROTO"));
        }
        if receipt.get("reply_to").and_then(Value::as_str) != Some(receipt_for) {
            return Err(receipt_error(
                "receipt reply_to must equal receipt_for",
                "E_PROTO",
            ));
        }
        let next_state = headers
            .get("receipt_state")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !valid_state(next_state) {
            return Err(receipt_error("receipt_state is invalid", "E_PROTO"));
        }
        let receipt_code: Option<String> = match headers.get("receipt_code") {
            None | Some(Value::Null) => None,
            Some(Value::String(code)) if protocol::error_meta(code).is_some() => {
                Some(code.clone())
            }
            Some(_) => {
                return Err(receipt_error(
                    "receipt_code must be null or a frozen error code",
                    "E_PROTO",
                ))
            }
        };
        if requires_code(next_state) && receipt_code.is_none() {
            return Err(receipt_error(
                "terminal receipt states require receipt_code",
                "E_PROTO",
            ));
        }
        if let Some(wake) = headers.get("wake") {
            if !wake.is_boolean() {
                return Err(receipt_error("headers.wake must be a boolean", "E_PROTO"));
            }
        }
        if receipt.get("expect").and_then(Value::as_str) != Some("none") {
            return Err(receipt_error("a receipt must not request a receipt", "E_PROTO"));
        }

        let original = self
            .outbox
            .get(receipt_for)?
            .ok_or_else(|| receipt_error("no outbox record for receipt_for", "E_POLICY"))?;
        if original.state != "accepted" && original.state != "duplicate" {
            return Err(receipt_error(
                "receipt_for is not an accepted message",
                "E_POLICY",
            ));
        }
        if original.envelope.get("topic").and_then(Value::as_str) == Some("receipt") {
            return Ok(json!({
                "ok": true,
                "ignored": true,
                "reason": "receipt-for-a-receipt is ignored",
                "state": null,
            }));
        }
        if !same_address(receipt.get("to"), original.envelope.get("from")) {
            return Err(receipt_error(
                "receipt.to must be the original envelope.from",
                "E_POLICY",
            ));
        }

        let current = self.ensure_accepted(receipt_for, now)?;
        let dedup_key = format!("{}:{}", admission.origin_realm, admission.msg_id);
        if current.seen_receipts.iter().any(|seen| seen.key == dedup_key) {
            return Ok(json!({
                "ok": true,
                "duplicate": true,
                "state": current.state,
                "previous": current.state,
                "ignored": false,
            }));
        }

        let previous = current.state.clone();
        if is_terminal(&previous) && next_state != previous {
            return Err(receipt_error(
                format!("receipt state {previous} is terminal"),
                "E_POLICY",
            ));
        }
        if next_state != previous && !legal_transition(&previous, next_state) {
            return Err(receipt_error(
                format!("illegal receipt transition {previous} -> {next_state}"),
                "E_POLICY",
            ));
        }

        let at = format_timestamp(now);
        let mut updated = current;
        if next_state != previous {
            updated.state = next_state.to_string();
            updated.history.push(ReceiptHistory {
                state: next_state.to_string(),
                at: at.clone(),
                receipt_id: Some(admission.msg_id.clone()),
                code: receipt_code.clone(),
            });
        }
        updated.seen_receipts.push(SeenReceipt {
            key: dedup_key,
            realm: admission.origin_realm,
            id: admission.msg_id,
            at,
        });
        let saved = self.save(updated, now)?;
        Ok(json!({
            "ok": true,
            "duplicate": false,
            "state": saved.state,
            "previous": previous,
            "changed": next_state != previous,
            "terminal": is_terminal(&saved.state),
            "ignored": false,
        }))
    }
}
