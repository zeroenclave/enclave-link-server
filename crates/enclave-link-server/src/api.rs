//! Requests inside the tunnel.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::cbor::{Value, map};
use crate::codes::device_fp;
use crate::heap::{SlotError, Version};
use crate::state::{AppState, Session, now_ms};
use crate::vault::{ENTRY_LEN, HeaderExtra, ORDER_LEN, Vault, WriteError};
use crate::zelt::handshake;

pub const ERR_BAD_REQUEST: u64 = 1;
pub const ERR_OUT_OF_RANGE: u64 = 2;
pub const ERR_STALE: u64 = 3;
pub const ERR_NOT_ALLOWED: u64 = 4;
pub const ERR_NO_SPACE: u64 = 5;
pub const ERR_INTERNAL: u64 = 6;
pub const ERR_LOCKED: u64 = 7;

pub struct Outcome {
    pub response: Value,
    pub close: bool,
}

fn ok(fields: Value) -> Value {
    map([("now", Value::Uint(now_ms())), ("ok", fields)])
}

fn err(code: u64) -> Value {
    map([("now", Value::Uint(now_ms())), ("err", Value::Uint(code))])
}

fn slot_err(e: SlotError) -> Value {
    match e {
        SlotError::OutOfRange => err(ERR_OUT_OF_RANGE),
        SlotError::Stale(v) => map([
            ("now", Value::Uint(now_ms())),
            ("err", Value::Uint(ERR_STALE)),
            ("v", Value::Bytes(v.to_vec())),
        ]),
        SlotError::NotAllowed => err(ERR_NOT_ALLOWED),
        SlotError::NoSpace => err(ERR_NO_SPACE),
        SlotError::Internal(e) => {
            eprintln!("error: slot I/O: {}", e.kind());
            err(ERR_INTERNAL)
        }
    }
}

fn empty() -> Value {
    Value::Map(BTreeMap::new())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("blocking task")
}

fn valid_name(n: &str) -> bool {
    let c = n.chars().count();
    (1..=64).contains(&c) && !n.chars().any(char::is_control)
}

/// The optional fields of a header write; None if one is malformed.
fn header_extra(req: &Value) -> Option<HeaderExtra> {
    let entry = match req.get("entry") {
        None => None,
        Some(e) => Some(
            e.as_bytes()
                .filter(|b| b.is_empty() || b.len() == ENTRY_LEN)?
                .to_vec(),
        ),
    };
    let access = match req.get("access") {
        None => None,
        Some(a) => Some(a.as_bytes()?.try_into().ok()?),
    };
    Some(HeaderExtra { entry, access })
}

/// Destroys what was in the container, beside the answer: it can take minutes.
fn overwrite(vault: &Arc<Vault>, versions: Vec<Version>) {
    let vault = Arc::clone(vault);
    tokio::task::spawn_blocking(move || {
        if let Err(e) = vault.overwrite(&versions) {
            eprintln!("error: purge of vault {}: {e:?}", vault.id);
        }
    });
}

/// After a restart: goes on with purges that may have been interrupted.
pub fn resume_purges(state: &Arc<AppState>) {
    for id in state.store.purging_vaults().unwrap_or_default() {
        if let Some(vault) = state.vault(id)
            && let Some(versions) = vault.leftover()
        {
            overwrite(&vault, versions);
        }
    }
}

/// Checks a proof of the link key: a MAC over the session's hash.
fn proof_ok(access: &[u8; 32], hash: &[u8; 32], mac: &[u8]) -> bool {
    handshake::same(&handshake::proof(access, hash), mac)
}

/// Decodes and runs one request. Never fails: errors become `err` responses.
pub async fn handle(state: &Arc<AppState>, s: &mut Session, plain: &[u8]) -> Outcome {
    let done = |response| Outcome {
        response,
        close: false,
    };
    let Ok(req) = Value::decode(plain) else {
        return done(err(ERR_BAD_REQUEST));
    };
    let Some(op) = req.get("op").and_then(Value::as_text) else {
        return done(err(ERR_BAD_REQUEST));
    };
    let uint = |k: &str| req.get(k).and_then(Value::as_uint);
    let bytes = |k: &str| req.get(k).and_then(Value::as_bytes);
    let vault = Arc::clone(&s.vault);
    let heap = vault.heap();
    let open = s.open_key();
    if open.is_some() {
        vault.touch();
    }
    let response = match op {
        "info" => ok(map([
            (
                "purge",
                state
                    .store
                    .purge_for(&s.device_id)
                    .unwrap_or_default()
                    .map_or(Value::Null, Value::Bytes),
            ),
            ("init", Value::Bool(vault.entry().is_some())),
            ("open", Value::Bool(open.is_some())),
            (
                "addr",
                Value::Array(state.addresses().into_iter().map(Value::Text).collect()),
            ),
            (
                "pins",
                Value::Array(
                    state
                        .pins()
                        .iter()
                        .map(|p| Value::Bytes(p.to_vec()))
                        .collect(),
                ),
            ),
            ("ver", Value::Text(env!("CARGO_PKG_VERSION").into())),
        ]
        .into_iter()
        .chain(open.iter().flat_map(|_| {
            [
                ("slots", Value::Uint(heap.slots())),
                ("target", Value::Uint(heap.target())),
                ("res", Value::Uint(vault.reserved_slots())),
                ("room", Value::Bool(heap.blocked_stage().is_none())),
            ]
        })))),
        "entry" => ok(map([(
            "entry",
            vault.entry().map_or(Value::Null, Value::Bytes),
        )])),
        "claim" => {
            let key = bytes("key").and_then(|b| <[u8; 32]>::try_from(b).ok());
            match (key, bytes("mac")) {
                (Some(key), Some(mac)) if proof_ok(&key, &s.hash, mac) => {
                    match vault.claim(key, &state.store) {
                        Ok(true) => {
                            s.proven = Some(key);
                            ok(empty())
                        }
                        Ok(false) => err(ERR_NOT_ALLOWED),
                        Err(e) => slot_err(e.into()),
                    }
                }
                (Some(_), Some(_)) => err(ERR_NOT_ALLOWED),
                _ => err(ERR_BAD_REQUEST),
            }
        }
        "prove" => match (bytes("mac"), vault.access()) {
            (Some(mac), Some(key)) if proof_ok(&key, &s.hash, mac) => {
                s.proven = Some(key);
                ok(empty())
            }
            (Some(_), _) => err(ERR_NOT_ALLOWED),
            _ => err(ERR_BAD_REQUEST),
        },
        "close" => {
            return Outcome {
                response: ok(empty()),
                close: true,
            };
        }
        // Link was turned off there; needs no proof, a device can only take itself away
        "leave" => match state.remove_device(&s.device_id, vault.id) {
            Ok(()) => {
                return Outcome {
                    response: ok(empty()),
                    close: true,
                };
            }
            Err(e) => slot_err(e.into()),
        },
        // nothing else before the proof
        _ if open.is_none() => err(ERR_LOCKED),
        "purge" => match (bytes("order"), open) {
            (Some(order), Some(key)) if order.len() == ORDER_LEN => {
                let (v, st, order) = (Arc::clone(&vault), Arc::clone(state), order.to_vec());
                match blocking(move || v.purge(key, &order, &st.store)).await {
                    Ok(versions) => {
                        state.invites.lock().unwrap().remove(&vault.id);
                        overwrite(&vault, versions);
                        ok(empty())
                    }
                    Err(WriteError::Slot(e)) => slot_err(e),
                    Err(WriteError::Locked) => err(ERR_LOCKED),
                }
            }
            _ => err(ERR_BAD_REQUEST),
        },
        "invite" => match req.get("cancel") {
            Some(Value::Bool(true)) => {
                state.invites.lock().unwrap().remove(&vault.id);
                ok(empty())
            }
            None | Some(Value::Bool(false)) => {
                let (token, expires) = state.new_invite(vault.id);
                ok(map([
                    ("tok", Value::Bytes(token.to_vec())),
                    ("exp", Value::Uint(expires)),
                ]))
            }
            _ => err(ERR_BAD_REQUEST),
        },
        "stat" => match (uint("from"), uint("n")) {
            (Some(from), Some(n)) if (1..=4096).contains(&n) => match heap.stat(from, n) {
                Ok(v) => ok(map([(
                    "v",
                    Value::Array(v.into_iter().map(|x| Value::Bytes(x.to_vec())).collect()),
                )])),
                Err(e) => slot_err(e),
            },
            (Some(_), Some(_)) => err(ERR_OUT_OF_RANGE),
            _ => err(ERR_BAD_REQUEST),
        },
        "read" => match uint("slot") {
            Some(slot) => match blocking(move || heap.read(slot)).await {
                Ok((data, v)) => {
                    s.down += data.len() as u64;
                    ok(map([
                        ("v", Value::Bytes(v.to_vec())),
                        ("data", Value::Bytes(data)),
                    ]))
                }
                Err(e) => slot_err(e),
            },
            None => err(ERR_BAD_REQUEST),
        },
        "write" => match (uint("slot"), bytes("exp"), bytes("data")) {
            (Some(slot), Some(exp), Some(data)) if exp.len() == 16 => {
                let (exp, data) = (exp.to_vec(), data.to_vec());
                let len = data.len() as u64;
                let written = if slot < 2 {
                    match (header_extra(&req), open) {
                        (Some(extra), Some(key)) => {
                            let (state, vault) = (Arc::clone(state), Arc::clone(&vault));
                            let access = extra.access;
                            let r = blocking(move || {
                                vault.write_header(slot, &data, &exp, extra, key, &state.store)
                            })
                            .await;
                            if r.is_ok() {
                                s.proven = access.or(s.proven); // the writer stays open
                            }
                            r
                        }
                        _ => return done(err(ERR_BAD_REQUEST)),
                    }
                } else {
                    blocking(move || heap.write(slot, &data, &exp))
                        .await
                        .map_err(WriteError::from)
                };
                match written {
                    Ok(v) => {
                        s.up += len;
                        ok(map([("v", Value::Bytes(v.to_vec()))]))
                    }
                    Err(WriteError::Slot(e)) => slot_err(e),
                    Err(WriteError::Locked) => err(ERR_LOCKED),
                }
            }
            _ => err(ERR_BAD_REQUEST),
        },
        "scrub" => match (uint("slot"), bytes("exp")) {
            (Some(slot), Some(exp)) if exp.len() == 16 => {
                let exp = exp.to_vec();
                match blocking(move || heap.scrub(slot, &exp)).await {
                    Ok(v) => ok(map([("v", Value::Bytes(v.to_vec()))])),
                    Err(e) => slot_err(e),
                }
            }
            _ => err(ERR_BAD_REQUEST),
        },
        "grow" => match uint("slots") {
            Some(t) => {
                let reserved = vault.reserved_slots();
                match blocking(move || heap.grow(t, reserved)).await {
                    Ok(target) => ok(map([("target", Value::Uint(target))])),
                    Err(e) => slot_err(e),
                }
            }
            None => err(ERR_BAD_REQUEST),
        },
        "report" => {
            let used = uint("used");
            let model = req.get("model").and_then(Value::as_text);
            let app = req.get("app").and_then(Value::as_text);
            let name = match req.get("name") {
                Some(Value::Text(n)) if valid_name(n) => Some(n.clone()),
                _ => None,
            };
            match (used, model, app) {
                (Some(used), Some(model), Some(app)) => {
                    let mut st = state.status.lock().unwrap();
                    let e = st.entry(s.device_id).or_default();
                    e.used = Some(used);
                    e.model = Some(model.chars().take(64).collect());
                    e.app = Some(app.chars().take(64).collect());
                    e.name = name;
                    e.last_sync_ms = Some(now_ms());
                    ok(empty())
                }
                _ => err(ERR_BAD_REQUEST),
            }
        }
        "devices" => {
            let list = state.store.devices().unwrap_or_default();
            ok(map([(
                "d",
                Value::Array(
                    list.iter()
                        .filter(|(_, v)| *v == vault.id) // nothing about other vaults
                        .map(|(pk, _)| {
                            map([
                                ("fp", Value::Bytes(device_fp(pk).to_vec())),
                                ("me", Value::Bool(*pk == s.device_id)),
                            ])
                        })
                        .collect(),
                ),
            )]))
        }
        _ => err(ERR_BAD_REQUEST),
    };
    if matches!(&response, Value::Map(m) if m.contains_key("err")) {
        s.errors += 1;
    }
    done(response)
}
