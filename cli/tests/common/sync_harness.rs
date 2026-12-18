#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tempfile::TempDir;

use super::bin;

#[derive(Clone, Default)]
struct Item {
    rev: u64,
    meta_ct: String,
    secret_ct: String,
    deleted: bool,
}

#[derive(Clone)]
struct Op {
    seq: u64,
    item_id: String,
    item: Item,
    kind: String,
}

#[derive(Default)]
struct State {
    items: BTreeMap<String, Item>,
    ops: Vec<Op>,
    seen: BTreeSet<String>,
    seq: u64,
    bootstrapped: bool,
    backfill: Vec<serde_json::Value>,
    keys: Option<serde_json::Value>,
    completed: bool,
}

pub struct SyncHarness {
    url: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SyncHarness {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let shared = state.clone();
        let stopping = stop.clone();
        let thread = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                match stream {
                    Ok(mut stream) => {
                        let _ = handle(&shared, &mut stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{addr}"),
            state,
            stop,
            thread: Some(thread),
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn attach(&self, home: &TempDir, device_id: &str) {
        let value = serde_json::json!({
            "server": self.url,
            "account_id": "account",
            "device_id": device_id,
            "cursor": 0,
            "pushed": {},
            "pending_deletes": [],
            "bases": {},
            "outbox": {}
        });
        std::fs::write(
            home.path().join("remote.json"),
            serde_json::to_vec_pretty(&value).unwrap(),
        )
        .unwrap();
    }

    pub fn sync(&self, home: &TempDir) {
        let status = bin(home).arg("sync").output().unwrap().status;
        assert!(
            status.success() || status.code() == Some(5),
            "sync failed: {status}"
        );
    }

    pub fn completed_count(&self) -> bool {
        self.state.lock().unwrap().completed
    }

    pub fn backfill_count(&self) -> usize {
        self.state.lock().unwrap().backfill.len()
    }

    pub fn clear_backfill(&self) {
        self.state.lock().unwrap().backfill.clear();
    }

    pub fn backfill_json(&self) -> String {
        serde_json::to_string(&self.state.lock().unwrap().backfill).unwrap()
    }

    pub fn existing_account(&self) {
        self.state.lock().unwrap().bootstrapped = true;
    }

    pub fn item_rev(&self, id: &str) -> u64 {
        self.state
            .lock()
            .unwrap()
            .items
            .get(id)
            .map(|i| i.rev)
            .unwrap_or(0)
    }
}

impl Drop for SyncHarness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn handle(state: &Arc<Mutex<State>>, stream: &mut TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    let expected = loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(head_end) = find(&data, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..head_end]);
            let len = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split(':').nth(1))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break head_end + 4 + len;
        }
    };
    while data.len() < expected {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let head_end = find(&data, b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&data[..head_end]);
    let first = head.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let body = &data[head_end + 4..];
    let (status, json) = route(state, method, path, body);
    let text = serde_json::to_vec(&json)?;
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.write_all(&text)?;
    Ok(())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn route(
    state: &Arc<Mutex<State>>,
    method: &str,
    path: &str,
    body: &[u8],
) -> (&'static str, serde_json::Value) {
    let mut state = state.lock().unwrap();
    let request: serde_json::Value =
        serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
    if method == "POST" && path == "/vault/api/v1/keys/bootstrap" {
        if state.bootstrapped {
            return (
                "409 Conflict",
                serde_json::json!({"error":{"code":"CONFLICT"}}),
            );
        }
        state.bootstrapped = true;
        state.keys = Some(request);
        return ("200 OK", serde_json::json!({"ok":true}));
    }
    if method == "POST" && path == "/vault/api/v1/devices/self-join" {
        let Some(keys) = state.keys.clone() else {
            return (
                "500 Internal Server Error",
                serde_json::json!({"error":{"code":"NO_KEYS"}}),
            );
        };
        return (
            "200 OK",
            serde_json::json!({
                "device_id":"cccccccccccccccccccccccccccccccc",
                "status":"pending",
                "kdf":keys["kdf"],
                "salt":keys["salt"],
                "master_wrap":keys["master_wrap"],
                "meta_wrap":keys["meta_wrap"],
                "key_version":1,
            }),
        );
    }
    if method == "POST" && path.ends_with("/complete") {
        state.completed = true;
        return ("200 OK", serde_json::json!({"status":"active"}));
    }
    if method == "POST" && path == "/vault/api/v1/index/backfill" {
        let request: serde_json::Value = serde_json::from_slice(body).unwrap();
        let items = request["items"].as_array().cloned().unwrap_or_default();
        let count = items.len();
        state.backfill.extend(items);
        return (
            "200 OK",
            serde_json::json!({"results":vec!["applied";count]}),
        );
    }
    if method == "GET" && path.starts_with("/vault/api/v1/sync/snapshot") {
        let items: Vec<serde_json::Value> = state
            .items
            .iter()
            .map(|(id, item)| item_json(id, item))
            .collect();
        return (
            "200 OK",
            serde_json::json!({"items":items,"snapshot_seq":state.seq,"has_more":false}),
        );
    }
    if method == "GET" && path.starts_with("/vault/api/v1/sync?") {
        let since = path
            .split("since=")
            .nth(1)
            .and_then(|v| v.split('&').next())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let ops: Vec<serde_json::Value> = state
            .ops
            .iter()
            .filter(|op| op.seq > since)
            .map(|op| {
                let mut value = item_json(&op.item_id, &op.item);
                value["seq"] = op.seq.into();
                value["kind"] = op.kind.clone().into();
                value
            })
            .collect();
        return (
            "200 OK",
            serde_json::json!({"ops":ops,"next_seq":state.seq,"has_more":false}),
        );
    }
    if method == "POST" && path == "/vault/api/v1/sync/ops" {
        let request: serde_json::Value = serde_json::from_slice(body).unwrap();
        let mut results = Vec::new();
        for op in request["ops"].as_array().unwrap() {
            let op_id = op["op_id"].as_str().unwrap().to_string();
            let id = op["item_id"].as_str().unwrap().to_string();
            if state.seen.contains(&op_id) {
                let rev = state.items.get(&id).map(|i| i.rev).unwrap_or(0);
                results.push(
                    serde_json::json!({"op_id":op_id,"item_id":id,"status":"duplicate","rev":rev}),
                );
                continue;
            }
            let base_rev = op["base_rev"].as_u64().unwrap_or(0);
            let current = state.items.get(&id).cloned().unwrap_or_default();
            if current.rev != base_rev {
                results.push(serde_json::json!({"op_id":op_id,"item_id":id,"status":"conflict","rev":current.rev,"current":item_json(&id,&current)}));
                continue;
            }
            let kind = op["kind"].as_str().unwrap_or("upsert").to_string();
            let rev = current.rev + 1;
            let item = if kind == "delete" {
                Item {
                    rev,
                    deleted: true,
                    ..current
                }
            } else {
                Item {
                    rev,
                    meta_ct: op["meta_ct"].as_str().unwrap().to_string(),
                    secret_ct: op["secret_ct"].as_str().unwrap().to_string(),
                    deleted: false,
                }
            };
            state.seq += 1;
            let seq = state.seq;
            state.items.insert(id.clone(), item.clone());
            state.ops.push(Op {
                seq,
                item_id: id.clone(),
                item: item.clone(),
                kind,
            });
            state.seen.insert(op_id.clone());
            results.push(
                serde_json::json!({"op_id":op_id,"item_id":id,"status":"ok","rev":rev,"seq":seq}),
            );
        }
        return ("200 OK", serde_json::json!({"results":results}));
    }
    (
        "404 Not Found",
        serde_json::json!({"error":{"code":"NOT_FOUND"}}),
    )
}

fn item_json(id: &str, item: &Item) -> serde_json::Value {
    serde_json::json!({
        "item_id": id,
        "rev": item.rev,
        "meta_ct": item.meta_ct,
        "secret_ct": item.secret_ct,
        "deleted": item.deleted,
    })
}
