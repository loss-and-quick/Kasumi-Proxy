//! The daemon's loopback HTTP/WS server. The WebSocket carries the typed
//! `Command`/`Response` (one request per frame, correlated by `id`) plus
//! server-initiated `status`/`subApplied` push frames. The upgrade is token-gated
//! because loopback isn't private between apps on Android. Where a `webroot` is
//! set, the React build is served over HTTP with an SPA fallback.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tower_http::services::{ServeDir, ServeFile};
use uuid::Uuid;

use kasumi_backend::Service;
use kasumi_backend::commands::{Command, CommandError, CommandErrorCode, Response as CmdResponse};
use kasumi_backend::fsjson::os::write_json_atomic;
use kasumi_core::contract::{PushFrame, WS_HEARTBEAT_MS, WsInfo};
use kasumi_log::{ks_info, ks_warn};

use crate::targets::WS as AREA;

/// One WS request: an `id` for correlation plus the flattened [`Command`].
#[derive(Deserialize)]
struct WsRequest {
    id: i64,
    #[serde(flatten)]
    command: Command,
}

/// One WS reply, correlated by `id`. `value` carries the typed response on success;
/// `error` carries the coded failure, so a client branches on the code instead of
/// reading the message.
#[derive(Serialize)]
struct WsReply {
    id: i64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<CmdResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<CommandError>,
}

/// A request frame the daemon could not read.
struct Unreadable {
    /// The request's `id`, if it could be read: the client gives a request no
    /// timeout of its own, so that request gets the error as its reply. A frame
    /// with no readable `id` is not a request the client is waiting on.
    id: Option<i64>,
    error: CommandError,
}

impl Unreadable {
    /// The reply this failure owes a waiting client. Nothing to answer when the `id`
    /// itself was unreadable: no request is waiting on it.
    fn reply(self) -> Option<WsReply> {
        let id = self.id?;
        Some(WsReply {
            id,
            ok: false,
            value: None,
            error: Some(self.error),
        })
    }
}

fn read_request(text: &str) -> Result<WsRequest, Unreadable> {
    #[derive(Deserialize)]
    struct Id {
        id: i64,
    }
    serde_json::from_str::<WsRequest>(text).map_err(|e| Unreadable {
        id: serde_json::from_str::<Id>(text).ok().map(|i| i.id),
        error: CommandError {
            code: CommandErrorCode::OutcomeUnknown,
            // Not the serde text as-is: a shape error quotes the offending value, and a
            // request carries subscription URLs, passwords and profile UUIDs. The
            // value is redacted; a command *name* (the unknown-variant case) is schema,
            // not stored data, so a stale page still learns which command this daemon
            // does not have.
            message: format!(
                "the daemon could not read this request: {}",
                kasumi_backend::fsjson::describe_serde_error(&e)
            ),
        },
    })
}

#[derive(Clone)]
struct ServerState {
    service: Arc<Service>,
    token: Arc<String>,
}

/// Bind the server on loopback, write its `{port, token}` to `wsInfo` for the UI to
/// bootstrap from, and serve until the process exits.
pub async fn serve(service: Arc<Service>) -> anyhow::Result<()> {
    let token = Arc::new(Uuid::new_v4().to_string());
    let webroot = service.platform().paths().webroot.clone();
    let ws_info_path = service.platform().paths().ws_info.clone();

    let state = ServerState {
        service,
        token: token.clone(),
    };
    let mut app = Router::new()
        .route("/ping", get(ping))
        .route("/ws", get(ws_handler));
    if let Some(root) = webroot {
        // SPA: unknown routes resolve to index.html for client-side routing.
        let index = root.join("index.html");
        app = app.fallback_service(ServeDir::new(root).fallback(ServeFile::new(index)));
    }
    let app = app.with_state(state);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    write_json_atomic(
        &ws_info_path,
        &WsInfo {
            port,
            token: (*token).clone(),
        },
    )
    .await?;

    axum::serve(listener, app).await?;
    Ok(())
}

async fn ping() -> impl IntoResponse {
    axum::Json(serde_json::json!({ "ok": true }))
}

async fn ws_handler(
    State(state): State<ServerState>,
    Query(params): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    if params.get("token").map(String::as_str) != Some(state.token.as_str()) {
        // A rejected upgrade is the one thing a loopback port cannot hide, and the
        // only reason it happens is another app on the device guessing the URL.
        kasumi_log::ks_warn!(AREA, "rejected a socket with the wrong token");
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    ks_info!(AREA, "a client connected");
    ws.on_upgrade(move |socket| handle_socket(socket, state.service))
}

fn frame<T: Serialize>(value: &T) -> Message {
    Message::Text(serde_json::to_string(value).unwrap_or_default().into())
}

async fn handle_socket(socket: WebSocket, service: Arc<Service>) {
    let (mut sink, mut stream) = socket.split();
    let mut events = service.subscribe();

    // All outgoing frames (replies + pushes) funnel through one channel to a single
    // writer task that owns the sink. This frees the read loop to dispatch each
    // request on its own task instead of blocking on it: a slow probe (real-ping /
    // speed spins up a throwaway core for several seconds) no longer stalls every
    // other command or push, so the UI's concurrent batch tests stream their
    // per-profile results as each resolves instead of draining one at a time.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Message>();

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    // Send the current status immediately so a fresh client renders without waiting
    // for the next push tick.
    if let Some(status) = service.current_status().await {
        let _ = tx.send(frame(&PushFrame::Status { value: status }));
    }

    // The heartbeat tells the client the daemon still answers while a command runs
    // long, so a request needs no timeout of its own.
    let beat_tx = tx.clone();
    let heartbeat = tokio::spawn(async move {
        let beat = frame(&serde_json::json!({ "event": "heartbeat" }));
        let mut tick = tokio::time::interval(Duration::from_millis(WS_HEARTBEAT_MS));
        loop {
            tick.tick().await;
            if beat_tx.send(beat.clone()).is_err() {
                break;
            }
        }
    });

    // Fan server-pushed events into the same outgoing channel.
    let push_tx = tx.clone();
    let pusher = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(push) => {
                    if push_tx.send(frame(&push)).is_err() {
                        break;
                    }
                }
                // A slow client that lagged behind just resyncs on the next push,
                // unless it never takes another one.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                    ks_warn!(AREA, "a client fell behind by {missed} push(es)");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    while let Some(incoming) = stream.next().await {
        match incoming {
            Ok(Message::Text(text)) => {
                let req = match read_request(text.as_str()) {
                    Ok(req) => req,
                    Err(unreadable) => {
                        // A protocol mismatch (a stale page against a newer daemon)
                        // must not become a mystery, nor a request that waits forever.
                        ks_warn!(
                            AREA,
                            "could not read a request ({bytes} bytes)",
                            bytes = text.len()
                        );
                        if let Some(reply) = unreadable.reply() {
                            let _ = tx.send(frame(&reply));
                        }
                        continue;
                    }
                };
                let service = service.clone();
                let reply_tx = tx.clone();
                let name = kasumi_backend::commands::command_name(&req.command);
                tokio::spawn(async move {
                    let reply = match service.dispatch(req.command).await {
                        Ok(value) => WsReply {
                            id: req.id,
                            ok: true,
                            value: Some(value),
                            error: None,
                        },
                        Err(e) => {
                            // The reply carries the message the UI shows, but the log
                            // is where "which command" survives: the client that sent
                            // it may be gone by the time anyone reads this.
                            ks_warn!(AREA, "{name} failed: {}", e.message);
                            WsReply {
                                id: req.id,
                                ok: false,
                                value: None,
                                error: Some(e),
                            }
                        }
                    };
                    let _ = reply_tx.send(frame(&reply));
                });
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => {}
        }
    }

    // Client gone: drop our channel handles so the writer drains and exits, and stop
    // forwarding pushes. In-flight dispatch tasks finish on their own; their replies
    // are dropped once the writer is gone.
    drop(tx);
    pusher.abort();
    heartbeat.abort();
    let _ = writer.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_the_daemon_cannot_read_keeps_its_id() {
        assert!(read_request(r#"{"id":1,"cmd":"status"}"#).is_ok());

        let Err(e) = read_request(r#"{"id":7,"cmd":"noSuchCommand"}"#) else {
            panic!("an unknown command was read");
        };
        assert_eq!(e.id, Some(7));
        assert_eq!(e.error.code, CommandErrorCode::OutcomeUnknown);
        // The tag is the client's own text and cannot be told apart from a token, so it
        // is not repeated; the accepted list identifies which protocol this daemon
        // speaks, which is the diagnosis a stale page needs.
        assert!(!e.error.message.contains("noSuchCommand"));
        assert!(
            e.error.message.contains("could not read this request"),
            "{}",
            e.error.message
        );
        assert!(e.error.message.contains("readState"), "{}", e.error.message);

        // Nothing waits on a frame without an id.
        let id = |text| read_request(text).err().and_then(|e| e.id);
        assert_eq!(id(r#"{"cmd":"status"}"#), None);
        assert_eq!(id("not json"), None);
    }

    #[test]
    fn an_unreadable_request_never_echoes_its_payload() {
        // A request carries a subscription URL, a password, a profile UUID. A shape
        // error quotes the offending value, so the reply must not repeat serde's text.
        let text = r#"{"id":4,"cmd":"fetchSubscription","url":7}"#;
        let Err(e) = read_request(text) else {
            panic!("a wrongly typed request was read");
        };
        assert_eq!(e.id, Some(4));
        assert!(!e.error.message.contains('7'), "{}", e.error.message);
        assert!(
            e.error.message.contains("could not read this request"),
            "{}",
            e.error.message
        );

        let text = r#"{"id":5,"cmd":"mutate","intent":{"kind":"noSuchIntent","url":"https://sub.example/secret"}}"#;
        let Err(e) = read_request(text) else {
            panic!("an unknown intent was read");
        };
        for secret in ["sub.example", "noSuchIntent"] {
            assert!(!e.error.message.contains(secret), "{}", e.error.message);
        }
        assert!(
            e.error.message.contains("upsertProfile"),
            "{}",
            e.error.message
        );
    }

    #[test]
    fn an_unreadable_request_without_an_id_gets_no_reply() {
        let Err(e) = read_request("not json") else {
            panic!("garbage was read as a request");
        };
        assert!(e.reply().is_none());

        // With an id, the waiting client gets the coded failure instead of hanging.
        let Err(e) = read_request(r#"{"id":9,"cmd":"noSuchCommand"}"#) else {
            panic!("an unknown command was read");
        };
        let reply = e.reply().expect("a request with an id owes a reply");
        assert_eq!(reply.id, 9);
        assert!(!reply.ok);
        assert_eq!(
            reply.error.map(|e| e.code),
            Some(CommandErrorCode::OutcomeUnknown)
        );
    }

    #[test]
    fn a_failed_reply_carries_the_code_not_just_the_text() {
        let reply = WsReply {
            id: 3,
            ok: false,
            value: None,
            error: Some(CommandError::state_schema_too_new(
                "app-state.json is newer",
            )),
        };
        // The page branches on `error.code`; the message is only what it shows.
        let wire = serde_json::to_value(&reply).unwrap();
        assert_eq!(wire["ok"], false);
        assert_eq!(wire["error"]["code"], "stateSchemaTooNew");
        assert_eq!(wire["error"]["message"], "app-state.json is newer");
    }
}
