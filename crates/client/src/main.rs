#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod p2p_mesh;
mod relay_fallback;
mod stun;
mod tun;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use engine::{ClientSnapshot, ConnectAction, EngineManager};
use serde::Deserialize;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tracing::info;

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Parser, Debug)]
#[command(name = "radminnew-client", about = "RadminNew — Virtual LAN Gaming Client")]
struct Args {
    /// Local port for the desktop Web UI
    #[arg(long, default_value_t = 41900)]
    ui_port: u16,

    /// Do not auto-open the UI window on startup
    #[arg(long, default_value_t = false)]
    no_browser: bool,

    /// Run without creating a Wintun virtual adapter (useful for testing without Admin)
    #[arg(long, default_value_t = false)]
    no_tun: bool,
}

#[derive(Deserialize)]
struct CreateReq {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    server_addr: String,
    room_name: String,
    password: String,
    username: String,
}

#[derive(Deserialize)]
struct JoinReq {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    server_addr: String,
    room_code: String,
    password: String,
    username: String,
}

fn default_mode() -> String {
    "p2p_auto".to_string()
}

struct AppCtx {
    engine: Arc<EngineManager>,
    active_ws: AtomicUsize,
    auto_exit_on_close: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "radminnew_client=info".into()),
        )
        .init();

    let args = Args::parse();
    let engine = EngineManager::new(args.no_tun);
    let ctx = Arc::new(AppCtx {
        engine,
        active_ws: AtomicUsize::new(0),
        auto_exit_on_close: !args.no_browser,
    });

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/api/status", get(status_handler))
        .route("/api/create", post(create_handler))
        .route("/api/join", post(join_handler))
        .route("/api/leave", post(leave_handler))
        .route("/api/quit", post(quit_handler))
        .route("/api/ws", get(ws_handler))
        .with_state(ctx);

    let bind_addr = format!("127.0.0.1:{}", args.ui_port);
    let url = format!("http://{bind_addr}");
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(_) => {
            // Another instance is already running on this port -> just focus/open its window
            if !args.no_browser {
                open_app_window(&url);
            }
            return;
        }
    };

    info!("RadminNew Client UI running at {url}");

    if !args.no_browser {
        open_app_window(&url);
    }

    axum::serve(listener, app).await.expect("UI server error");
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn status_handler(State(ctx): State<Arc<AppCtx>>) -> Json<ClientSnapshot> {
    Json(ctx.engine.snapshot().await)
}

async fn create_handler(
    State(ctx): State<Arc<AppCtx>>,
    Json(req): Json<CreateReq>,
) -> Json<ClientSnapshot> {
    ctx.engine
        .connect(ConnectAction::Create {
            mode: req.mode,
            server_addr: req.server_addr,
            room_name: req.room_name,
            password: req.password,
            username: req.username,
        })
        .await;
    Json(ctx.engine.snapshot().await)
}

async fn join_handler(
    State(ctx): State<Arc<AppCtx>>,
    Json(req): Json<JoinReq>,
) -> Json<ClientSnapshot> {
    ctx.engine
        .connect(ConnectAction::Join {
            mode: req.mode,
            server_addr: req.server_addr,
            room_code: req.room_code,
            password: req.password,
            username: req.username,
        })
        .await;
    Json(ctx.engine.snapshot().await)
}

async fn leave_handler(State(ctx): State<Arc<AppCtx>>) -> Json<ClientSnapshot> {
    ctx.engine.disconnect().await;
    Json(ctx.engine.snapshot().await)
}

async fn quit_handler(State(ctx): State<Arc<AppCtx>>) -> &'static str {
    ctx.engine.disconnect().await;
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        std::process::exit(0);
    });
    "ok"
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(ctx): State<Arc<AppCtx>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ui_ws(socket, ctx))
}

async fn handle_ui_ws(mut socket: WebSocket, ctx: Arc<AppCtx>) {
    ctx.active_ws.fetch_add(1, Ordering::SeqCst);
    let mut rx = ctx.engine.subscribe();

    // Send initial snapshot immediately
    let snap = ctx.engine.snapshot().await;
    if let Ok(txt) = serde_json::to_string(&snap) {
        if socket.send(Message::Text(txt)).await.is_err() {
            on_ui_ws_closed(ctx);
            return;
        }
    }

    loop {
        tokio::select! {
            Ok(snap) = rx.recv() => {
                if let Ok(txt) = serde_json::to_string(&snap) {
                    if socket.send(Message::Text(txt)).await.is_err() {
                        break;
                    }
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }

    on_ui_ws_closed(ctx);
}

fn on_ui_ws_closed(ctx: Arc<AppCtx>) {
    let prev = ctx.active_ws.fetch_sub(1, Ordering::SeqCst);
    if prev == 1 && ctx.auto_exit_on_close {
        // User closed the UI window -> wait 2.5s (allows F5 reload), then cleanly disconnect & exit!
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            if ctx.active_ws.load(Ordering::SeqCst) == 0 {
                ctx.engine.disconnect().await;
                std::process::exit(0);
            }
        });
    }
}

fn open_app_window(url: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::path::Path;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let app_arg = format!("--app={url}");
        let size_arg = "--window-size=480,460";

        let browser_paths = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ];

        for path in browser_paths {
            if Path::new(path).exists() {
                if Command::new(path)
                    .creation_flags(CREATE_NO_WINDOW)
                    .args([&app_arg, size_arg])
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
        }

        // Fallback to default browser without flashing CMD
        let _ = Command::new("explorer").arg(url).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}
