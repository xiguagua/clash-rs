use std::sync::Arc;

use axum::{Json, extract::State, response::IntoResponse};
use serde_json::json;

use crate::app::{api::AppState, process};

/// Neither endpoint may change an embedding host or promise a restart
/// before the main loop can take responsibility for it.
pub(super) fn refuse_process_change(
    state: &AppState,
) -> Option<axum::response::Response> {
    if !state.process.standalone() {
        return Some(
            (
                http::StatusCode::NOT_FOUND,
                Json(json!({"message": "not available when clash-rs is embedded"})),
            )
                .into_response(),
        );
    }
    let ready = state
        .components
        .read()
        .is_ok_and(|components| components.is_ready());
    (!ready).then(super::not_ready)
}

pub async fn handle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if let Some(response) = refuse_process_change(&state) {
        return response;
    }
    let control = &state.process;
    // Held until the restart is scheduled, so that no upgrade starts in
    // between.
    let Some(_executable) = control.try_lock_executable() else {
        return (http::StatusCode::CONFLICT, "an upgrade is in progress")
            .into_response();
    };
    // Everything is stopped before starting it again, so refuse up front what
    // would fail then.
    match process::executable() {
        Ok(exe) if exe.is_file() => {}
        Ok(exe) => {
            return (
                http::StatusCode::INTERNAL_SERVER_ERROR,
                format!("cannot restart: {} not found", exe.display()),
            )
                .into_response();
        }
        Err(e) => {
            return (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response();
        }
    }
    control.schedule_restart();
    Json(json!({"status": "ok"})).into_response()
}
