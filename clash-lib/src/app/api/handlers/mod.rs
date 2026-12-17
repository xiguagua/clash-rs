pub mod cache;
pub mod config;
pub mod connection;
pub mod dns;
pub mod flows;
pub mod group;
pub mod hello;
pub mod memory;
pub mod provider;
pub mod proxy;
pub mod restart;
pub mod rule;
pub mod upgrade;
pub mod user_stats;
pub mod utils;
pub mod version;

fn not_ready() -> axum::response::Response {
    use axum::response::IntoResponse;

    (
        http::StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({"message": "core is not ready"})),
    )
        .into_response()
}
