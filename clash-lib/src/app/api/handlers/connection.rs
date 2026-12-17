use std::sync::{Arc, RwLock};

use axum::{
    Json, Router,
    extract::{Path, State},
    response::IntoResponse,
    routing::{delete, get},
};

use crate::{
    RuntimeComponents,
    app::{api::AppState, dispatcher::StatisticsManager},
};

#[derive(Clone)]
struct ConnectionState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl ConnectionState {
    fn statistics_manager(&self) -> Arc<StatisticsManager> {
        self.components.read().unwrap().statistics_manager.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_connections).delete(close_all_connection))
        .route("/{id}", delete(close_connection))
        .with_state(ConnectionState { components })
}

async fn get_connections(State(state): State<ConnectionState>) -> impl IntoResponse {
    Json(state.statistics_manager().snapshot())
}

async fn close_connection(
    State(state): State<ConnectionState>,
    Path(id): Path<uuid::Uuid>,
) -> impl IntoResponse {
    let mgr = state.statistics_manager();
    mgr.close(id);
    format!("connection {id} closed").into_response()
}

async fn close_all_connection(
    State(state): State<ConnectionState>,
) -> impl IntoResponse {
    let mgr = state.statistics_manager();
    mgr.close_all();
    "all connections closed".into_response()
}
