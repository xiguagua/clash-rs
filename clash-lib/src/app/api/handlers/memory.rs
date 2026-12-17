use std::sync::Arc;

use axum::{Json, extract::State, response::IntoResponse};

use serde::Serialize;

use crate::app::{api::AppState, dispatcher::StatisticsManager};

#[derive(Serialize)]
pub struct GetMemoryResponse {
    pub inuse: usize,
    pub oslimit: usize,
}

impl GetMemoryResponse {
    pub fn new(mgr: &StatisticsManager) -> Self {
        Self {
            inuse: mgr.memory_usage(),
            oslimit: usize::try_from(mgr.memory_limit()).unwrap_or(usize::MAX),
        }
    }
}

pub async fn handle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(GetMemoryResponse::new(&state.statistics_manager()))
}
