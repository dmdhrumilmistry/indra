//! `/api/soc/*`: the API of the SOC page (`ui/pages/soc.js`).
//!
//! Roles (`users::needed`): Operator, even to read: its answers hold log data.
//! Build on `api_util` (targets, confinement, size caps, errors) and run
//! file or CPU work through `api_util::blocking`.

use crate::deck::api_util::{self, App};
use axum::extract::Request;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::Value;
use std::sync::Arc;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/soc/ping", get(ping))
}

/// `GET /api/soc/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("soc", &req)
}
