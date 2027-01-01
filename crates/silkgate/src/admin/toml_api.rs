//! Control-plane REST handlers for reading, preflight-validating, and hot-reloading raw `silkgate.toml`
//! documents in the Web Admin Configuration Studio.

use std::sync::Arc;

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};

use super::api::{
    AdminBody, AdminConfigView, AdminState, MAX_ADMIN_PATCH_BYTES, admin_json, build_config_view,
};
use crate::config::TomlValidationSummary;

#[derive(Debug, Deserialize)]
struct RawTomlPayload {
    toml: String,
}

#[derive(Debug, Serialize)]
struct RawTomlReadResponse {
    toml: String,
    backing_path: Option<String>,
}

#[derive(Debug, Serialize)]
struct RawTomlValidateResponse {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<TomlValidationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct RawTomlApplyResponse {
    config: AdminConfigView,
    toml: String,
}

pub(super) fn handle_get_raw_toml(state: &AdminState) -> Response<AdminBody> {
    match state.config.export_redacted_toml() {
        Ok(redacted_toml) => {
            let backing_path = state
                .config
                .backing_path()
                .map(|path| path.display().to_string());
            let response = RawTomlReadResponse {
                toml: redacted_toml,
                backing_path,
            };
            let body = serde_json::to_string(&response).unwrap_or_else(|_| String::from("{}"));
            admin_json(StatusCode::OK, &body)
        }
        Err(err) => {
            let body = serde_json::json!({ "error": err.to_string() }).to_string();
            admin_json(StatusCode::INTERNAL_SERVER_ERROR, &body)
        }
    }
}

pub(super) async fn handle_post_validate_toml(
    state: &AdminState,
    req: Request<Incoming>,
) -> Response<AdminBody> {
    let payload = match read_raw_toml_payload(req).await {
        Ok(payload) => payload,
        Err(err_response) => return err_response,
    };

    let response = match state
        .config
        .validate_raw_toml_with(&payload.toml, |candidate| {
            state
                .tls_listener
                .prepare_update_with_acme(candidate, Some(&state.acme))
                .map(|_| ())
        }) {
        Ok(summary) => RawTomlValidateResponse {
            valid: true,
            summary: Some(summary),
            error: None,
        },
        Err(err) => RawTomlValidateResponse {
            valid: false,
            summary: None,
            error: Some(err.to_string()),
        },
    };
    let body = serde_json::to_string(&response).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

pub(super) async fn handle_put_raw_toml(
    state: &AdminState,
    req: Request<Incoming>,
) -> Response<AdminBody> {
    let payload = match read_raw_toml_payload(req).await {
        Ok(payload) => payload,
        Err(err_response) => return err_response,
    };

    match state.config.apply_raw_toml_and_commit(
        &payload.toml,
        |candidate| {
            state
                .tls_listener
                .prepare_update_with_acme(candidate, Some(&state.acme))
        },
        |updated, prepared_tls| {
            state.tls_listener.commit_update(prepared_tls);
            state.acme.notify_config_changed(updated);
            state.alerts.notify_config_changed(updated);
            state.upstream.notify_config_reloaded();
            state.geoip.reload_if_changed(&updated.geoip);
            state
                .metrics
                .gearbox
                .sync_config(updated.gearbox.enabled, updated.gearbox.sensitivity);
            let site_keys = updated.configured_site_trend_keys();
            state.metrics.reconcile_site_trends(&site_keys);
            state
                .metrics
                .reconcile_alert_signals(&site_keys, &updated.alerts.compiled_rules);
            state.bot_feeds.reconcile_configured_specs_with_cdn(
                &updated.bots,
                updated.server.trust_cloudflare_ips,
            );
        },
    ) {
        Ok(updated) => {
            let feeds_mgr = Arc::clone(&state.bot_feeds);
            if !updated.bots.auto_sync_official_feeds && updated.bots.remote_feeds.is_empty() {
                let _ = feeds_mgr.sync_now().await;
            } else {
                tokio::spawn(async move {
                    let _ = feeds_mgr.sync_now().await;
                });
            }
            let redacted_toml = state.config.export_redacted_toml().unwrap_or_default();
            let response = RawTomlApplyResponse {
                config: build_config_view(&updated, state),
                toml: redacted_toml,
            };
            let body = serde_json::to_string(&response).unwrap_or_else(|_| String::from("{}"));
            admin_json(StatusCode::OK, &body)
        }
        Err(err) => {
            let body = serde_json::json!({ "error": err.to_string() }).to_string();
            admin_json(StatusCode::BAD_REQUEST, &body)
        }
    }
}

async fn read_raw_toml_payload(
    req: Request<Incoming>,
) -> Result<RawTomlPayload, Response<AdminBody>> {
    let limited = Limited::new(req.into_body(), MAX_ADMIN_PATCH_BYTES);
    let Ok(collected_res) =
        tokio::time::timeout(std::time::Duration::from_secs(10), limited.collect()).await
    else {
        return Err(admin_json(
            StatusCode::REQUEST_TIMEOUT,
            r#"{"error":"request_body_timeout"}"#,
        ));
    };
    let Ok(collected) = collected_res else {
        return Err(admin_json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"request_body_too_large"}"#,
        ));
    };
    serde_json::from_slice::<RawTomlPayload>(&collected.to_bytes()).map_err(|_| {
        admin_json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"malformed_toml_payload_json"}"#,
        )
    })
}
