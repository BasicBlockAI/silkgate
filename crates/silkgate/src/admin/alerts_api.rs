//! Control-plane test-probe REST handlers for Webhook (`POST /api/alerts/test`) and
//! SMTP Email (`POST /api/alerts/email/test`) notification channels.

use http::{Request, Response, StatusCode};
use hyper::body::Incoming;

use super::api::{
    AdminBody, AdminState, MAX_QUICK_RULE_BYTES, admin_error_json, admin_json, read_bounded_json,
};
use crate::config::SilkGateConfig;
use crate::proxy::alerts::{AlertTestError, AlertTestRequest, EmailTestRequest};

pub(super) async fn handle_post_test_alert(
    state: &AdminState,
    config: &SilkGateConfig,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: AlertTestRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_alert_test_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    match state.alerts.send_test_alert(config, payload).await {
        Ok(report) => {
            let body = serde_json::to_string(&report).unwrap_or_else(|_| String::from("{}"));
            admin_json(StatusCode::OK, &body)
        }
        Err(err) => alert_test_error_response(err),
    }
}

pub(super) async fn handle_post_test_email(
    state: &AdminState,
    config: &SilkGateConfig,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: EmailTestRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_email_test_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    match state.alerts.send_test_email(config, payload).await {
        Ok(report) => {
            let body = serde_json::to_string(&report).unwrap_or_else(|_| String::from("{}"));
            admin_json(StatusCode::OK, &body)
        }
        Err(err) => alert_test_error_response(err),
    }
}

fn alert_test_error_response(err: AlertTestError) -> Response<AdminBody> {
    match err {
        AlertTestError::InProgress => {
            admin_error_json(StatusCode::CONFLICT, "alert_test_in_progress")
        }
        AlertTestError::RateLimited => {
            admin_error_json(StatusCode::TOO_MANY_REQUESTS, "alert_test_rate_limited")
        }
        AlertTestError::InvalidInput(msg) => admin_error_json(StatusCode::BAD_REQUEST, &msg),
        AlertTestError::DeliveryFailed(msg) => admin_error_json(StatusCode::BAD_GATEWAY, &msg),
    }
}
