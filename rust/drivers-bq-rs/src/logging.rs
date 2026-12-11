//! `GOOGLE_SDK_GO_LOGGING_LEVEL` for the BigQuery API calls (user-configurable logging,
//! kept per ADR-019): `google.golang.org/api/bigquery/v2`'s generated calls log
//! `api request` in `doRequest` (after `http.NewRequest`, before the auth transport fetches
//! a token) and `api response` in `Do` once the body was decoded (2xx other than 304; a
//! 204 has no payload). Headers are those the call set: `User-Agent:
//! google-api-go-client/0.5` (`googleapi.UserAgent`; the transport replaces it later). Go's
//! call also sets `X-Goog-Api-Client`, which the port does not send (ADR-019), so the line
//! does not show it either. The auth library's own lines (token and metadata requests) are
//! written by gcpauth.

use goslog::internallog::{Logger, group_headers, http_request, http_response};
use goslog::slogjson::Attr;

/// `apiName` of the generated package.
const SERVICE_NAME: &str = "bigquery";

/// `googleapi.UserAgent`.
pub const API_USER_AGENT: &str = "google-api-go-client/0.5";

/// The `rpcName` of a call, from its path template.
pub fn rpc_name(template: &str) -> &'static str {
    if template.ends_with("/tables") {
        "bigquery.tables.list"
    } else if template.ends_with("/tables/{+tableId}") {
        "bigquery.tables.get"
    } else {
        "bigquery.datasets.get"
    }
}

/// The `api request` line.
pub fn api_request(log: &Logger, rpc: &str, url: &str) {
    if !log.enabled(goslog::Level::Debug) {
        return;
    }
    let headers = group_headers([("User-Agent", API_USER_AGENT)]);
    log.debug(
        "api request",
        &[
            Attr::str("serviceName", SERVICE_NAME),
            Attr::str("rpcName", rpc),
            Attr {
                key: "request".into(),
                value: http_request("GET", url, &headers, None),
            },
        ],
    );
}

/// The `api response` line.
pub fn api_response(
    log: &Logger,
    rpc: &str,
    status: u16,
    header: &gohttp::http::Header,
    body: Option<&[u8]>,
) {
    if !log.enabled(goslog::Level::Debug) {
        return;
    }
    let headers: Vec<(String, Vec<String>)> = header
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_vec()))
        .collect();
    log.debug(
        "api response",
        &[
            Attr::str("serviceName", SERVICE_NAME),
            Attr::str("rpcName", rpc),
            Attr {
                key: "response".into(),
                value: http_response(status, &headers, body),
            },
        ],
    );
}
