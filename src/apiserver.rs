use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Multipart, Query},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{IntoParams, Modify, OpenApi, ToSchema};

use irulescan::{scan_and_format_results, ScanOptions};

use crate::auth::{self, Auth};
use crate::hostcheck;
use crate::serve;

mod rapidoc_res;
use rapidoc_res::RAPIDOC_HTML;
use rapidoc_res::RAPIDOC_JS;

/// Largest accepted request body
const BODY_LIMIT: usize = 10 * 1024 * 1024;

#[derive(Serialize, Deserialize, ToSchema, Clone)]
pub(crate) struct FindingDetail {
    message: String,
    issue_location: String,
    context: String,
    /// Line where issue_location starts (1-based)
    line: usize,
}

/// A finding that a "# irulescan: ignore" comment suppresses (show_suppressed).
#[derive(Serialize, Deserialize, ToSchema, Clone)]
pub(crate) struct SuppressedFindingDetail {
    message: String,
    issue_location: String,
    context: String,
    /// Line where issue_location starts (1-based)
    line: usize,
    /// "warning" or "dangerous"
    #[serde(rename = "type")]
    severity: String,
    /// Name of the rule the comment names
    rule: String,
    /// Line of the suppression comment (1-based)
    suppression_line: usize,
    /// Reason given in the comment after "--"
    reason: String,
}

#[derive(Deserialize, ToSchema, IntoParams)]
pub(crate) struct ScanParams {
    /// Suppress findings of type "warning"
    #[serde(default)]
    no_warn: Option<bool>,
    /// Exclude entries for iRules with empty results (neither "warning" nor "dangerous" findings present)
    #[serde(default)]
    exclude_empty_findings: Option<bool>,
    /// Suppress "command is unknown" warnings
    #[serde(default)]
    exclude_unknown_commands: Option<bool>,
    /// Suppress warnings about commands named in security advisories
    #[serde(default)]
    exclude_advisories: Option<bool>,
    /// Report findings even where a "# irulescan: ignore" comment suppresses them
    #[serde(default)]
    no_suppressions: Option<bool>,
    /// Add a "suppressed" list with the findings that "# irulescan: ignore" comments suppress
    #[serde(default)]
    show_suppressed: Option<bool>,
}

impl ScanParams {
    /// The scan options; Err when options that contradict each other are combined.
    fn options(&self) -> Result<ScanOptions, Response> {
        let options = ScanOptions {
            no_warn: self.no_warn.unwrap_or(false),
            exclude_empty_findings: self.exclude_empty_findings.unwrap_or(false),
            exclude_unknown_commands: self.exclude_unknown_commands.unwrap_or(false),
            exclude_advisories: self.exclude_advisories.unwrap_or(false),
            no_suppressions: self.no_suppressions.unwrap_or(false),
            show_suppressed: self.show_suppressed.unwrap_or(false),
        };
        if options.no_suppressions && options.show_suppressed {
            let message = "no_suppressions and show_suppressed cannot be combined";
            return Err((StatusCode::BAD_REQUEST, message).into_response());
        }
        Ok(options)
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ScanBodyResponseEntry {
    warning: Vec<FindingDetail>,
    dangerous: Vec<FindingDetail>,
    /// Only with show_suppressed
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed: Option<Vec<SuppressedFindingDetail>>,
}

#[derive(Serialize, Deserialize, ToSchema)]
pub(crate) struct ScanFilesResponseEntry {
    filepath: String,
    warning: Vec<FindingDetail>,
    dangerous: Vec<FindingDetail>,
    /// Only with show_suppressed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suppressed: Option<Vec<SuppressedFindingDetail>>,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
pub(crate) struct IruleFile {
    #[schema(format = Binary, content_media_type = "application/octet-stream")]
    file: String,
}

/// Documents the bearer token in the OpenAPI description, as the server was configured.
struct BearerTokenScheme(String);

impl BearerTokenScheme {
    fn new(auth: Option<&Auth>) -> Self {
        let description = match auth {
            None => "Not required: the server was started without authentication.".to_string(),
            Some(auth) => match auth.oauth() {
                Some(oauth) => format!(
                    "An OAuth 2.1 access token (JWT) issued by {} for {}, or a token configured on the server.",
                    oauth.issuer(),
                    oauth.resource().public_url().as_str()
                ),
                None => "A token configured on the server.".to_string(),
            },
        };
        Self(description)
    }
}

impl Modify for BearerTokenScheme {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let scheme = HttpBuilder::new().scheme(HttpAuthScheme::Bearer).description(Some(self.0.clone())).build();
        openapi
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme("bearer_token", SecurityScheme::Http(scheme));
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        description = "irulescan - security analyzer for iRules",
        title = "irulescan API",
        license(name = "MIT"),
    ),
    paths(
        scan_handler,
        scan_files_handler,
    ),
    components(
        schemas(ScanParams, ScanBodyResponseEntry, ScanFilesResponseEntry, FindingDetail, SuppressedFindingDetail, IruleFile)
    ),
    tags(
        (name = "irulescan", description = "irulescan API - security analyzer for iRules",
        external_docs(description = "irulescan documentation", url = "https://simonkowallik.github.io/irulescan/")),
    ),
)]
struct ApiDoc;

/// Scans one script off the async runtime. The result is None when the script has no findings
/// and empty results are excluded. Err carries the message of a scanner panic.
async fn scan_script(name: String, source: String, options: ScanOptions) -> Result<Option<ScanFilesResponseEntry>, String> {
    let entry = guarded(move || {
        let results = scan_and_format_results(&vec![(name, source)], &options);
        results.as_array().and_then(|entries| entries.first()).cloned()
    })
    .await?;
    entry.map(serde_json::from_value).transpose().map_err(|e| e.to_string())
}

/// Runs blocking work off the async runtime; Err carries the message of a panic.
async fn guarded<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work).await.map_err(|join_error| match join_error.try_into_panic() {
        Ok(payload) => payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "Unknown panic reason".to_string()),
        Err(other) => other.to_string(),
    })
}

#[utoipa::path(
    post,
    path = "/scan",
    tag = "irulescan",
    description = "Scan POST data for iRule security issues.",
    params(
        ScanParams
    ),
    request_body(
        description = "iRule code to scan",
        content = String
    ),
    responses(
        (status = 200, description = "Returns the irulescan result.", body = ScanBodyResponseEntry),
        (status = 400, description = "no_suppressions and show_suppressed were combined.", body = String),
        (status = 401, description = "A bearer token is required and was missing or wrong.", body = String),
        (status = 403, description = "The access token lacks a required scope, or the Host or Origin header is not allowed.", body = String),
        (status = 500, description = "Internal server error during scan.", body = String)
    ),
    security((), ("bearer_token" = [])),
)]
async fn scan_handler(Query(params): Query<ScanParams>, body: String) -> Response {
    let options = match params.options() {
        Ok(options) => options,
        Err(response) => return response,
    };
    match scan_script("request_body".to_string(), body, options).await {
        Ok(entry) => {
            let (warning, dangerous, suppressed) = entry.map(|e| (e.warning, e.dangerous, e.suppressed)).unwrap_or_default();
            let suppressed = suppressed.or_else(|| options.show_suppressed.then(Vec::new));
            Json(ScanBodyResponseEntry { warning, dangerous, suppressed }).into_response()
        }
        Err(reason) => {
            let message = format!("Internal server error during scan: {reason}");
            tracing::error!("{message}");
            (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
        }
    }
}

#[utoipa::path(
    post,
    path = "/scanfiles",
    tag = "irulescan",
    description = "Scan iRule files for security issues.",
    params(
        ScanParams
    ),
    request_body(
        description = "iRule files to scan",
        content = IruleFile,
        content_type = "multipart/form-data",
    ),
    responses(
        (status = 200, description = "Returns the irulescan result for all submitted files.", body = [ScanFilesResponseEntry]),
        (status = 400, description = "The multipart request could not be read, or no_suppressions and show_suppressed were combined.", body = String),
        (status = 401, description = "A bearer token is required and was missing or wrong.", body = String),
        (status = 403, description = "The access token lacks a required scope, or the Host or Origin header is not allowed.", body = String),
        (status = 500, description = "Internal server error during scan of one or more files.", body = String)
    ),
    security((), ("bearer_token" = [])),
)]
async fn scan_files_handler(Query(params): Query<ScanParams>, mut multipart: Multipart) -> Response {
    let options = match params.options() {
        Ok(options) => options,
        Err(response) => return response,
    };
    let mut response_files: Vec<ScanFilesResponseEntry> = Vec::new();

    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(e) => return (e.status(), format!("Invalid multipart request: {}", e.body_text())).into_response(),
        };
        let name = field.file_name().or(field.name()).unwrap_or("unknown_file").to_string();
        let data = match field.bytes().await {
            Ok(data) => data,
            Err(e) => return (e.status(), format!("Invalid multipart request: {}", e.body_text())).into_response(),
        };
        let source = match String::from_utf8(data.to_vec()) {
            Ok(source) => source,
            Err(e) => {
                tracing::warn!("Skipping file '{}': Invalid UTF-8 sequence: {}", name, e);
                continue;
            }
        };
        if source.is_empty() {
            tracing::info!("Skipping empty file '{}'", name);
            if !options.exclude_empty_findings {
                let suppressed = options.show_suppressed.then(Vec::new);
                response_files.push(ScanFilesResponseEntry { filepath: name, warning: vec![], dangerous: vec![], suppressed });
            }
            continue;
        }
        match scan_script(name.clone(), source, options).await {
            Ok(Some(entry)) => response_files.push(entry),
            Ok(None) => {}
            Err(reason) => {
                // the first failure ends the request
                let message = format!("Panic during scan of file '{name}': {reason}");
                tracing::error!("{message}");
                return (StatusCode::INTERNAL_SERVER_ERROR, message).into_response();
            }
        }
    }

    Json(response_files).into_response()
}

/// The API routes behind the Host/Origin check and the optional authentication, plus the
/// documentation and, with OAuth, the protected resource metadata.
pub(crate) fn router(auth: Option<Arc<Auth>>, policy: Arc<hostcheck::Policy>) -> Result<Router, String> {
    let mut openapi = ApiDoc::openapi();
    BearerTokenScheme::new(auth.as_deref()).modify(&mut openapi);
    let openapi = serde_json::to_string(&openapi).map_err(|e| format!("cannot write the OpenAPI description: {e}"))?;
    let metadata = auth.as_ref().and_then(|a| a.oauth()).map(|oauth| oauth.resource().routes()).unwrap_or_default();

    let api = Router::new()
        .route("/scan", post(scan_handler))
        .route("/scan/", post(scan_handler)) // trailing slash variant
        .route("/scanfiles", post(scan_files_handler))
        .route("/scanfiles/", post(scan_files_handler)) // trailing slash variant
        .layer(DefaultBodyLimit::max(BODY_LIMIT));

    // The documentation is static and served from the binary, it stays readable without a token.
    let docs = Router::new()
        .route("/", get(|| async { Html(RAPIDOC_HTML.replace("$specUrl", "/openapi.json")) }))
        .route(
            "/rapidoc.js",
            get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], RAPIDOC_JS) }),
        )
        .route("/openapi.json", get(move || async move { ([(header::CONTENT_TYPE, "application/json")], openapi) }));

    // Host and Origin come first, so that a foreign Host is refused before anything else is
    // answered, the documentation and unknown paths included; the metadata is exempt. Merging
    // keeps the fallback of the router merged in, so the checked router goes second to keep its
    // checked fallback. The trace layer is the outermost. Request headers are not logged, they
    // can carry the token.
    let checked = hostcheck::protect(docs.merge(auth::protect(api, auth)), policy);
    Ok(metadata.merge(checked).layer(TraceLayer::new_for_http()))
}

pub(crate) async fn run_apiserver(
    listen_addr: SocketAddr,
    auth: Option<Arc<Auth>>,
    policy: Arc<hostcheck::Policy>,
) -> Result<(), String> {
    tracing::info!("irulescan OpenAPI listening on http://{}", listen_addr);
    tracing::info!("RapiDoc UI available at /");
    tracing::info!("OpenAPI 3.1 spec available at /openapi.json");
    serve::log_auth(auth.as_deref());
    tracing::info!("{}", policy.describe());
    serve::serve(listen_addr, router(auth, policy)?, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scanner_panic_is_an_error_with_its_message() {
        assert_eq!(guarded(|| -> () { panic!("static message") }).await, Err("static message".to_string()));
        let detail = 42;
        assert_eq!(guarded(move || -> () { panic!("formatted {detail}") }).await, Err("formatted 42".to_string()));
        assert_eq!(guarded(|| 7).await, Ok(7));
    }
}
