//! MCP server (streamable HTTP) exposing the iRule scanner as the tool "scan" and the
//! irulescan Agent Skill, both through the Skills extension and as a plain resource.

use std::net::SocketAddr;
use std::sync::Arc;

use rmcp::{
    ErrorData, Json, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::*,
    schemars::{self, JsonSchema},
    service::RequestContext,
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;

use crate::auth::{self, Auth};
use crate::hostcheck;
use crate::serve;

const SKILL_MD: &str = include_str!("../skills/irulescan/SKILL.md");
const SKILL_URI: &str = "skill://irulescan/SKILL.md";
/// URI of the good-practices resource of irulescan 3.0, still readable but no longer listed.
const LEGACY_GOOD_PRACTICES_URI: &str = "irulescan://good-practices";
const MARKDOWN_MIME_TYPE: &str = "text/markdown";
/// The skill only changes with a new binary, an hour of caching is safe.
const CACHE_TTL_MS: u64 = 3_600_000;

const INSTRUCTIONS: &str = "irulescan checks F5 BIG-IP iRules (Tcl) for security issues. \
Call the `scan` tool with the complete iRule whenever you write, review or change iRule code. \
Read the skill at skill://irulescan/SKILL.md (skills/get or resources/read) for the tool options, \
how to read the findings and how to fix them.";

/// What the caller decides about the MCP server.
#[derive(Debug, Clone)]
pub struct McpServerOptions {
    pub listen: SocketAddr,
    /// Deprecated: adds the skill body as "good_practices" to every scan result.
    pub include_additional_context: bool,
    /// `Host` values (`host` or `host:port`) accepted in addition to the loopback names;
    /// "*" accepts any host.
    pub allowed_hosts: Vec<String>,
    /// Accepted `Origin` values (`scheme://host:port`, `:*` for any port). Empty: a request that
    /// carries an Origin header is rejected. "*" accepts any origin.
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanRequest {
    /// iRule source code to scan.
    pub irule: String,
    /// Suppress findings of type "warning".
    #[serde(default)]
    pub no_warn: bool,
    /// Suppress "command is unknown" warnings.
    #[serde(default)]
    pub exclude_unknown_commands: bool,
    /// Suppress warnings about commands named in F5 security advisories.
    #[serde(default)]
    pub exclude_advisories: bool,
    /// Report findings even where a "# irulescan: ignore" comment suppresses them.
    #[serde(default)]
    pub no_suppressions: bool,
    /// Add a "suppressed" list with the findings that "# irulescan: ignore" comments suppress.
    #[serde(default)]
    pub show_suppressed: bool,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// Kind of problem.
    pub message: String,
    /// The token that triggered the finding.
    pub issue_location: String,
    /// The command containing the finding, newlines removed, cut after 200 characters.
    pub context: String,
    /// Line in the scanned code where issue_location starts (1-based).
    pub line: u64,
}

/// A finding that a "# irulescan: ignore" comment suppresses.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SuppressedFinding {
    /// Kind of problem.
    pub message: String,
    /// The token that triggered the finding.
    pub issue_location: String,
    /// The command containing the finding, newlines removed, cut after 200 characters.
    pub context: String,
    /// Line in the scanned code where issue_location starts (1-based).
    pub line: u64,
    /// "warning" or "dangerous".
    #[serde(rename = "type")]
    pub severity: String,
    /// Name of the rule the comment names.
    pub rule: String,
    /// Line of the suppression comment (1-based).
    pub suppression_line: u64,
    /// Reason given in the comment after "--".
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScanResult {
    /// Unsafe style or code the scanner cannot verify.
    pub warning: Vec<Finding>,
    /// Constructs that are exploitable when the values involved are attacker-controlled.
    pub dangerous: Vec<Finding>,
    /// Findings that "# irulescan: ignore" comments suppress, only with show_suppressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<Vec<SuppressedFinding>>,
    /// Deprecated, only present when the server runs with --include-additional-context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub good_practices: Option<String>,
}

/// Splits SKILL.md into its frontmatter (name, description) and the body after it.
fn parse_skill_md(text: &str) -> Result<(SkillFrontmatter, &str), String> {
    let rest = text
        .strip_prefix("---\n")
        .ok_or("SKILL.md does not start with a frontmatter block")?;
    let (block, body) = rest
        .split_once("\n---\n")
        .ok_or("SKILL.md frontmatter block is not closed")?;
    let (mut name, mut description) = (None, None);
    for line in block.lines() {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| format!("unsupported frontmatter line: {line}"))?;
        let value = value.trim().to_string();
        match key {
            "name" => name = Some(value),
            "description" => description = Some(value),
            _ => return Err(format!("unsupported frontmatter key: {key}")),
        }
    }
    match (name, description) {
        (Some(name), Some(description)) if !name.is_empty() && !description.is_empty() => Ok((
            SkillFrontmatter::new(name, description),
            body.trim_start_matches('\n'),
        )),
        _ => Err("SKILL.md frontmatter needs a name and a description".to_string()),
    }
}

/// Everything derived from SKILL.md, built once and shared by all sessions.
struct EmbeddedSkill {
    skill: Skill,
    body: &'static str,
}

impl EmbeddedSkill {
    fn load() -> Result<Self, String> {
        let (frontmatter, body) = parse_skill_md(SKILL_MD)?;
        let skill = Skill::new(
            SKILL_URI,
            frontmatter,
            SkillResources::Files(vec![SkillResource::from_bytes(
                SKILL_URI,
                SKILL_MD.as_bytes(),
            )]),
        );
        skill.validate().map_err(|e| e.to_string())?;
        Ok(Self { skill, body })
    }
}

fn scan_irule(request: &ScanRequest) -> serde_json::Value {
    let options = irulescan::ScanOptions {
        no_warn: request.no_warn,
        exclude_empty_findings: false,
        exclude_unknown_commands: request.exclude_unknown_commands,
        exclude_advisories: request.exclude_advisories,
        no_suppressions: request.no_suppressions,
        show_suppressed: request.show_suppressed,
    };
    let scripts = vec![("mcpserver-request".to_string(), request.irule.clone())];
    irulescan::scan_and_format_results(&scripts, &options)
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown reason")
}

fn tool_error(message: String) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message)])
}

/// Runs a scan off the async runtime. A panic becomes a tool error; its message can quote the
/// iRule at length, so it goes to the log only.
async fn guarded_scan<F>(scan: F) -> Result<serde_json::Value, CallToolResult>
where
    F: FnOnce() -> serde_json::Value + Send + 'static,
{
    tokio::task::spawn_blocking(scan).await.map_err(|e| {
        let reason = if e.is_panic() { panic_message(e.into_panic().as_ref()).to_string() } else { e.to_string() };
        tracing::error!("scan failed: {reason}");
        tool_error("irulescan could not scan this iRule: internal scanner error".to_string())
    })
}

#[derive(Clone)]
pub struct Irulescan {
    include_additional_context: bool,
    skill: Arc<EmbeddedSkill>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Irulescan {
    fn new(include_additional_context: bool, skill: Arc<EmbeddedSkill>) -> Self {
        Self {
            include_additional_context,
            skill,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        title = "Scan iRule for security issues",
        description = "Scan F5 BIG-IP iRule (Tcl) code for security issues such as double substitution and argument injection. Returns findings of type \"warning\" and \"dangerous\" with message, issue_location, context and line. See skill://irulescan/SKILL.md for how to fix them.",
        annotations(
            title = "Scan iRule for security issues",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn scan(
        &self,
        Parameters(request): Parameters<ScanRequest>,
    ) -> Result<Json<ScanResult>, CallToolResult> {
        if request.no_suppressions && request.show_suppressed {
            return Err(tool_error("no_suppressions and show_suppressed cannot be combined".to_string()));
        }
        let show_suppressed = request.show_suppressed;
        let scan_results = guarded_scan(move || scan_irule(&request)).await?;
        let mut result = match scan_results.as_array().and_then(|results| results.first()) {
            Some(entry) => ScanResult::deserialize(entry)
                .map_err(|e| tool_error(format!("irulescan returned an unexpected result: {e}")))?,
            None => ScanResult {
                warning: vec![],
                dangerous: vec![],
                suppressed: show_suppressed.then(Vec::new),
                good_practices: None,
            },
        };
        if self.include_additional_context {
            result.good_practices = Some(self.skill.body.to_string());
        }
        Ok(Json(result))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Irulescan {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_skills()
                .build(),
        )
        .with_server_info(
            Implementation::new("irulescan", env!("CARGO_PKG_VERSION")).with_title("irulescan"),
        )
        .with_instructions(INSTRUCTIONS)
    }

    async fn list_skills(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListSkillsResult, ErrorData> {
        Ok(
            ListSkillsResult::with_all_items(vec![self.skill.skill.clone()])
                .with_ttl_ms(CACHE_TTL_MS)
                .with_cache_scope(CacheScope::Public),
        )
    }

    async fn get_skill(
        &self,
        request: GetSkillRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetSkillResult, ErrorData> {
        if request.uri != SKILL_URI {
            return Err(ErrorData::invalid_params(
                format!("unknown skill {}", request.uri),
                None,
            ));
        }
        Ok(GetSkillResult::new(self.skill.skill.clone())
            .with_ttl_ms(CACHE_TTL_MS)
            .with_cache_scope(CacheScope::Public))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let skill = &self.skill.skill;
        Ok(ListResourcesResult::with_all_items(vec![
            Resource::new(SKILL_URI, skill.name())
                .with_title("irulescan skill: iRule security scanning and good practices")
                .with_description(skill.frontmatter.description.clone())
                .with_mime_type(MARKDOWN_MIME_TYPE)
                .with_size(SKILL_MD.len() as u64),
        ])
        .with_ttl_ms(CACHE_TTL_MS)
        .with_cache_scope(CacheScope::Public))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        match request.uri.as_str() {
            SKILL_URI | LEGACY_GOOD_PRACTICES_URI => Ok(ReadResourceResult::new(vec![
                ResourceContents::text(SKILL_MD, request.uri).with_mime_type(MARKDOWN_MIME_TYPE),
            ])
            .with_ttl_ms(CACHE_TTL_MS)
            .with_cache_scope(CacheScope::Public)
            .into()),
            _ => Err(ErrorData::resource_not_found(
                format!("unknown resource {}", request.uri),
                None,
            )),
        }
    }
}

/// The MCP endpoint as an axum Router, served at "/" (irulescan 3.0 configs) and "/mcp", behind
/// the optional authentication, and with OAuth the protected resource metadata.
pub fn router(options: &McpServerOptions, auth: Option<Arc<Auth>>) -> std::io::Result<axum::Router> {
    let skill = Arc::new(EmbeddedSkill::load().map_err(std::io::Error::other)?);
    let include_additional_context = options.include_additional_context;

    // Host and Origin validation protect a locally running server against requests a web page
    // makes through the user's browser (DNS rebinding, cross-origin requests).
    let any = |list: &[String]| list.iter().any(|entry| entry == "*");
    let mut config = StreamableHttpServerConfig::default().with_json_response(true);
    config = if any(&options.allowed_hosts) {
        config.disable_allowed_hosts()
    } else {
        let hosts = hostcheck::loopback_hosts().into_iter().map(String::from).chain(options.allowed_hosts.iter().cloned());
        config.with_allowed_hosts(hosts)
    };
    config = if any(&options.allowed_origins) {
        config.disable_allowed_origins()
    } else if options.allowed_origins.is_empty() {
        config.enforce_origin_validation()
    } else {
        config.with_allowed_origins(options.allowed_origins.clone())
    };

    let service = StreamableHttpService::new(
        move || Ok(Irulescan::new(include_additional_context, skill.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    );

    let metadata = auth.as_ref().and_then(|a| a.oauth()).map(|oauth| oauth.resource().routes()).unwrap_or_default();
    let mcp = axum::Router::new().route_service("/", service.clone()).route_service("/mcp", service);

    // Authentication runs before rmcp's Host and Origin check, as in irulescan 3.0. The metadata
    // needs neither. DefaultMakeSpan leaves headers out of the span, they can carry credentials.
    Ok(auth::protect(mcp, auth).merge(metadata).layer(TraceLayer::new_for_http()))
}

pub async fn run_mcpserver(options: McpServerOptions, auth: Option<Arc<Auth>>) -> Result<(), String> {
    if options.include_additional_context {
        tracing::warn!(
            "--include-additional-context is deprecated and will be removed in the next release, \
             clients should read the skill at {SKILL_URI} instead"
        );
    }

    serve::log_auth(auth.as_deref());
    let app = router(&options, auth).map_err(|e| e.to_string())?;
    tracing::info!("irulescan MCP server listening on http://{} (endpoints / and /mcp)", options.listen);
    if !options.allowed_hosts.is_empty() {
        tracing::info!("additional allowed hosts: {}", options.allowed_hosts.join(", "));
    }
    if !options.allowed_origins.is_empty() {
        tracing::info!("allowed origins: {}", options.allowed_origins.join(", "));
    }

    // Open SSE streams of legacy sessions would block a graceful shutdown, so stop at once.
    serve::serve(options.listen, app, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_frontmatter_matches_advertised_skill() {
        let skill = EmbeddedSkill::load().expect("SKILL.md must load");
        assert_eq!(skill.skill.uri, SKILL_URI);
        assert_eq!(skill.skill.name(), "irulescan");
        assert_eq!(skill_name_from_uri(SKILL_URI), Some(skill.skill.name()));

        // the advertised frontmatter is exactly what SKILL.md says
        let block = SKILL_MD
            .strip_prefix("---\n")
            .and_then(|rest| rest.split_once("\n---\n"))
            .map(|(block, _)| block)
            .expect("SKILL.md has a frontmatter block");
        let expected = format!(
            "name: {}\ndescription: {}",
            skill.skill.frontmatter.name, skill.skill.frontmatter.description
        );
        assert_eq!(block, expected);
        assert!(skill.skill.frontmatter.extra.is_empty());

        assert_eq!(skill.skill.validate(), Ok(()));
        let SkillResources::Files(files) = &skill.skill.resources else {
            panic!("the skill lists its files");
        };
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].verify(SKILL_MD.as_bytes()), Ok(()));

        assert!(skill.body.starts_with("# irulescan"));
        assert!(SKILL_MD.ends_with(skill.body));
    }

    #[tokio::test]
    async fn scanner_panic_is_a_tool_error() {
        let error = guarded_scan(|| panic!("secret iRule text")).await.err().expect("a panic is an error");
        assert_eq!(error.is_error, Some(true));
        let shown = serde_json::to_string(&error).unwrap_or_default();
        assert!(shown.contains("internal scanner error"), "{shown}");
        assert!(!shown.contains("secret iRule text"), "{shown}");
        assert!(guarded_scan(|| serde_json::json!([])).await.is_ok());
    }

    #[test]
    fn parse_skill_md_rejects_broken_frontmatter() {
        assert!(parse_skill_md("# no frontmatter\n").is_err());
        assert!(parse_skill_md("---\nname: x\n").is_err());
        assert!(parse_skill_md("---\nname: x\n---\nbody").is_err());
        assert!(parse_skill_md("---\nname: x\ndescription: d\nlicense: MIT\n---\nbody").is_err());
    }
}
