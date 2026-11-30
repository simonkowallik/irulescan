use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde_json::Value;
use walkdir::WalkDir;

use irulescan::sarif::{self, ScannedFile};
use irulescan::{rstcl, scan, scan_and_format_results, select, ScanOptions};

use oauth::OAuthArgs;
use oauth::resource::{PublicUrl, ServerKind};

mod apiserver;
mod auth;
mod hostcheck;
mod mcpserver;
mod oauth;
mod refcheck;
mod serve;

/// A check did not pass: the scan differs from the reference, or --fail-on matched.
const EXIT_CHECK_FAILED: u8 = 1;
/// irulescan could not do what was asked: unreadable input, invalid reference, server failure.
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(name = "irulescan", version, propagate_version = true)]
#[command(author = "Simon Kowallik <github@simonkowallik.com>")]
#[command(about = "irulescan - security analyzer for iRules")]
#[command(
    long_about = "irulescan is a tool to scan iRules for unexpected/unsafe expressions that may have undesirable effects like double substitution.\nhome: https://github.com/simonkowallik/irulescan"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// What a scan reports, shared by check and checkref.
#[derive(Args)]
struct FindingArgs {
    /// Suppress findings of type "warning"
    #[arg(long)]
    no_warn: bool,

    /// Suppress "command is unknown" warnings
    #[arg(long)]
    exclude_unknown_commands: bool,

    /// Suppress warnings about commands named in security advisories
    #[arg(long)]
    exclude_advisories: bool,

    /// Report findings even where a "# irulescan: ignore" comment suppresses them
    #[arg(long, conflicts_with = "show_suppressed")]
    no_suppressions: bool,

    /// Add a "suppressed" list with the findings that "# irulescan: ignore" comments suppress
    /// to every result entry. In SARIF output they are kept in the results, marked as suppressed
    /// (GitHub code scanning shows such results as open alerts)
    #[arg(long)]
    show_suppressed: bool,
}

/// Shared by apiserver and mcpserver.
#[derive(Args)]
struct ServerArgs {
    /// Address and port to listen on (eg. 0.0.0.0:8888)
    #[arg(long, env = "IRULESCAN_LISTEN", default_value = "127.0.0.1:8000", value_name = "ADDR:PORT")]
    listen: SocketAddr,

    /// Require a bearer token: file with one token per line (lines starting with # are ignored).
    /// A single token can be given in the environment variable IRULESCAN_AUTH_TOKEN instead.
    /// Clients send "Authorization: Bearer <token>".
    #[arg(long, env = "IRULESCAN_AUTH_TOKEN_FILE", value_name = "FILE")]
    auth_token_file: Option<PathBuf>,

    /// Host names (optionally host:port) clients may use to reach the server; requests with
    /// another Host header are rejected. "*" accepts any host.
    /// mcpserver: in addition to localhost, 127.0.0.1 and ::1 (also when listening on other addresses).
    /// apiserver: when listening on a loopback address, in addition to localhost, 127.0.0.1 and ::1;
    /// on any other address every host is accepted unless this option is given.
    #[arg(long, env = "IRULESCAN_ALLOWED_HOSTS", value_delimiter = ',', value_name = "HOST,HOST")]
    allowed_hosts: Vec<String>,

    /// Browser origins (eg. https://app.example.com) that may call the server. "*" accepts any origin.
    /// mcpserver: by default a request that carries an Origin header is rejected.
    /// apiserver: the documentation page of the server itself (same origin) is always accepted; by default
    /// other origins are rejected when listening on a loopback address and accepted on any other address.
    #[arg(long, env = "IRULESCAN_ALLOWED_ORIGINS", value_delimiter = ',', value_name = "ORIGIN,ORIGIN")]
    allowed_origins: Vec<String>,

    /// The URL clients use to reach the server (eg. https://irulescan.example.com), without a path.
    /// Its host is added to the allowed hosts. Plain http is accepted for localhost only.
    #[arg(long, env = "IRULESCAN_PUBLIC_URL", value_name = "URL")]
    public_url: Option<PublicUrl>,

    #[command(flatten)]
    oauth: OAuthArgs,
}

/// Static tokens and OAuth of a server; the OAuth keys are loaded here, so logging must be up.
async fn server_auth(server: &ServerArgs, kind: ServerKind) -> Result<Option<std::sync::Arc<auth::Auth>>, String> {
    let static_tokens = auth::BearerAuth::from_config(server.auth_token_file.as_deref())?;
    let oauth = oauth::OAuth::from_args(&server.oauth, server.public_url.as_ref(), kind).await?;
    Ok(auth::Auth::new(static_tokens, oauth))
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    /// any finding
    Warning,
    /// findings of type "dangerous" only
    Dangerous,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    /// irulescan's own JSON result list
    Json,
    /// SARIF 2.1.0, eg. for GitHub code scanning
    Sarif,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan all iRules in a directory (recursively) or the specified file(s) or - for stdin.
    #[command(arg_required_else_help = true, long_about = "Scan all iRules in a directory (recursively) or the specified file(s). Processes iRules with non-case sensitive file extensions: .irule, .irul, .tcl and outputs JSON array of objects (results).")]
    Check {
        #[command(flatten)]
        findings: FindingArgs,

        /// Exclude entries for iRules with empty results (neither "warning" nor "dangerous" findings present)
        #[arg(long)]
        exclude_empty_findings: bool,

        /// Exit with code 1 when the scan has findings of this type (default: findings do not change the exit code)
        #[arg(long, value_enum, value_name = "TYPE")]
        fail_on: Option<FailOn>,

        /// Reference file (eg. from previous scan) to compare scan results to.
        /// Differences are reported and the program will exit with a non-zero exit code.
        #[arg(short, long, value_name = "REFERENCE_FILEPATH")]
        reference: Option<PathBuf>,

        /// Output format. sarif leaves out findings suppressed by comments unless --show-suppressed is given
        #[arg(long, value_enum, default_value = "json", value_name = "FORMAT")]
        format: OutputFormat,

        /// Write the result to this file instead of stdout (nothing is printed then)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// sarif only: path of the scanned directory from the repository root (eg. irules),
        /// prepended to the file paths so that GitHub code scanning finds the files
        #[arg(long, env = "IRULESCAN_SARIF_PATH_PREFIX", value_name = "DIR")]
        sarif_path_prefix: Option<String>,

        /// Name of the iRule read from stdin ("-" as the path). SARIF output uses it as the file
        /// path instead of STDIN, --sarif-path-prefix applies to it. JSON output for stdin has no
        /// file path, it does not change
        #[arg(long, value_name = "NAME")]
        stdin_filename: Option<String>,

        /// File extensions (case insensitive) of the iRules to scan in a directory
        #[arg(long, env = "IRULESCAN_FILE_EXTENSIONS", value_delimiter = ',', default_value = ".irule,.irul,.tcl", value_name = "EXT,EXT")]
        file_extensions: Vec<String>,

        /// Scan iRules in this directory (recursively) or the specified iRule file; several
        /// paths can be given. "-" reads one iRule from stdin
        #[arg(required = true, value_name = "FILEPATH")]
        paths: Vec<PathBuf>,
    },
    /// Scan all iRules in reference file (JSON) and compare to reference.
    #[command(arg_required_else_help = true)]
    Checkref {
        #[command(flatten)]
        findings: FindingArgs,

        /// Input file or - for stdin
        #[arg(required = true, value_name = "REFERENCE-FILEPATH")]
        filepath: PathBuf,
    },

    /// Parse given string or stdin
    #[command(arg_required_else_help = true)]
    Parsestr {
        /// String, - for stdin
        #[arg(required = true)]
        script_str: String,
    },

    /// Run MCP server (streamable HTTP transport)
    Mcpserver {
        #[command(flatten)]
        server: ServerArgs,

        /// Deprecated: include the iRule security good practices in every scan result.
        /// Clients should read the skill resource skill://irulescan/SKILL.md instead.
        #[arg(long, default_value_t = false, hide = true)]
        include_additional_context: bool,
    },
    /// Run HTTP API server (OpenAPI v3)
    Apiserver {
        #[command(flatten)]
        server: ServerArgs,
    },
}

impl FindingArgs {
    fn options(&self, exclude_empty_findings: bool) -> ScanOptions {
        ScanOptions {
            no_warn: self.no_warn,
            exclude_empty_findings,
            exclude_unknown_commands: self.exclude_unknown_commands,
            exclude_advisories: self.exclude_advisories,
            no_suppressions: self.no_suppressions,
            show_suppressed: self.show_suppressed,
        }
    }
}

fn read_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("Couldn't read {}: {}", path.display(), e))
}

fn read_stdin() -> Result<String, String> {
    let mut content = String::new();
    io::stdin().read_to_string(&mut content).map_err(|e| format!("Couldn't read STDIN: {e}"))?;
    Ok(content)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = if path == Path::new("-") { read_stdin()? } else { read_file(path)? };
    serde_json::from_str(&text).map_err(|e| format!("Failed to parse JSON of reference file: {e}"))
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().trim_start_matches("./").to_string()
}

/// The (name, content) pairs to scan: stdin, one file of any extension, or the iRule files
/// of a directory tree in a stable order.
fn collect_scripts(path: &Path, extensions: &[String]) -> Result<Vec<(String, String)>, String> {
    if path == Path::new("-") {
        return Ok(vec![("STDIN".to_string(), read_stdin()?)]);
    }
    if path.is_file() {
        return Ok(vec![(display_path(path), read_file(path)?)]);
    }
    if !path.is_dir() {
        return Err(format!("Invalid filepath: {path:?}, not a file or directory"));
    }
    let mut extensions: Vec<String> =
        extensions.iter().map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty()).collect();
    if extensions.is_empty() {
        extensions = vec![".irule".to_string(), ".irul".to_string(), ".tcl".to_string()];
    }
    let mut scripts = Vec::new();
    for entry in WalkDir::new(path).sort_by_file_name().into_iter().filter_map(|e| e.ok()) {
        let name = entry.path().to_string_lossy().to_lowercase();
        if entry.path().is_file() && extensions.iter().any(|ext| name.ends_with(ext.as_str())) {
            scripts.push((display_path(entry.path()), read_file(entry.path())?));
        }
    }
    Ok(scripts)
}

fn scan_json(scripts: Vec<(String, String)>, options: &ScanOptions) -> Value {
    scan_and_format_results(&scripts, options)
}

/// Prints the result, or writes it to a file that is only created now that the scan worked.
fn emit(text: &str, output: Option<&Path>) -> Result<(), String> {
    use io::Write;
    match output {
        Some(path) => fs::write(path, format!("{text}\n")).map_err(|e| format!("Couldn't write {}: {e}", path.display())),
        // println! would panic on a closed pipe
        None => writeln!(io::stdout(), "{text}").map_err(|e| format!("Couldn't write to stdout: {e}")),
    }
}

/// Does a SARIF scan have findings --fail-on asks for? Suppressed findings never count.
fn sarif_has_findings(files: &[ScannedFile], fail_on: FailOn) -> bool {
    files.iter().flat_map(|file| file.selection.reported.iter()).any(|finding| {
        finding.severity == irulescan::Severity::Dangerous || matches!(fail_on, FailOn::Warning)
    })
}

/// "check --format sarif": the SARIF log, then the --fail-on verdict.
fn check_sarif(
    scripts: &[(String, String)],
    options: &ScanOptions,
    prefix: Option<&str>,
    fail_on: Option<FailOn>,
    output: Option<&Path>,
) -> Result<bool, String> {
    let mut files: Vec<ScannedFile> = scripts
        .iter()
        .map(|(path, script)| ScannedFile::new(path, select(scan(script), options), options.show_suppressed))
        .collect();
    if options.exclude_empty_findings {
        files.retain(|file| sarif::result_count(std::slice::from_ref(file)) > 0);
    }
    for warning in sarif::warnings(&files) {
        eprintln!("{warning}");
    }
    emit(&sarif::to_sarif(&files, prefix).to_string(), output)?;
    Ok(fail_on.is_none_or(|fail_on| !sarif_has_findings(&files, fail_on)))
}

/// Prints "OK" or the differences. True when the scan equals the reference.
fn matches_reference(reference: &Value, scan_results: &Value) -> bool {
    let differences = refcheck::compare(reference, scan_results);
    if differences.is_empty() {
        println!("OK");
        return true;
    }
    println!("Failed reference check!");
    for difference in differences {
        println!("{difference}");
    }
    false
}

/// Does the result (one object for stdin, else a list of them) hold findings --fail-on asks for?
fn has_findings(scan_results: &Value, fail_on: FailOn) -> bool {
    let non_empty = |entry: &Value, key: &str| entry.get(key).and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    let entries: Vec<&Value> = match scan_results {
        Value::Array(entries) => entries.iter().collect(),
        entry => vec![entry],
    };
    entries.iter().any(|entry| {
        non_empty(entry, "dangerous") || (matches!(fail_on, FailOn::Warning) && non_empty(entry, "warning"))
    })
}

fn log_public_url(public_url: Option<&PublicUrl>) {
    if let Some(url) = public_url {
        tracing::info!("public URL: {}", url.as_str());
    }
}

/// `prefix_on_command_line`: --sarif-path-prefix was given as an option, not through the environment.
async fn run(command: Commands, prefix_on_command_line: bool) -> Result<ExitCode, String> {
    let check_failed = ExitCode::from(EXIT_CHECK_FAILED);
    match command {
        Commands::Check {
            findings, exclude_empty_findings, fail_on, reference, format, output, sarif_path_prefix, stdin_filename, file_extensions, paths,
        } => {
            if reference.is_some() && (format == OutputFormat::Sarif || output.is_some()) {
                return Err("--reference compares JSON results, it cannot be combined with --format sarif or --output".to_string());
            }
            // the option with JSON output is a mistake; the environment variable is a setting for
            // SARIF runs and is ignored for any other format
            let sarif_path_prefix = if format == OutputFormat::Sarif {
                sarif_path_prefix
            } else if prefix_on_command_line {
                return Err("--sarif-path-prefix only changes the file paths of SARIF output, add --format sarif".to_string());
            } else {
                None
            };
            let prefix = sarif_path_prefix.as_deref().map(sarif::normalize_prefix).transpose()?.flatten();
            let is_stdin = paths.iter().any(|path| path == Path::new("-"));
            if is_stdin && paths.len() > 1 {
                return Err("\"-\" (stdin) cannot be combined with other paths".to_string());
            }
            let stdin_filename = match stdin_filename {
                Some(_) if !is_stdin => return Err("--stdin-filename names the iRule read from stdin, give \"-\" as the path".to_string()),
                Some(name) if name.is_empty() => return Err("--stdin-filename must not be empty".to_string()),
                name => name.map(|name| display_path(Path::new(&name))),
            };
            let mut scripts = Vec::new();
            for path in &paths {
                scripts.extend(collect_scripts(path, &file_extensions)?);
            }
            if let (Some(name), Some(script)) = (&stdin_filename, scripts.first_mut()) {
                script.0 = name.clone();
            }
            if format == OutputFormat::Sarif {
                // stdin is not a file of the repository, unless it is given a name
                let prefix = if is_stdin && stdin_filename.is_none() { None } else { prefix.as_deref() };
                let passed = check_sarif(&scripts, &findings.options(exclude_empty_findings), prefix, fail_on, output.as_deref())?;
                return Ok(if passed { ExitCode::SUCCESS } else { check_failed });
            }
            let mut scan_results = scan_json(scripts, &findings.options(exclude_empty_findings));

            // for STDIN only output the result object without the filepath
            if is_stdin {
                scan_results = match scan_results.as_array().and_then(|entries| entries.first()) {
                    Some(entry) => entry.clone(),
                    None => serde_json::json!({"warning": [], "dangerous": []}),
                };
                if let Some(entry) = scan_results.as_object_mut() {
                    entry.remove("filepath");
                }
            }

            let mut passed = true;
            match reference {
                Some(reference) => passed = matches_reference(&read_json(&reference)?, &scan_results),
                None => emit(&scan_results.to_string(), output.as_deref())?,
            }
            if let Some(fail_on) = fail_on {
                passed = passed && !has_findings(&scan_results, fail_on);
            }
            Ok(if passed { ExitCode::SUCCESS } else { check_failed })
        }
        Commands::Checkref { findings, filepath } => {
            let reference = read_json(&filepath)?;
            let entries = reference.as_array().ok_or("The reference file must hold a JSON array of scan results")?;
            let mut scripts = Vec::new();
            for entry in entries {
                let path = entry.get("filepath").and_then(Value::as_str).ok_or("A reference entry has no \"filepath\"")?;
                // a file that no longer exists shows up as a difference to the reference
                if Path::new(path).is_file() {
                    scripts.push((path.to_string(), read_file(Path::new(path))?));
                }
            }
            let scan_results = scan_json(scripts, &findings.options(false));
            Ok(if matches_reference(&reference, &scan_results) { ExitCode::SUCCESS } else { check_failed })
        }
        Commands::Parsestr { script_str } => {
            let script_in = if script_str == "-" { read_stdin()? } else { script_str };
            println!("{:?}", rstcl::parse_script(&script_in));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcpserver { server, include_additional_context } => {
            serve::init_logging();
            log_public_url(server.public_url.as_ref());
            // rmcp skips entries it cannot parse, so they are checked here and handed on unchanged
            hostcheck::parse_hosts(&server.allowed_hosts)?;
            hostcheck::parse_origins(&server.allowed_origins)?;
            let auth = server_auth(&server, ServerKind::Mcp).await?;
            let mut allowed_hosts = server.allowed_hosts;
            allowed_hosts.extend(server.public_url.as_ref().map(|url| url.host().to_string()));
            let options = mcpserver::McpServerOptions {
                listen: server.listen,
                include_additional_context,
                allowed_hosts,
                allowed_origins: server.allowed_origins,
            };
            mcpserver::run_mcpserver(options, auth).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Apiserver { server } => {
            serve::init_logging();
            log_public_url(server.public_url.as_ref());
            let policy = hostcheck::Policy::for_apiserver(
                server.listen,
                &server.allowed_hosts,
                &server.allowed_origins,
                server.public_url.as_ref().map(PublicUrl::host),
            )?;
            let auth = server_auth(&server, ServerKind::Api).await?;
            apiserver::run_apiserver(server.listen, auth, std::sync::Arc::new(policy)).await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    let prefix_on_command_line = matches
        .subcommand_matches("check")
        .and_then(|check| check.value_source("sarif_path_prefix"))
        == Some(ValueSource::CommandLine);
    match run(cli.command, prefix_on_command_line).await {
        Ok(code) => code,
        Err(message) => {
            eprintln!("ERROR: {message}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}
