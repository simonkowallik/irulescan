# Changelog

## Ideas for 3.2.0

Not planned in detail, noted so they are not lost:

- CORS for the MCP endpoint, for MCP clients that run in a browser
- SARIF from the API server and the MCP tool
- more checks for constructs that load on BIG-IP but do not work as written, for example `{*}`, which iRules read as the word `*`

## 3.1.0

### Scanner

- iRules are parsed with Tcl 8.4.6, the Tcl version BIG-IP uses for iRules (was 8.4.20). The iRule expression operators (`contains`, `starts_with`, `ends_with`, `equals`, `matches`, `matches_glob`, `matches_regex`, `and`, `or`, `not`) are implemented as on BIG-IP.
- The parser follows BIG-IP where iRules accept more than Tcl: a word may follow a closing brace or quote directly (`if {$a}{ ... }`), and a command continues on the next line when that line starts with `{` or `else`. iRules are no longer rewritten before they are parsed. **Code after `}{` used to be skipped silently and is scanned now, which can bring new findings for existing iRules.**
- **`line` is the line where `issue_location` starts.** It used to be the line of the enclosing command and was wrong for code in a body that starts on a later line. References from earlier versions can differ in `line`.
- **New finding `code cannot be parsed, cannot scan` (dangerous)** for code with a missing closing brace, quote or bracket. Such code used to be skipped silently. Scanning continues after the broken command, except after an open brace that is never closed: nothing after it is scanned. A run with `--fail-on dangerous` can start to fail for iRules that BIG-IP would refuse as well.
- A blank or comment line between a command and its `{` ends the command, as on BIG-IP: irulescan reports `command is badly formed, cannot scan code` where it used to join the lines. An `if` or `elseif` without a body is badly formed too. The block itself, now a command of its own, is reported as `block without a command, cannot scan code` (dangerous, rule `badly-formed-command`) instead of `command is unknown`.
- BIG-IP configuration files (`bigip.conf`, output of `tmsh list`) are recognised by their content and the iRules of their `ltm rule` and `gtm rule` objects are scanned, with the line numbers of the file. Other objects are skipped.
- Findings can be suppressed with a comment `# irulescan: ignore <rule>[, <rule>...] [-- <reason>]` before a command. Every finding belongs to a named rule for that. `unparsable-code` and `badly-formed-command` cannot be suppressed.
- New warning `regular expression does not compile: <reason>` (rule `invalid-regex`) for literal patterns of `regexp`, `regsub`, `lsearch -regexp`, `switch -regexp` and `matches_regex` that do not compile, with the reason Tcl gives, for example `invalid repetition count(s)` for a count above 255 or `parentheses () not balanced`. On BIG-IP the commands raise an error at runtime and `matches_regex` never matches. Patterns whose parsing would take too long (deeply nested groups with quantifiers) are not checked.
- New warning `iRule is larger than 65519 characters, BIG-IP cannot store it`.
- `switch` with patterns and bodies as separate words (`switch -- $x a {..} b {..}`) is still reported as `dangerous switch body`, but no longer as `command is badly formed, cannot scan code`: its bodies are scanned, so findings in them are reported as well.
- `token contains character(s) outside the standard ascii printable/whitespace set` is reported for comments too, one finding per comment line: BIG-IP refuses an iRule with a non-ASCII character anywhere.
- The lists of known commands and events were extended with what BIG-IP 21.1 exposes (`JSON::*`, `SSE::field`, `HTTPLOG::*`, `JSON_REQUEST`, `SSE_RESPONSE`, ...). Nothing was removed.
- New warning `command is named in security advisory <K article> (<CVE>), exposure depends on BIG-IP version and configuration` for `PSC::ip_address`, `MR::message route`, `GENERICMESSAGE::route`, `DNS::scrape` and `PEM::subscriber` (K000163939, K000163940, K000163941, K000163945, K000163946).
- New warning `math function is not available in iRules`: iRules only provide `abs`, `double`, `int`, `rand`, `round`, `srand` and `wide`.
- An expression that cannot be parsed (for example because it uses `in`, `ni` or `**`, which iRules do not have) and a truncated command are reported as findings. They used to end the scan with a panic, as did a NUL byte and a non-ASCII character at the 200th byte of a context.

### Command line

- `check --format sarif` writes SARIF 2.1.0, for GitHub code scanning and other viewers. Findings that a suppression comment hides are left out, as in JSON, because GitHub shows results marked as suppressed as open alerts; `--show-suppressed` keeps them, marked with `suppressions`. SARIF has one result per file, rule, line and command: the findings of `expr 1 + 1` (one per token) are one result, with the level of the most severe finding and its locations in the message, so GitHub code scanning shows one alert instead of three. JSON output, the API server and the MCP tool are unchanged, as are `--fail-on` and the exit codes. `--output` writes the result to a file, `--sarif-path-prefix` sets the path of the scanned directory in the repository; without `--format sarif` the option is an error that says so, while the environment variable `IRULESCAN_SARIF_PATH_PREFIX` is ignored for JSON output.
- `check --stdin-filename NAME` names an iRule read from stdin in SARIF output (instead of `STDIN`).
- `--no-suppressions` and `--show-suppressed` for `check` and `checkref`.
- `--exclude-unknown-commands` and `--exclude-advisories` for `check` and `checkref`.
- `check --fail-on warning|dangerous` exits with code 1 when there are findings of that type.
- `check` accepts several files and directories, and `--file-extensions` next to `IRULESCAN_FILE_EXTENSIONS`. Files of a directory are listed in a stable order (sorted by name).
- Exit code 2 with a message for errors such as an unreadable file or an invalid reference file (was a panic or exit code 1).
- Reference comparison (`--reference`, `checkref`) is our own code now. The previous implementation could miss a duplicated entry. The report lists a changed finding as one line for the reference and one for the scan.
- An invalid `IRULESCAN_LISTEN` is an error. `--listen` takes precedence over the environment variable, as before.

### API server and MCP server

- OAuth 2.1: both servers accept JWT access tokens of an identity provider (`--oauth-issuer` with `--public-url`; audience, scopes and key source are options), publish protected resource metadata (RFC 9728) and answer with the challenges MCP clients use to find the provider. Keys are fetched from the provider and follow its key rotation, or come from a file.
- Optional static bearer token authentication (`IRULESCAN_AUTH_TOKEN`, `--auth-token-file`), also next to OAuth.
- `Host` and `Origin` checks. MCP server: only `localhost`, `127.0.0.1` and `::1` are accepted as `Host` unless `--allowed-hosts` / `IRULESCAN_ALLOWED_HOSTS` lists more, and a request with an `Origin` header is rejected unless `--allowed-origins` / `IRULESCAN_ALLOWED_ORIGINS` allows it. API server: the same when it listens on a loopback address (its own documentation page always works); on any other address only when the options are given. An entry that cannot be read is an error at start.
- `show_suppressed` and `no_suppressions`, `exclude_unknown_commands` and `exclude_advisories` as query parameters of the API server and as arguments of the MCP tool.

### API server

- The documentation page no longer loads a script from unpkg.com, everything is served from the binary.
- A malformed multipart request is answered with 400, request headers are not logged, SIGTERM stops the server.
- With authentication, an unknown path is answered with 404 instead of 401.

### MCP server

- Built on the released Rust SDK (rmcp 3.12): MCP protocol versions up to 2026-07-28, endpoint `/mcp` next to `/`.
- The `scan` tool has an output schema and structured content. The result no longer contains `filepath`.
- The Agent Skill `irulescan` (`skills/irulescan/SKILL.md`) is served through the MCP Skills extension and as resource `skill://irulescan/SKILL.md`. It replaces the good practices text that the `:mcpserver` image added to every scan result; `--include-additional-context` still does that but is deprecated.

### Container images and releases

- The images run as the unprivileged user `irulescan` (uid 1000) instead of root. See the README for how to change the user.
- New image flavor `dev` with a shell (bash), a package manager and `tclsh`, the patched Tcl 8.4.6 interpreter.
- Images are also tagged with the version: `3.1.0`, `3.1.0-apiserver`, `3.1.0-mcpserver`, `3.1.0-dev`.
- Statically linked binaries for x86_64 and aarch64 are attached to the release, and a binary for macOS on Apple Silicon (`irulescan-<version>-macos-arm64`, `make macos-binary`). The macOS binary is built reproducibly: the same source and the same Xcode command line tools give the same binary in any directory (`make macos-verify`).
- Tcl is linked into the binary, the images no longer contain a Tcl package.

### Build

- Builds with stable Rust (pinned in `rust-toolchain.toml`), without bindgen and libclang. `files/build-libtcl.sh` and `cargo build` are all that is needed to build from source.
- The container images of melange, apko, cosign and wolfi-base are pinned by digest (`files/tool-images.mk`). `make update-tool-images` pins newer ones after their Chainguard signatures verify.
- Every package of the melange build environments is pinned to its version (Rust, gcc, binutils, glibc, ...; `make update-build-packages` resolves and writes them), so the Linux release binaries are built with the Rust of `rust-toolchain.toml`. The packages of the images are pinned the same way (glibc, libgcc, and for `dev` bash, busybox, apk-tools, ...): a rebuild of a version installs the same packages. `make linux-verify` builds the packages twice and checks that they are identical.
- `Cargo.lock` lists 180 packages instead of 223. TLS and signature checks for OAuth use `ring` and `rustls`.
