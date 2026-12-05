<p align="center">
<a href="https://github.com/simonkowallik/irulescan">
    <img src="https://github.com/simonkowallik/hosted_content/raw/main/images/irulescan.png" alt="irulescan">
</a>
<br/>
    <em>security analyzer for iRules</em>
</p>

---

<p align="center">
<a href="https://github.com/simonkowallik/irulescan/actions/workflows/test.yaml">
    <img src="https://img.shields.io/github/actions/workflow/status/simonkowallik/irulescan/test.yaml" alt="tests">
</a>
<a href="https://hub.docker.com/r/simonkowallik/irulescan">
    <img src="https://img.shields.io/docker/image-size/simonkowallik/irulescan/latest" alt="container image size">
</a>
<a href="https://github.com/simonkowallik/irulescan/releases">
    <img src="https://img.shields.io/github/v/release/simonkowallik/irulescan" alt="releases">
</a>
</p>

`irulescan` is a tool to scan iRules for unexpected/unsafe expressions that may have undesirable effects like double substitution and additional issues.

`irulescan` would not exist without [tclscan](https://github.com/aidanhs/tclscan).

It is available as a docker/container image as well as a Github Action [`irulescan-action`](https://github.com/marketplace/actions/irules-security-scan).

## Usage

It is easiest to use irulescan as a container to scan your iRules, available via [docker hub](https://hub.docker.com/r/simonkowallik/irulescan) as well as [ghcr.io](https://github.com/simonkowallik/irulescan/pkgs/container/irulescan).

| Image tag | Content |
|---|---|
| `latest`, `<version>` | irulescan, scans `/scandir` by default |
| `apiserver`, `<version>-apiserver` | starts the [API server](#api-server) on port 8000 |
| `mcpserver`, `<version>-mcpserver` | starts the [MCP server](#mcp-server) on port 8000 |
| `dev`, `<version>-dev` | irulescan with a shell (bash), a package manager and `tclsh`, see [The dev image](#the-dev-image) |

Version tags such as `3.1.0` or `3.1.0-apiserver` exist from version 3.1.0 on. The containers run as an unprivileged user, see [Container user](#container-user).

The container will recursively scan files in the `/scandir` directory within the container and return results in JSON format.
Only files with the (case insensitive) file extensions `.tcl`, `.irul` and `.irule` will be scanned unless overwritten by environment variable `IRULESCAN_FILE_EXTENSIONS`.

### Command line

Scanning all iRules in a directory recursively (`$PWD/tests/basic`):

```shell
docker run --rm -v "$PWD/tests/basic:/scandir" simonkowallik/irulescan
```

The result is a JSON array with one entry per iRule file. The entries for `dangerous.tcl` and `ok.tcl` (formatted for readability):

```json
[
  {
    "filepath": "dangerous.tcl",
    "warning": [
      {
        "message": "unsafe expression, use braces `{ .. }`",
        "issue_location": "1",
        "context": "expr 1 + $one",
        "line": 2
      },
      {
        "message": "unsafe expression, use braces `{ .. }`",
        "issue_location": "+",
        "context": "expr 1 + $one",
        "line": 2
      }
    ],
    "dangerous": [
      {
        "message": "dangerous unsafe expression, use braces `{ .. }`",
        "issue_location": "$one",
        "context": "expr 1 + $one",
        "line": 2
      }
    ]
  },
  {
    "filepath": "ok.tcl",
    "warning": [],
    "dangerous": []
  }
]
```

If you plan to use irulescan frequently, consider adding a shell function to wrap the container execution and add it in your shell, eg. in your `.bashrc` or similar.

```shell
irulescan(){
  docker run --rm -i --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" simonkowallik/irulescan:latest "${@:--help}";
}
# invoke ephemeral (--rm) container interactively (-i)
# run it as yourself (--user), so it can read the files you can read
# bind mount (-v) PWD to the same path and use it as workdir (-w)
# pass any parameters, if none/empty, pass "help" ("${@:--help}")
```

> [!NOTE]
> For brevity and readability the below examples use `jq` and `yq` to format the json output.

```bash
irulescan check tests/basic/warning.tcl | yq -pjson -oyaml
```

```yaml
- filepath: tests/basic/warning.tcl
  warning:
    - message: unsafe expression, use braces `{ .. }`
      issue_location: "1"
      context: expr 1 + 1
      line: 1
    - message: unsafe expression, use braces `{ .. }`
      issue_location: +
      context: expr 1 + 1
      line: 1
    - message: unsafe expression, use braces `{ .. }`
      issue_location: "1"
      context: expr 1 + 1
      line: 1
  dangerous: []
```

>[!NOTE]
> Please note the differences in `"filepath"` between the two invocation methods.
> This is important to consider when comparing a new scan to existing results.
> `cd tests/basic; irulescan check . | jq` would have provided the same results as the docker command from the first example.

When specifying a file explicitly, irulescan will try to scan the file regardless of the file extension.

```bash
irulescan check --no-warn tests/basic/dangerous.tcl
```

```json
[{"filepath":"tests/basic/dangerous.tcl","warning":[],"dangerous":[{"message":"dangerous unsafe expression, use braces `{ .. }`","issue_location":"$one","context":"expr 1 + $one","line":2}]}]
```

Options of `irulescan check`:

| Option | Effect |
|---|---|
| `--no-warn` | suppress findings of type `warning` |
| `--exclude-empty-findings` | leave out iRules without findings |
| `--exclude-unknown-commands` | suppress `command is unknown` warnings |
| `--exclude-advisories` | suppress warnings about commands named in F5 security advisories |
| `--no-suppressions` | report findings even where a comment suppresses them, see [Suppressing findings](#suppressing-findings) |
| `--show-suppressed` | add a `suppressed` list with the findings that comments suppress; in SARIF output keep them in the results, marked as suppressed |
| `--fail-on warning\|dangerous` | exit with code 1 when there are findings of that type, see [CLI exit codes](#cli-exit-codes) |
| `--format json\|sarif` | output format, `json` by default; `sarif` for [GitHub code scanning](#github-code-scanning-sarif) |
| `-o`, `--output FILE` | write the result to a file instead of printing it |
| `--sarif-path-prefix DIR` | with `--format sarif`: path of the scanned directory from the repository root (an error with JSON output, which it would not change; the environment variable is ignored there) |
| `--stdin-filename NAME` | with `-` (stdin) as the path: the file name of the iRule in SARIF output instead of `STDIN`; the JSON result does not change |
| `--file-extensions .a,.b` | file extensions to scan in a directory (same as `IRULESCAN_FILE_EXTENSIONS`) |

```bash
irulescan --help
```

```bash
irulescan is a tool to scan iRules for unexpected/unsafe expressions that may have undesirable effects like double substitution.
home: https://github.com/simonkowallik/irulescan

Usage: irulescan <COMMAND>

Commands:
  check      Scan all iRules in a directory (recursively) or the specified file(s) or - for stdin
  checkref   Scan all iRules in reference file (JSON) and compare to reference
  parsestr   Parse given string or stdin
  mcpserver  Run MCP server (streamable HTTP transport)
  apiserver  Run HTTP API server (OpenAPI v3)
  help       Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

### What irulescan reports

irulescan parses iRules the way BIG-IP does, including the iRule expression operators (`contains`, `starts_with`, `equals`, `matches_regex`, `and`, `or`, `not`, ...) and two things the iRule parser accepts beyond Tcl. A word may follow a closing brace or quote directly (`if {$a}{ ... }`), and a command continues on the next line when that line starts with `{` or `else`:

```tcl
if { [HTTP::uri] starts_with "/a" }
{
    pool a
}
else
{
    pool b
}
```

Findings are of type `dangerous` or `warning`:

- unbraced expressions and code blocks (`expr`, `if`, `while`, `eval`, `catch`, `after`, `switch` bodies, ...) that permit double substitution
- missing options terminator `--` (`switch`, `regexp`, `regsub`, `unset`, `class`, `table`) that permits argument injection
- unsafe, deprecated and unsupported commands, unknown commands and events
- math functions that iRules do not provide (iRules only have `abs`, `double`, `int`, `rand`, `round`, `srand`, `wide`) and expressions that cannot be parsed, for example because they use an operator iRules do not have (`in`, `ni`, `**`)
- code that cannot be parsed, for example because a closing brace or quote is missing. Such code is not scanned, so this is a `dangerous` finding. Scanning continues after the broken command, but not after an open brace that is never closed: nothing after it is scanned
- literal regular expressions that BIG-IP cannot compile (`regexp`, `regsub`, `lsearch -regexp` and `switch -regexp` raise an error, `matches_regex` never matches), with the reason, for example a repetition count above 255, and iRules larger than BIG-IP stores
- commands that an F5 security advisory names as the vulnerable component
- characters outside the printable ASCII set, in code and in comments (BIG-IP refuses an iRule with such a character anywhere). A comment gets one finding per line, `issue_location` is the line

Each finding has a `message`, the `issue_location` (the token that triggered it), the `context` (the command that contains it, on one line and cut after 200 characters) and the `line` where `issue_location` starts.

The commands and events irulescan knows were collected from a BIG-IP system and from F5 documentation. They are not tied to BIG-IP versions: a command irulescan does not know is reported as `command is unknown`, which can be suppressed with `--exclude-unknown-commands`.

#### Rules

Every finding belongs to a rule. The rule names are used in [suppression comments](#suppressing-findings) and in [SARIF output](#github-code-scanning-sarif); the JSON result carries the message.

| Rule | Message |
|---|---|
| `unsafe-expression` | `` dangerous unsafe expression, use braces `{ .. }` ``, `` unsafe expression, use braces `{ .. }` `` |
| `unsafe-code-block` | `` dangerous unsafe code block, use braces `{ .. }` ``, `` unsafe code block, use braces `{ .. }` `` |
| `unsafe-switch-body` | `` dangerous switch body, use braces `{ .. }` ``, `` dangerous unsafe switch body, use braces `{ .. }` `` |
| `literal-expected` | `` literal expected, found `$` `` and similar |
| `missing-options-terminator` | `` missing options terminator `--` permits argument injection `` |
| `unsafe-command` | `command is unsafe` |
| `deprecated-command` | `command is deprecated` |
| `unsupported-command` | `command is unsupported` |
| `unknown-command` | `command is unknown` |
| `unknown-event` | `event unknown` |
| `badly-formed-command` | `command is badly formed, cannot scan code`, `block without a command, cannot scan code` |
| `non-literal-command` | `non-literal command, cannot scan` |
| `non-ascii-characters` | `token contains character(s) outside the standard ascii printable/whitespace set` |
| `unknown-math-function` | `math function is not available in iRules` |
| `unparsable-expression` | `expression cannot be parsed, cannot scan` |
| `unparsable-code` | `code cannot be parsed, cannot scan` |
| `invalid-regex` | `regular expression does not compile: <reason>`, the reason as Tcl gives it, for example `invalid repetition count(s)` or `parentheses () not balanced` |
| `irule-too-large` | `iRule is larger than 65519 characters, BIG-IP cannot store it` |
| `security-advisory` | `command is named in security advisory <K article> (<CVE>), exposure depends on BIG-IP version and configuration` |

How to fix each of them is described in the skill, [skills/irulescan/SKILL.md](https://github.com/simonkowallik/irulescan/blob/main/skills/irulescan/SKILL.md).

#### Security advisories

For these commands irulescan reports `command is named in security advisory <K article> (<CVE>), exposure depends on BIG-IP version and configuration`:

| Command | Advisory | CVE |
|---|---|---|
| `PSC::ip_address` | [K000163939](https://my.f5.com/manage/s/article/K000163939) | CVE-2026-120285 |
| `MR::message route` | [K000163940](https://my.f5.com/manage/s/article/K000163940) | CVE-2026-120292 |
| `GENERICMESSAGE::route` | [K000163941](https://my.f5.com/manage/s/article/K000163941) | CVE-2026-116953 |
| `DNS::scrape` | [K000163945](https://my.f5.com/manage/s/article/K000163945) | CVE-2026-120722 |
| `PEM::subscriber` | [K000163946](https://my.f5.com/manage/s/article/K000163946) | CVE-2026-121805 |

The vulnerability is in BIG-IP, not in the iRule: whether a system is affected depends on its version and configuration. The warning is a pointer to the advisory, use `--exclude-advisories` to suppress it.

### BIG-IP configuration files

irulescan also scans the iRules inside a BIG-IP configuration file: `bigip.conf`, the `bigip.conf` of a partition, or saved output of `tmsh list ltm rule`.

```bash
irulescan check bigip.conf | jq
```

```json
[
  {
    "filepath": "bigip.conf",
    "warning": [],
    "dangerous": [
      {
        "message": "dangerous unsafe expression, use braces `{ .. }`",
        "issue_location": "[HTTP::uri]",
        "context": "expr [HTTP::uri]",
        "line": 68
      },
      {
        "message": "dangerous unsafe code block, use braces `{ .. }`",
        "issue_location": "[HTTP::header value X-Cmd]",
        "context": "eval [HTTP::header value X-Cmd]",
        "line": 108
      },
      {
        "message": "code cannot be parsed, cannot scan",
        "issue_location": "ltm rule /Common/unterminated {",
        "context": "ltm rule /Common/unterminated {",
        "line": 120
      }
    ]
  }
]
```

- A configuration file is recognised by its content: it starts with `#TMSH-VERSION:` or with a configuration object such as `ltm pool /Common/p {`. The file name does not matter.
- Only the rule objects (`ltm rule`, `gtm rule`) are scanned. Pools, monitors, data groups, iApp templates and everything else are skipped.
- There is one result entry per file and `line` is the line in that file. The SARIF output also names the rule object of each finding.
- A rule object whose braces do not close is reported as `code cannot be parsed, cannot scan`.
- Files ending in `.conf` are not picked up when a directory is scanned. Name the file, or add the extension: `irulescan check --file-extensions .conf /path/to/config`.

### Suppressing findings

A finding that was reviewed and accepted can be suppressed with a comment in the iRule, on the line before the command or after `;` on the command's line:

```tcl
when HTTP_REQUEST {
    # irulescan: ignore unsafe-expression -- $count comes from a data group, numbers only
    set next [expr $count + 1]
    eval $cmd
}
```

```bash
irulescan check --show-suppressed - < example.irule | jq
```

```json
{
  "suppressed": [
    {
      "message": "dangerous unsafe expression, use braces `{ .. }`",
      "issue_location": "$count",
      "context": "expr $count + 1",
      "line": 3,
      "type": "dangerous",
      "rule": "unsafe-expression",
      "suppression_line": 2,
      "reason": "$count comes from a data group, numbers only"
    },
    {
      "message": "unsafe expression, use braces `{ .. }`",
      "issue_location": "+",
      "context": "expr $count + 1",
      "line": 3,
      "type": "warning",
      "rule": "unsafe-expression",
      "suppression_line": 2,
      "reason": "$count comes from a data group, numbers only"
    },
    {
      "message": "unsafe expression, use braces `{ .. }`",
      "issue_location": "1",
      "context": "expr $count + 1",
      "line": 3,
      "type": "warning",
      "rule": "unsafe-expression",
      "suppression_line": 2,
      "reason": "$count comes from a data group, numbers only"
    }
  ],
  "warning": [],
  "dangerous": [
    {
      "message": "dangerous unsafe code block, use braces `{ .. }`",
      "issue_location": "$cmd",
      "context": "eval $cmd",
      "line": 4
    }
  ]
}
```

The comment has the form `# irulescan: ignore <rule>[, <rule>...] [-- <reason>]`:

- `<rule>` is a name from the [rules](#rules) table, upper or lower case; `all` stands for every rule. A name irulescan does not know has no effect, the finding stays.
- It covers one command: its words, its expressions and the commands in its `[ .. ]` substitutions. It does not cover the code in the command's script arguments: the bodies of `when`, `if`, `switch` or `proc` need their own comments.
- `unparsable-code` and `badly-formed-command` cannot be suppressed, not even with `all`: they mean that code was not scanned.
- Without options, suppressed findings are left out of the result and do not count for `--fail-on`. `--show-suppressed` lists them with the comment's line and reason, `--no-suppressions` reports them like any other finding. In SARIF output they are left out as well, and `--show-suppressed` keeps them in the results, marked as suppressed (see [GitHub code scanning](#github-code-scanning-sarif)).
- The same works in the API server (query parameters `show_suppressed`, `no_suppressions`) and in the MCP tool.

### API Server

The irulescan container tag `:apiserver` provides a simple OpenAPI server (previously Swagger) for scanning iRule code or multiple files.

Start the API server:

```shell
docker run -t --rm -p 8000:8000 simonkowallik/irulescan:apiserver

# equivalent using the :latest container:
docker run -t --rm -p 8000:8000 simonkowallik/irulescan:latest apiserver --listen 0.0.0.0:8000
```

The documentation (RapiDoc UI) is served at `/`, the OpenAPI 3.1 specification at `/openapi.json`. Both come from the irulescan binary, no internet access is needed.

Scanning a single file / iRule code:

```shell
curl -s http://localhost:8000/scan/ \
  --data-binary '@tests/basic/dangerous.tcl' | yq -pjson -oyaml
```

```yaml
warning:
  - message: unsafe expression, use braces `{ .. }`
    issue_location: "1"
    context: expr 1 + $one
    line: 2
  - message: unsafe expression, use braces `{ .. }`
    issue_location: +
    context: expr 1 + $one
    line: 2
dangerous:
  - message: dangerous unsafe expression, use braces `{ .. }`
    issue_location: $one
    context: expr 1 + $one
    line: 2
```

Scanning multiple files:

```shell
curl -s http://localhost:8000/scanfiles/ \
  -F 'file=@tests/basic/warning.tcl' \
  -F 'file=@tests/basic/ok.tcl' \
  | yq -pjson -oyaml
```

```yaml
- filepath: warning.tcl
  warning:
    - message: unsafe expression, use braces `{ .. }`
      issue_location: "1"
      context: expr 1 + 1
      line: 1
    - message: unsafe expression, use braces `{ .. }`
      issue_location: +
      context: expr 1 + 1
      line: 1
    - message: unsafe expression, use braces `{ .. }`
      issue_location: "1"
      context: expr 1 + 1
      line: 1
  dangerous: []
- filepath: ok.tcl
  warning: []
  dangerous: []
```

Both endpoints accept the query parameters `no_warn`, `exclude_empty_findings`, `exclude_unknown_commands`, `exclude_advisories`, `show_suppressed` and `no_suppressions` (eg. `/scan?exclude_advisories=true`), with the same meaning as the command line options.

The API server can require a token or an OAuth access token, see [Authentication](#authentication), and checks the `Host` and `Origin` headers of requests, see [Host and Origin checks](#host-and-origin-checks).

Here is a demo of the apiserver UI:

<p align="center">
<a href="https://github.com/simonkowallik/irulescan">
<img src="https://github.com/simonkowallik/hosted_content/raw/main/images/irulescan%20apiserver.gif" alt="simonkowallik/irulescan:apiserver">
</a>
</p>

### MCP Server

Start the MCP server:

```bash
docker run -t --rm -p 8000:8000 simonkowallik/irulescan:mcpserver

# equivalent using the :latest container:
docker run -t --rm -p 8000:8000 simonkowallik/irulescan:latest mcpserver --listen 0.0.0.0:8000
```

The server uses the streamable HTTP transport at `/mcp` (and at `/`, where irulescan 3.0 served it) and supports the MCP protocol versions 2025-11-25 and 2026-07-28 as well as older ones. It provides:

- the tool `scan`: scans iRule code and returns the findings, also as structured content with an output schema

  | Argument | Type | Effect |
  |---|---|---|
  | `irule` | string, required | the iRule code |
  | `no_warn` | boolean | suppress findings of type `warning` |
  | `exclude_unknown_commands` | boolean | suppress `command is unknown` warnings |
  | `exclude_advisories` | boolean | suppress warnings about commands named in F5 security advisories |
  | `show_suppressed` | boolean | add a `suppressed` list with the findings that comments suppress |
  | `no_suppressions` | boolean | report findings even where a comment suppresses them |

- the Agent Skill `irulescan`: when to scan, how to read the findings, how to fix them and good practices for secure iRules. It is served through the [MCP Skills extension](https://modelcontextprotocol.io/extensions/skills/overview) (`skills/list`, `skills/get`) and as the resource `skill://irulescan/SKILL.md` for clients without that extension. The same file is in this repository, [skills/irulescan/SKILL.md](https://github.com/simonkowallik/irulescan/blob/main/skills/irulescan/SKILL.md), if you prefer to install the skill directly.

With VSCode and Copilot, follow [Use MCP servers in VS Code](https://code.visualstudio.com/docs/copilot/chat/mcp-servers).

The below is a - per workspace - config example:

```bash
mkdir .vscode
cat <<'EOF' > .vscode/mcp.json
{
    "servers": {
        "irulescan": {
            "type": "http",
            "url": "http://localhost:8000/mcp"
        }
    }
}
EOF
```

With Claude Code:

```bash
claude mcp add --transport http irulescan http://localhost:8000/mcp
```

Here is a demo of the mcpserver using VSCode:

<p align="center">
<a href="https://github.com/simonkowallik/irulescan">
<img src="https://github.com/simonkowallik/hosted_content/raw/main/images/irulescan%20mcp%20vscode.gif" alt="simonkowallik/irulescan:apiserver">
</a>
</p>

#### Reaching the MCP server from other machines

The MCP server only answers requests whose `Host` header is `localhost`, `127.0.0.1` or `::1`. When clients reach it under another name, list that name:

```bash
docker run -t --rm -p 8000:8000 \
  -e IRULESCAN_ALLOWED_HOSTS=irulescan.example.com \
  simonkowallik/irulescan:mcpserver
```

See [Host and Origin checks](#host-and-origin-checks) for the details and [Authentication](#authentication) for tokens and OAuth, which MCP clients discover on their own.

> [!NOTE]
> Changed with irulescan 3.1: the `:mcpserver` container no longer adds the good practices text to every scan result, clients read the skill instead. The option `--include-additional-context` still works but is deprecated and will be removed. The `Host` and `Origin` checks are new.

## Additional resources

For safer authoring the VS Code iRules Extension is highly recommended:

- [F5 Networks iRules by bitwisecook](https://marketplace.visualstudio.com/items?itemName=bitwisecook.iRule) [on github](https://github.com/bitwisecook/vscode-iRule)

- [Avoiding Common iRules Security Pitfalls on F5 DevCentral](https://community.f5.com/t5/technical-articles/avoiding-common-irules-security-pitfalls/ta-p/306623)

- [iRules Style Guide on F5 DevCentral](https://community.f5.com/t5/technical-articles/irules-style-guide/ta-p/305921)

## Advanced topics

### Using irulescan in CI

The container uses `irulescan` as the entry point with the default CMD set to `check .` which will scan `/scandir` recursively.

When using a CI system with custom mount points (eg. `/custom/path`), this can be easily supported by passing a new CMD like below. Note that, like outlined above, this will change the prefix of `"filepath"` for each iRule file.

```shell
docker run --rm \
  -v "$PWD/tests/tcl/:/custom/path" \
  simonkowallik/irulescan check /custom/path
```

To fail a CI job on findings, use `--fail-on`:

```shell
# exit code 1 when any iRule has a finding of type "dangerous"
docker run --rm -v "$PWD:/scandir" simonkowallik/irulescan check --fail-on dangerous .
```

CI systems that run their own shell inside the image (GitLab CI, Jenkins, ...) need the `dev` image, the other images contain nothing but irulescan. A GitLab CI job:

```yaml
irulescan:
  image: simonkowallik/irulescan:dev
  script:
    - irulescan check --fail-on dangerous .
```

Also have a look at [GitHub Action: irulescan-action](https://github.com/simonkowallik/irulescan-action), which can be used when using GitHub.

Alternatives are using the API Server (see above) or comparing against a scan result file with known findings and known iRules, see below. Any change in findings could then be used to fail the CI run.

### GitHub code scanning (SARIF)

`irulescan check --format sarif` writes the findings as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), the format of GitHub code scanning and other viewers. One result of `irulescan check --format sarif tests/basic/dangerous.tcl`:

```json
{
  "ruleId": "unsafe-expression",
  "level": "error",
  "message": {
    "text": "dangerous unsafe expression, use braces `{ .. }` at `$one` in `expr 1 + $one`"
  },
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": {
          "uri": "tests/basic/dangerous.tcl",
          "uriBaseId": "%SRCROOT%",
          "index": 0
        },
        "region": {
          "startLine": 2
        }
      }
    }
  ],
  "ruleIndex": 0
}
```

- `dangerous` findings have the level `error`, `warning` findings the level `warning`. The scanner reports one finding per offending token, `expr 1 + $one` gives three. SARIF has one result per file, rule, line and command, so GitHub code scanning shows one alert: its level is the most severe of the findings, and its message names the locations of the most severe findings in order of appearance (the warning tokens `1` and `+` are not listed next to the dangerous `$one`). The JSON result, the API server and the MCP tool still list every finding. `--fail-on` and the exit code depend on the findings, not on the results. The document lists every [rule](#rules) with a description and how to fix it.
- File paths are the paths irulescan was given, so scan from the repository root with relative paths. When only a sub directory is scanned from inside it, give its path from the repository root with `--sarif-path-prefix` (or `IRULESCAN_SARIF_PATH_PREFIX`).
- An iRule read from stdin (`-`) is named `STDIN`; `--stdin-filename NAME` gives it its file name, and `--sarif-path-prefix` then applies to it as to a file.
- Findings that a [comment suppresses](#suppressing-findings) are left out by default, because GitHub shows results marked as suppressed as open alerts: it ignores the marker, so a suppression comment would have no effect there. `--show-suppressed` keeps them in the document, each with a `suppressions` entry (for other viewers that honor it), `--no-suppressions` reports them as normal results. A file whose findings are all suppressed is dropped by `--exclude-empty-findings` unless `--show-suppressed` is given. Suppressed findings never count for `--fail-on`.
- For an iRule inside a [BIG-IP configuration file](#big-ip-configuration-files) the result names the rule object.
- `--reference` compares JSON results and cannot be combined with `--format sarif`.

A GitHub Actions workflow that scans the repository and uploads the result:

```yaml
name: irulescan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  irulescan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: scan iRules
        run: |
          docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
            simonkowallik/irulescan:3.1.0 check --format sarif --output irulescan.sarif .
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: irulescan.sarif
          category: irulescan
```

### Check results against a reference (previous scan result)

The `checkref` command can be used to check each file listed in that reference file. The reference file is just a saved scan. See examples below.

```bash
irulescan/ $ cd ./tests/basic
```

Using a previous scan result (`irulescan.json`) and passing it to `checkref` via STDIN. If the check is successful, the exit code will be 0.

```bash
$ cat irulescan.json | irulescan checkref -
OK

$ echo $?
0
```

Re-checking `irulescan_nowarn.json` with no additional options.

```bash
$ irulescan checkref irulescan_nowarn.json
Failed reference check!
Extra in scan_results: .[0].warning.[0].({"message":"unsafe expression, use braces `{ .. }`","issue_location":"1","context":"expr 1 + $one","line":2})
Extra in scan_results: .[0].warning.[1].({"message":"unsafe expression, use braces `{ .. }`","issue_location":"+","context":"expr 1 + $one","line":2})
Extra in scan_results: .[2].warning.[0].({"message":"unsafe expression, use braces `{ .. }`","issue_location":"1","context":"expr 1 + 1","line":1})
Extra in scan_results: .[2].warning.[1].({"message":"unsafe expression, use braces `{ .. }`","issue_location":"+","context":"expr 1 + 1","line":1})
Extra in scan_results: .[2].warning.[2].({"message":"unsafe expression, use braces `{ .. }`","issue_location":"1","context":"expr 1 + 1","line":1})

$ echo $?
1
```

The above example produces a failed check as the scan results produce additional findings. The exit code is 1.

The previous scan result `irulescan_nowarn.json` does not contain any warnings, using the `--no-warn` option the check succeeds.

```bash
$ irulescan checkref --no-warn irulescan_nowarn.json
OK

$ echo $?
0
```

`irulescan check --reference <file>` compares a scan of a directory or file with a reference in the same way.

### CLI exit codes

| Exit code | `irulescan check` | `irulescan checkref` |
|---|---|---|
| `0` | the scan ran, whatever it found | the reference matches the current results |
| `1` | with `--reference`: the scan differs from the reference; with `--fail-on`: there are findings of the given type | the reference does NOT match the current results |
| `2` | error, eg. a file cannot be read or the reference is not valid JSON | error |

Without `--reference` and `--fail-on`, `irulescan check` exits with code `0` no matter what findings are produced.

### Authentication

The API server and the MCP server accept every request by default. They can require a static token, an OAuth access token, or accept both.

#### Static tokens

Set a token in the environment variable `IRULESCAN_AUTH_TOKEN`, or put one or more tokens in a file (one per line) and pass it with `--auth-token-file` or `IRULESCAN_AUTH_TOKEN_FILE`:

```bash
TOKEN=$(openssl rand -hex 32)
docker run -t --rm -p 8000:8000 -e IRULESCAN_AUTH_TOKEN="$TOKEN" simonkowallik/irulescan:apiserver

curl -s http://localhost:8000/scan -H "Authorization: Bearer $TOKEN" \
  --data-binary '@tests/basic/dangerous.tcl'
```

Requests without a valid token are answered with `401 Unauthorized`. For MCP clients, add the header to the server configuration, eg. `claude mcp add --transport http irulescan http://localhost:8000/mcp --header "Authorization: Bearer $TOKEN"` or `"headers": {"Authorization": "Bearer <token>"}` in `.vscode/mcp.json`.

- A token file with several lines accepts each of the tokens, which allows replacing a token without downtime. Lines starting with `#` are ignored.
- On the API server the documentation (`/`, `/openapi.json`) stays readable without a token, `/scan` and `/scanfiles` require it.
- irulescan serves plain HTTP. The token is sent as is: put TLS in front (reverse proxy, ingress) when the server is reachable from other machines.

#### OAuth 2.1

Both servers can act as an OAuth 2.1 resource server: they accept JWT access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) that your identity provider issues. irulescan does not issue tokens and has no login page. This is the authorization model of the [MCP specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization), so MCP clients that support it find the identity provider on their own.

```bash
irulescan mcpserver --listen 0.0.0.0:8000 \
  --public-url https://irulescan.example.com \
  --oauth-issuer https://idp.example.com/realms/main \
  --oauth-scopes irulescan:scan
```

| Option | Environment variable | Meaning |
|---|---|---|
| `--public-url` | `IRULESCAN_PUBLIC_URL` | the URL clients use to reach the server, without a path. Required for OAuth: it identifies the server as the resource a token is issued for |
| `--oauth-issuer` | `IRULESCAN_OAUTH_ISSUER` | the identity provider (authorization server). Turns OAuth on. Must equal the `iss` claim of the tokens exactly |
| `--oauth-audience` | `IRULESCAN_OAUTH_AUDIENCE` | accepted `aud` values, comma separated. Default: the public URL, and the public URL followed by `/mcp` for the MCP server |
| `--oauth-scopes` | `IRULESCAN_OAUTH_SCOPES` | scopes a token must carry, all of them, comma separated |
| `--oauth-jwks-uri` | `IRULESCAN_OAUTH_JWKS_URI` | fetch the provider's keys from this URL instead of the one its metadata names |
| `--oauth-jwks-file` | `IRULESCAN_OAUTH_JWKS_FILE` | read the provider's keys from a JWK Set file instead of fetching them |
| `--oauth-ca-file` | `IRULESCAN_OAUTH_CA_FILE` | CA certificates (PEM) to trust for the connection to the provider, instead of the built-in public roots |

What a token must fulfil:

- a valid signature by a key of the provider, with one of the algorithms RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 or EdDSA
- `iss` equal to the issuer, `exp` in the future and `nbf`, if present, in the past (60 seconds of clock difference are tolerated)
- `aud` containing one of the accepted audiences
- all required scopes, in the `scope` or `scp` claim

A request without a token is answered with `401` and a pointer to the server's metadata; a token that is not accepted with `401` and `error="invalid_token"`; a valid token without a required scope with `403` and `error="insufficient_scope"`:

```
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer realm="irulescan", resource_metadata="https://irulescan.example.com/.well-known/oauth-protected-resource/mcp", scope="irulescan:scan"
```

The metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)) is served without authentication at `/.well-known/oauth-protected-resource`, and for the MCP endpoint at `/.well-known/oauth-protected-resource/mcp`:

```json
{"resource":"https://irulescan.example.com/mcp","authorization_servers":["https://idp.example.com/realms/main"],"scopes_supported":["irulescan:scan"],"bearer_methods_supported":["header"],"resource_name":"irulescan"}
```

Keys of the identity provider:

- By default irulescan reads the provider's metadata (`/.well-known/oauth-authorization-server` or `/.well-known/openid-configuration`) and fetches the keys from the `jwks_uri` it names. The server does not start when that fails.
- The keys are fetched again every hour, and when a token names a key irulescan does not have (at most once a minute), so a key rotation at the provider needs no restart.
- The provider must be reached over HTTPS; plain HTTP is accepted for `localhost` only. Redirects are not followed.
- With `--oauth-jwks-file` nothing is fetched. The file is read again at the same occasions, so it can be replaced in place.

Notes:

- Static tokens keep working next to OAuth; a static token is checked first.
- Tokens, like static tokens, travel in the `Authorization` header: put TLS in front of the server.
- Tested with Keycloak 26. Keycloak does not put the resource into `aud` on its own: add an audience mapper with the public URL (for the MCP server the public URL followed by `/mcp`) to the client or client scope, or set `--oauth-audience` to a value Keycloak does issue.
- For other providers, set `--oauth-audience` to what the provider puts into `aud` (Microsoft Entra ID: the application ID URI or the client ID). They were not tested.

### Host and Origin checks

A web page in a user's browser can send requests to a server on the user's machine or network. Both servers therefore check the `Host` header of a request and, when the request carries one, its `Origin` header.

| | MCP server | API server |
|---|---|---|
| accepted `Host` | `localhost`, `127.0.0.1`, `::1` (any port), plus `--allowed-hosts` and the host of `--public-url` | listening on a loopback address: the same as the MCP server. Listening on any other address: every host, unless `--allowed-hosts` is given |
| accepted `Origin` | none, unless listed with `--allowed-origins` | the server's own pages (same origin) always. Listening on a loopback address: no other origin unless listed. Listening on any other address: every origin, unless `--allowed-origins` is given |

- `--allowed-hosts` (`IRULESCAN_ALLOWED_HOSTS`) takes host names or addresses, optionally with a port: `irulescan.example.com`, `irulescan.example.com:8443`. Without a port, any port matches.
- `--allowed-origins` (`IRULESCAN_ALLOWED_ORIGINS`) takes origins such as `https://app.example.com`.
- `*` accepts any host or any origin.
- A refused request is answered with `403` and `Forbidden: Host header is not allowed` or `Forbidden: Origin header is not allowed`.
- An entry that cannot be read is an error at start.
- The containers `:apiserver` and `:mcpserver` listen on `0.0.0.0:8000`: the API server accepts every host there, the MCP server needs `IRULESCAN_ALLOWED_HOSTS` as soon as clients do not use `localhost`.

### Environment Variables

| Variable | Used by | Meaning |
|---|---|---|
| `IRULESCAN_FILE_EXTENSIONS` | `check` | comma separated, case insensitive file extensions to scan in a directory, default `.tcl,.irul,.irule`. Same as `--file-extensions` |
| `IRULESCAN_LISTEN` | `apiserver`, `mcpserver` | address and port to listen on, default `127.0.0.1:8000`; the containers `:apiserver` and `:mcpserver` set `0.0.0.0:8000`. The option `--listen` takes precedence |
| `IRULESCAN_SARIF_PATH_PREFIX` | `check` | path of the scanned directory from the repository root for SARIF output, same as `--sarif-path-prefix`; ignored with JSON output, so it can stay set for all runs |
| `IRULESCAN_AUTH_TOKEN` | `apiserver`, `mcpserver` | bearer token clients must send, see [Authentication](#authentication) |
| `IRULESCAN_AUTH_TOKEN_FILE` | `apiserver`, `mcpserver` | file with bearer tokens, same as `--auth-token-file` |
| `IRULESCAN_PUBLIC_URL`, `IRULESCAN_OAUTH_*` | `apiserver`, `mcpserver` | OAuth access tokens, see [OAuth 2.1](#oauth-21) |
| `IRULESCAN_ALLOWED_HOSTS` | `apiserver`, `mcpserver` | comma separated host names clients may use, same as `--allowed-hosts`, see [Host and Origin checks](#host-and-origin-checks) |
| `IRULESCAN_ALLOWED_ORIGINS` | `apiserver`, `mcpserver` | comma separated browser origins, same as `--allowed-origins` |
| `IRULESCAN_LOG` | `apiserver`, `mcpserver` | log level `trace`, `debug`, `info`, `warn` or `error`, or a filter such as `info,rmcp=debug`. Default `info,rmcp=warn` |

```bash
export IRULESCAN_FILE_EXTENSIONS=".f5rule,.f5irule,.txt"
irulescan check ./my-rules/

# Use container with custom file extensions
docker run --rm -v "$PWD:/scandir" -e IRULESCAN_FILE_EXTENSIONS=".f5rule,.custom" simonkowallik/irulescan
```

### Container user

The containers run as the unprivileged user `irulescan` (uid 1000, gid 1000). Up to version 3.0 they ran as root. The files to scan must be readable for that user, which they are when they are world readable or belong to uid 1000. If they are not, run the container as another user:

```shell
# as yourself
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/scandir" simonkowallik/irulescan

# as root, like irulescan 3.0 and earlier
docker run --rm --user 0:0 -v "$PWD:/scandir" simonkowallik/irulescan
```

irulescan needs no home directory and writes no files, any uid works. To change the default user for good, derive an image:

```dockerfile
FROM simonkowallik/irulescan:latest
# uid:gid, 0:0 for root
USER 1234:1234
```

```shell
docker build -t irulescan:uid1234 .
```

In Kubernetes, set `securityContext.runAsUser` and `runAsGroup` instead.

### The dev image

The images `latest`, `apiserver` and `mcpserver` contain irulescan and the libraries it needs, nothing else: no shell and no package manager. The `dev` image adds bash, the busybox tools, the package manager `apk` and `tclsh`. It starts a shell instead of irulescan:

```shell
# a shell in /scandir
docker run --rm -it -v "$PWD:/scandir" simonkowallik/irulescan:dev

# single commands
docker run --rm -v "$PWD:/scandir" simonkowallik/irulescan:dev irulescan check .
echo 'puts [expr {"abc" contains "b" and not ("abc" ends_with "x")}]' | docker run --rm -i simonkowallik/irulescan:dev tclsh

# more tools: packages are installed as root
docker run --rm -it --user 0 simonkowallik/irulescan:dev bash -c 'apk update && apk add jq && exec bash'
```

`tclsh` is the bundled Tcl interpreter with the iRule expression operators (`contains`, `starts_with`, `ends_with`, `equals`, `matches`, `matches_glob`, `matches_regex`, `and`, `or`, `not`) and with the math functions limited to the ones iRules have. It is useful to try expressions and plain Tcl code the way BIG-IP evaluates them. It is not an iRule runtime: there are no `HTTP::` or other F5 commands, no events, and the Tcl commands that BIG-IP disables are available. It has no command line editing.

### Standalone binary

Releases from 3.1.0 on have statically linked binaries for Linux attached, `irulescan-<version>-linux-x86_64` and `irulescan-<version>-linux-aarch64`. They need no container and no libraries:

```shell
curl -sSLO https://github.com/simonkowallik/irulescan/releases/download/3.1.0/irulescan-3.1.0-linux-x86_64
chmod +x irulescan-3.1.0-linux-x86_64
./irulescan-3.1.0-linux-x86_64 check ./my-rules/
```

On Apple Silicon Macs, `irulescan-<version>-macos-arm64` is attached to the release as well.

With [Homebrew](https://brew.sh), on Apple Silicon Macs and on Linux, the release binary installs from the tap [simonkowallik/f5](https://github.com/simonkowallik/homebrew-f5):

```shell
brew install simonkowallik/f5/irulescan
```

### Verifying the container images and release files

The container images and the checksums of the release files are signed, see [signkeys/README.md](https://github.com/simonkowallik/irulescan/blob/main/signkeys/README.md).

### Building from source

irulescan links a patched Tcl library, see [files/irulescan_tcl8.4.6.patch](https://github.com/simonkowallik/irulescan/blob/main/files/irulescan_tcl8.4.6.patch). A C compiler, `make`, `curl` and a Rust toolchain (rustup installs the version pinned in `rust-toolchain.toml`) are needed.

```bash
files/build-libtcl.sh     # downloads Tcl (checked against a sha256), patches and builds it into build/tcl/dist
cargo build --release     # target/release/irulescan
make test                 # unit tests, reference tests, API server and MCP server tests (needs jq and curl)
```

On macOS (Apple Silicon) install the Xcode command line tools (`xcode-select --install`) and rustup; `files/build-libtcl.sh` and `cargo build --release` work the same. `make macos-binary` builds the release binary `build/artifacts/macos/irulescan-<version>-macos-arm64` in a contained environment: an empty environment, Rust installed into `build/toolchain/` (rustup-init with a pinned checksum, the toolchain of `rust-toolchain.toml`), and the Xcode command line tools of the version in `files/macos-toolchain.txt`. It needs neither rustup nor Homebrew. The binary contains no path of the build machine; `make macos-verify` builds it a second time in another directory and checks that both are identical. The tests run with the bash 3.2 and BSD tools of macOS plus `jq` (`brew install jq`).

The container images are built with [melange](https://github.com/chainguard-dev/melange) and [apko](https://github.com/chainguard-dev/apko) from `melange.yaml` and `files/`: `make all` builds the packages and loads the images into the local docker, `make image-test` tests them. With `CONTAINER_TOOLS=1` melange and apko run from their container images, only docker is needed.

Releases are built, published and signed on the maintainer's machine with `make release`; `make release-rehearsal` runs the same steps against a local registry with throwaway keys. See the [Makefile](https://github.com/simonkowallik/irulescan/blob/main/Makefile), [files/release.sh](https://github.com/simonkowallik/irulescan/blob/main/files/release.sh) and [CHANGELOG.md](https://github.com/simonkowallik/irulescan/blob/main/CHANGELOG.md).
