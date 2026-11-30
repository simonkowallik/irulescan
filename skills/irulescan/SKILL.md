---
name: irulescan
description: Security scan and good practices for F5 BIG-IP iRules (Tcl). Use when writing, reviewing or changing iRule code, or any Tcl meant to run on BIG-IP, to find double substitution, argument injection and other unsafe constructs with the irulescan scan tool and to fix what it reports.
---

# irulescan: secure iRules for F5 BIG-IP

irulescan statically analyses iRule (Tcl) code for constructs that let traffic-controlled data be
evaluated as code or options (double substitution, argument injection) and for commands that are
unsafe, deprecated, unsupported or unknown in iRules.

## When to scan

- After writing a new iRule or a change to an existing one, before presenting it as done.
- When reviewing iRule code someone else wrote, or code you were given to fix.
- Again after fixing findings, until no `dangerous` findings remain.

Scan the complete iRule (all `when` events, procs) rather than isolated snippets: a fragment without
context can produce findings that do not apply, or hide ones that do.

## Calling the `scan` tool

Arguments:

| argument | type | default | effect |
|---|---|---|---|
| `irule` | string | required | the iRule source code |
| `no_warn` | boolean | false | drop all findings of type `warning` |
| `exclude_unknown_commands` | boolean | false | drop `command is unknown` warnings |
| `exclude_advisories` | boolean | false | drop warnings about commands named in F5 security advisories |
| `show_suppressed` | boolean | false | add a `suppressed` list with the findings that suppression comments hide |
| `no_suppressions` | boolean | false | report findings even where a suppression comment hides them (not with `show_suppressed`) |

Start with the defaults (report everything). Use the options only to reduce noise once you have
looked at the warnings, for example `exclude_unknown_commands` when the iRule uses commands of a
newer BIG-IP version that the scanner does not know.

## Reading the result

```json
{
  "warning":   [ { "message": "...", "issue_location": "...", "context": "...", "line": 2 } ],
  "dangerous": [ { "message": "...", "issue_location": "...", "context": "...", "line": 2 } ]
}
```

- `dangerous`: the construct can be exploited when the value involved is attacker-controlled
  (for example a variable or a command substitution inside an unbraced expression). Fix these.
- `warning`: unsafe style, or something the scanner cannot verify. Not exploitable as written
  in most cases, but fix it anyway: the next edit can turn it into a `dangerous` finding.
- `message`: the kind of problem, see the table below.
- `issue_location`: the exact token that triggered the finding (a variable, a word of an
  expression, a command name).
- `context`: the command that contains it, newlines removed, cut after 200 characters
  (marked ` <truncated>`).
- `line`: line in the submitted code (1-based) where `issue_location` starts.

An empty `warning` and `dangerous` list means the scanner found nothing, not that the iRule is
correct or secure in every respect: review logic and input handling (practice 3) as well.

## Findings and how to fix them

| message | rule | fix |
|---|---|---|
| `` dangerous unsafe expression, use braces `{ .. }` ``, `` unsafe expression, use braces `{ .. }` `` | `unsafe-expression` | brace the expression: `expr {1 + $one}`, `if {$a eq "b"} {..}`, `while {..} {..}` (practice 1) |
| `` dangerous unsafe code block, use braces `{ .. }` ``, `` unsafe code block, use braces `{ .. }` `` | `unsafe-code-block` | brace the script argument of `if`, `eval`, `catch`, `after`, `for`, `foreach`, `proc`, ... |
| `` literal expected, found `$` ... ``, `` literal expected, found `[` ... `` | `literal-expected` | the argument must be a literal (event name, proc name, variable list, option): use a fixed word or a braced value, never a substitution or a quoted string |
| `` dangerous switch body, use braces `{ .. }` ``, `` dangerous unsafe switch body, use braces `{ .. }` `` | `unsafe-switch-body` | write all patterns and bodies as one braced block: `switch -- $x { a {..} default {..} }`. With patterns and bodies as separate words (`switch -- $x a {..} b {..}`) the bodies are scanned as well, so fix their findings too |
| `` missing options terminator `--` permits argument injection `` | `missing-options-terminator` | add `--` after the last option of `switch`, `regexp`, `regsub`, `unset`, `class` and `table` (practice 2); `issue_location` is the argument that could be read as an option |
| `command is unsafe` | `unsafe-command` | `uplevel` and `history` evaluate their arguments as code; restructure (a `proc` with parameters, `upvar`) |
| `command is deprecated` | `deprecated-command` | use the namespaced replacement, e.g. `HTTP::uri` for `http_uri`, `IP::client_addr` for `client_addr`, `class match` for `matchclass` |
| `command is unsupported` | `unsupported-command` | the Tcl command is disabled in iRules (`exec`, `open`, `file`, `namespace`, `rename`, ...); remove it |
| `command is unknown` | `unknown-command` | either a typo (check spelling and case), or a valid command the scanner does not know (newer BIG-IP version, a specific module). Verify against the F5 iRules reference before changing it |
| `command is badly formed, cannot scan code` | `badly-formed-command` | wrong number or order of arguments; check the command syntax. Code in its arguments is not scanned until it is fixed |
| `block without a command, cannot scan code` | `badly-formed-command` | a braced block stands where a command name belongs, usually because a blank or comment line separates it from its command (`if {..}`, `when ..`); BIG-IP refuses such an iRule. Join the block with its command. `issue_location` is the first line of the block, its content is not scanned |
| `non-literal command, cannot scan` | `non-literal-command` | the command name is a variable or substitution (`$cmd ..`, `[..] ..`); call commands by name so the code can be checked |
| `event unknown` | `unknown-event` | typo in the `when` event name, or an event the scanner does not know |
| `token contains character(s) outside the standard ascii printable/whitespace set` | `non-ascii-characters` | remove or escape non-ASCII characters (look-alike letters, invisible spaces, smart quotes). BIG-IP refuses an iRule with such a character anywhere, comments included: a comment gets one finding per line, `issue_location` is the comment line |
| `math function is not available in iRules` | `unknown-math-function` | iRule expressions only provide `abs`, `double`, `int`, `rand`, `round`, `srand` and `wide`; `issue_location` names the function. Rewrite without it (`pow`, `sqrt`, `min`, `max` and the like do not exist) |
| `expression cannot be parsed, cannot scan` | `unparsable-expression` | the braced expression is not valid iRule expression syntax (unbalanced parentheses, missing operand, an operator iRules do not have, see "iRules are Tcl 8.4.6"); fix the syntax. Its content is not scanned until then |
| `code cannot be parsed, cannot scan` | `unparsable-code` | a close brace, quote, bracket or parenthesis is missing (BIG-IP refuses such an iRule); add it. `issue_location` is where parsing failed, often the open character. The command is not scanned; scanning continues after it, except after an open brace that is never closed: then nothing after that brace is scanned, whatever it contains |
| `regular expression does not compile: <reason>` | `invalid-regex` | a literal pattern of `regexp`, `regsub`, `lsearch -regexp`, `switch -regexp` or `matches_regex` does not compile on BIG-IP; `<reason>` is Tcl's, for example `invalid repetition count(s)` (a count above 255 in `{n}`, `{n,}` or `{n,m}`), `parentheses () not balanced`, `brackets [] not balanced`, `quantifier operand invalid` or `invalid backreference number` (`lsearch -regexp`, `switch -regexp` and `matches_regex` allow no back references). The commands raise a runtime error, `matches_regex` silently never matches. Fix the pattern; check a length with `string length` instead of a count above 255 (`issue_location` is the pattern) |
| `iRule is larger than 65519 characters, BIG-IP cannot store it` | `irule-too-large` | BIG-IP refuses to store an iRule of more than 65,519 characters (without leading and trailing white space; for a rule object of a configuration file without its properties). Split it into several rules, for example procs in a library rule called with `call lib::proc`. `issue_location` is the first line of the rule; a suppression comment goes before its first command |
| `command is named in security advisory K... (CVE-...), exposure depends on BIG-IP version and configuration` | `security-advisory` | see below |

### Advisory warnings

The command (for example `PEM::subscriber`) is named as the vulnerable component in the F5
security advisory given in the message. Whether a system is affected depends on its BIG-IP version,
hotfixes and configuration, not on how the iRule is written. Do not rewrite or remove the iRule
blindly: point the user to the K article named in the message (https://my.f5.com/manage/s/article/<K number>)
so they can check whether their version is affected and which fix or mitigation applies. Use
`exclude_advisories` once that has been assessed.

## Suppression comments

A comment line `# irulescan: ignore <rule>[, <rule>...] -- <reason>` on the line(s) before a
command, or after `;` on the line where the command ends, hides that command's findings of the
named rules (the rule column above; `all` names every rule). It covers the command's words,
expressions and `[ .. ]` substitutions, not the code in its script arguments (`when`, `if` and
`switch` bodies need their own comment). `unparsable-code` and `badly-formed-command` are never
suppressed: they mean that code was not scanned.

- Never add a suppression comment on your own initiative, and never to code you just wrote: fix
  the finding instead.
- Add one only when the user accepts a specific finding. Name the exact rule (not `all`), give the
  reason after `--`, put it on the line before the command, and tell the user what you suppressed.
- When reviewing someone else's iRule, scan with `show_suppressed: true` and review every
  suppressed finding; `suppression_line` and `reason` say which comment hides it.

## iRules are Tcl 8.4.6

BIG-IP runs iRules on Tcl 8.4.6 with F5's additions. Code written for a current Tcl does not
necessarily load or run:

- Expression operators: the arithmetic, comparison, bitwise and logical operators of Tcl 8.4
  (`+ - * / %`, `< > <= >= == !=`, `& | ^ ~ << >>`, `&& || !`, `? :`), the string operators
  `eq` and `ne`, and the iRule operators `equals`, `contains`, `starts_with`, `ends_with`,
  `matches`, `matches_glob`, `matches_regex`, `and`, `or`, `not`. Operators are lowercase.
- Not available: `in`, `ni`, `lt`, `gt`, `le`, `ge` and `**`. Use `lsearch -exact`,
  `string compare` or a loop instead.
- Math functions: only `abs`, `double`, `int`, `rand`, `round`, `srand` and `wide`.
- Not available either: `dict`, `lrepeat`, `lreverse` and the `{*}` argument expansion
  (Tcl 8.5 and later). Bare words are not strings in expressions: write `{$a eq "abc"}`.

## Good practices

### Practice 1: Quote expressions using curly braces

Always surround expressions with braces `{}`, including expressions supplied to `expr`, `for`,
`if` and `while`. Braced expressions are compiled by the byte-code compiler, which makes the code
faster and safer as they avoid the problems associated with double substitution.

```tcl
# BAD:
expr 1 + $one
expr "1 + $one + [HTTP::header count {X-Hdr}]"
if $condition {}
if "$condition eq 1" {}
eval "set a $b"
```

```tcl
# good:
expr {1 + $one}
expr {1 + $one + [HTTP::header count {X-Hdr}]}
if {$condition} {}
if {$condition eq 1} {}
eval {set a $b}
```

At least for these commands, expressions and script bodies must be braced to avoid double
substitution: `after`, `catch`, `eval`, `expr`, `for`, `foreach`, `history`, `if`, `list`, `proc`,
`regexp`, `regsub`, `set`, `string match`, `switch`, `trace`, `uplevel`, `while`.

### Practice 2: Always end options

Some commands accept options like `-start`, `-all` or `-glob`. So that input cannot inject
options, always end the options with `--`, after the last option or as the only option if none are
used. From the Tcl documentation: `--` marks the end of options. The argument following this one
will not be treated as an option even if it starts with a `-`.

```tcl
# BAD:
switch $variable {}
switch -glob [HTTP::host] {}
regexp {[0-7]} $string
regexp -all -inline {\S+} $string
regsub -all {\<foo\>} $string bar string
```

```tcl
# good:
switch -- $variable {}
switch -glob -- [HTTP::host] {}
regexp -- {[0-7]} $string
regexp -all -inline -- {\S+} $string
regsub -all -- {\<foo\>} $string bar string
```

At least for these commands options must be ended, even when no options are used: `switch`,
`regexp`, `regsub`, `unset`, `table`, `class`.

### Practice 3: Understand input control to determine criticality

How critical a finding is depends on, among other factors, who controls the input. Categorizing
inputs helps to prioritize validation and sanitization.

1. **Literals and internally controlled variables (least critical).** Values hardcoded by the
   developer (e.g. `set limit 1000`) or variables strictly managed by the iRule's own logic
   (counters, internal state flags) that are not derived from external runtime sources. Lowest
   risk of direct external injection; the main concern is developer error leading to flawed logic.
   Focus on sound design and correct implementation.
2. **Variables with a fixed, well-defined format (moderately critical).** Inputs derived from
   protocols through commands with a predictable format, strictly typed or with a limited set of
   values (an IPv4 address, a port number, an HTTP method such as `GET`, `POST`, `HEAD`). The
   format is constrained but the value is still externally controlled and can be unexpected. Know
   the possible values and check them (IP address/range/CIDR matching, numeric range checks,
   comparison against a list of good values). Prefer allowlisting, and safely handle inputs that are
   formally valid but contextually problematic.
3. **Variables with free format and content (most critical).** Inputs where an external source has
   significant, often complete, control over content, length and structure (HTTP headers, URL path
   and query parameters, POST body, payload data, DNS labels). These are the primary vectors for
   code, command and option injection. Treat them as untrusted by default and validate in layers:
   - be aware of Tcl substitution behaviour,
   - check length, character set and expected patterns,
   - sanitize or encode for the context before using the data in other commands or queries, or
     when displaying or logging it,
   - prefer allowlisting of characters, patterns and values over denylisting.
