use rstcl::TokenType;
use std::iter;
use serde_json::json;
use std::os::raw::c_int;


pub mod irule_data;
pub mod messages;
pub mod rstcl;
pub mod rules;
pub mod sarif;
pub mod tmconf;
use messages::Message;
use irule_data::*;
mod tcl_ffi;
use tcl_ffi as tcl;



/// Word operators of iRule expressions (Tcl 8.4.6 plus the iRule additions).
const IRULE_WORD_OPERATORS: &[&str] = &[
    "and", "contains", "ends_with", "eq", "equals", "matches", "matches_glob", "matches_regex", "ne", "not", "or",
    "starts_with",
];

/// What a scan reports. The defaults report everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanOptions {
    /// Suppress findings of type "warning".
    pub no_warn: bool,
    /// Leave out scripts without findings.
    pub exclude_empty_findings: bool,
    /// Suppress "command is unknown" warnings.
    pub exclude_unknown_commands: bool,
    /// Suppress warnings about commands named in security advisories.
    pub exclude_advisories: bool,
    /// Report findings that "# irulescan: ignore" comments suppress.
    pub no_suppressions: bool,
    /// Add the list of suppressed findings ("suppressed") to every result entry.
    pub show_suppressed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Dangerous,
}

/// What the checks produce; the line is added once the whole text is known.
struct Hit<'a> {
    severity: Severity,
    message: Message,
    location: &'a str,
    context: &'a str,
    /// (comment line, reason) of the directive that suppresses it
    suppressed_by: Option<(&'a str, &'a str)>,
}

fn warn<'a>(scope: &Scope<'a>, context: &'a str, message: Message, location: &'a str) -> Hit<'a> {
    Hit { severity: Severity::Warning, message, location, context, suppressed_by: scope.suppression(message) }
}

fn danger<'a>(scope: &Scope<'a>, context: &'a str, message: Message, location: &'a str) -> Hit<'a> {
    Hit { severity: Severity::Dangerous, message, location, context, suppressed_by: scope.suppression(message) }
}

/// Code that is not scanned; such a finding is never suppressed.
fn unscanned<'a>(context: &'a str, location: &'a str) -> Hit<'a> {
    let message = messages::UNPARSABLE_CODE;
    Hit { severity: Severity::Dangerous, message, location, context, suppressed_by: None }
}

/// A "# irulescan: ignore <rule>[, <rule>...] [-- reason]" comment line.
#[derive(Clone, Debug, PartialEq)]
struct Directive<'a> {
    rules: Vec<&'static rules::Rule>,
    all: bool,
    /// The comment line, without surrounding white space.
    comment: &'a str,
    reason: &'a str,
}

/// The directives that apply to a command: its own and those of the commands it is part of.
#[derive(Clone, Debug, Default)]
struct Scope<'a> {
    directives: Vec<Directive<'a>>,
}

impl<'a> Scope<'a> {
    /// The directive that suppresses findings with this message, as (comment, reason).
    fn suppression(&self, message: Message) -> Option<(&'a str, &'a str)> {
        if !message.rule.suppressible {
            return None;
        }
        self.directives
            .iter()
            .find(|d| d.all || d.rules.iter().any(|rule| rule.name == message.rule.name))
            .map(|d| (d.comment, d.reason))
    }

    fn with(&self, own: Vec<Directive<'a>>) -> std::borrow::Cow<'_, Scope<'a>> {
        if own.is_empty() {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut directives = self.directives.clone();
        directives.extend(own);
        std::borrow::Cow::Owned(Scope { directives })
    }
}

/// `s` without `prefix`, compared ASCII case-insensitively.
fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

const BLANKS: [char; 2] = [' ', '\t'];

/// The directive on one comment line. A line of another shape has no effect, an unknown rule
/// name neither (the finding stays visible).
fn parse_directive(line: &str) -> Option<Directive<'_>> {
    let comment = line.trim_matches(|c: char| c.is_ascii_whitespace());
    let text = comment.strip_prefix('#')?.trim_start_matches('#').trim_start_matches(BLANKS);
    let text = strip_prefix_ignore_case(text, "irulescan:")?.trim_start_matches(BLANKS);
    let text = strip_prefix_ignore_case(text, "ignore")?;
    if !text.starts_with(BLANKS) {
        return None;
    }
    let bytes = text.as_bytes();
    let is_blank = |at: usize| bytes.get(at).is_none_or(|b| matches!(b, b' ' | b'\t'));
    let separator = text.match_indices("--").map(|(at, _)| at).find(|&at| is_blank(at.wrapping_sub(1)) && is_blank(at + 2));
    let (names, reason) = match separator {
        Some(at) => (&text[..at], text[at + 2..].trim_matches(BLANKS)),
        None => (text, ""),
    };
    let names: Vec<&str> = names.split([',', ' ', '\t']).filter(|name| !name.is_empty()).collect();
    if names.is_empty() {
        return None;
    }
    let all = names.iter().any(|name| name.eq_ignore_ascii_case("all"));
    let rules = names.iter().filter_map(|name| rules::by_name(name)).collect();
    Some(Directive { rules, all, comment, reason })
}

/// Does the comment start on the line where `previous` ended after a ";"? Tcl gives such a
/// comment to the next command, but it is written for the previous one.
fn is_trailing(previous: &rstcl::TclParse, comment: &str, segment: &str) -> bool {
    let Some(command) = previous.command.filter(|c| !c.ends_with('\n')) else { return false };
    let (Some(start), Some(comment_start)) = (offset_in(segment, command), offset_in(segment, comment)) else {
        return false;
    };
    segment.get(start + command.len()..comment_start).is_some_and(|between| !between.contains('\n'))
}

/// The directives of each command of a parsed segment: comment lines before it, and a comment
/// after a ";" on the line where it ends.
fn command_directives<'a>(parses: &[rstcl::TclParse<'a>], segment: &'a str) -> Vec<Vec<Directive<'a>>> {
    let mut directives: Vec<Vec<Directive<'a>>> = parses.iter().map(|_| vec![]).collect();
    for (k, parse) in parses.iter().enumerate() {
        let Some(comment) = parse.comment else { continue };
        let trailing = k > 0 && is_trailing(&parses[k - 1], comment, segment);
        for (i, line) in comment.lines().enumerate() {
            if let Some(directive) = parse_directive(line) {
                directives[if i == 0 && trailing { k - 1 } else { k }].push(directive);
            }
        }
    }
    directives
}

/// A finding in the scanned text. `location` and `context` are slices of that text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding<'a> {
    pub severity: Severity,
    pub message: Message,
    /// The token that triggered the finding (JSON "issue_location").
    pub location: &'a str,
    /// The command that contains it, as written.
    pub context: &'a str,
    /// 1-based line of the first byte of `location`.
    pub line: usize,
    /// The comment that suppresses the finding, if one does.
    pub suppressed_by: Option<Suppression<'a>>,
    /// Name of the iRule object in a BIG-IP configuration file.
    pub object: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suppression<'a> {
    /// The text of the suppression comment line.
    pub comment: &'a str,
    /// 1-based line of the comment.
    pub line: usize,
    pub reason: &'a str,
}

#[derive(Clone)]
enum Code {
    Block,
    Expr,
    Literal,
    Normal,
    SwitchBody,
    SwitchBodyRegex,
    /// The body of a rule object: iRule code and properties.
    RuleBody,
}

fn check_literal<'a>(ctx: &'a str, token: &rstcl::TclToken<'a>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let token_str = token.val;
    assert!(token_str.len() > 0);
    return if token_str.chars().nth(0) == Some('{') {
        vec![]
    } else if token_str.contains('$') {
        if token_str.chars().nth(0) == Some('"') {
            vec![danger(scope, ctx, messages::LITERAL_EXPECTED_DOLLAR_QUOTES, token_str)]
        } else {
            vec![danger(scope, ctx, messages::LITERAL_EXPECTED_DOLLAR_NO_QUOTES, token_str)]
        }
    } else if token_str.contains('[') {
        if token_str.chars().nth(0) == Some('"') {
            vec![danger(scope, ctx, messages::LITERAL_EXPECTED_BRACKET_QUOTES, token_str)]
        } else {
            vec![danger(scope, ctx, messages::LITERAL_EXPECTED_BRACKET_NO_QUOTES, token_str)]
        }
    } else {
        vec![]
    };
}

// Does this variable only contain safe characters?
// Only used by is_safe_val
fn is_safe_var(token: &rstcl::TclToken) -> bool {
    assert!(token.ttype == TokenType::Variable);
    return false;
}

// Does the return value of this function only contain safe characters?
// Only used by is_safe_val.
fn is_safe_cmd(token: &rstcl::TclToken) -> bool {
    let string = token.val;
    assert!(string.starts_with("[") && string.ends_with("]"));
    let script = &string[1..string.len() - 1];
    let parses = rstcl::parse_script(script);
    // Empty script
    if parses.len() == 0 {
        return true;
    }
    let token_strs: Vec<&str> = parses[0].tokens.iter().map(|e| e.val).collect();
    return match &token_strs[..] {
        ["llength", _] | ["clock", "seconds"] | ["info", "exists", ..] | ["catch", ..] => true,
        _ => false,
    };
}

// Check whether a value can ever cause or assist in any security flaw i.e.
// whether it may contain special characters.
// We do *not* concern ourselves with vulnerabilities in sub-commands. That
// should happen elsewhere.
fn is_safe_val(token: &rstcl::TclToken) -> bool {
    assert!(token.val.len() > 0);
    for tok in token.iter() {
        let is_safe = match tok.ttype {
            TokenType::Variable => is_safe_var(tok),
            TokenType::Command => is_safe_cmd(tok),
            _ => true,
        };
        if !is_safe {
            return false;
        }
    }
    return true;
}

/// Printable ASCII and white space: the characters BIG-IP accepts in an iRule.
fn is_allowed_character(ch: char) -> bool {
    matches!(ch, '\u{0020}'..='\u{007E}' | '\t' | '\n' | '\r')
}

/// One finding per token (and sub-token) with characters outside printable ASCII and white space.
fn check_token_characters<'a>(ctx: &'a str, token: &rstcl::TclToken<'a>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let mut warnings = Vec::new();
    if !token.val.chars().all(is_allowed_character) {
        warnings.push(warn(scope, ctx, messages::NON_STANDARD_ASCII_CHARS, token.val));
    }
    for sub_token in token.tokens.iter() {
        warnings.extend(check_token_characters(ctx, sub_token, scope));
    }
    warnings
}

/// The finding for a literal pattern that does not compile with the flags of its command, with
/// the reason Tcl gives.
fn check_regex<'a>(ctx: &'a str, word: &'a str, pattern: Option<Vec<u8>>, flags: c_int, scope: &Scope<'a>) -> Option<Hit<'a>> {
    let reduced = reduce_counts(&pattern?, flags & tcl::TCL_REG_EXPANDED != 0);
    if regex_parse_cost(&reduced, flags & tcl::TCL_REG_EXPANDED != 0) > MAX_REGEX_PARSE_COST {
        return None;
    }
    let error = regex_error(&reduced, flags)?;
    Some(warn(scope, ctx, messages::invalid_regex(&error)?, word))
}

/// Highest `regex_parse_cost` of a pattern that is checked. The slowest patterns at this cost
/// take under a second (measured: 0.9 s for an alternation of 7,000 words in a group with a
/// quantifier, 0.7 s for 15 nested groups with a quantifier); flat patterns are checked up to
/// `rstcl::MAX_REGEX_PATTERN`.
const MAX_REGEX_PARSE_COST: u64 = 1 << 17;

/// An estimate of the time the engine takes to parse `pattern`: every byte counts 1, and twice
/// as much for each group with a quantifier (`*`, `+`, `{`) it is in after the first; the
/// engine copies the content of such a group, so nested ones cost exponentially. Escapes,
/// bracket expressions and comments of -expanded are skipped, like the engine skips them; where
/// this reading is wrong the estimate is too high rather than too low.
fn regex_parse_cost(pattern: &[u8], expanded: bool) -> u64 {
    let expanded = expanded || (pattern.starts_with(b"(?") && pattern[2..].iter().take_while(|b| b.is_ascii_alphabetic()).any(|&b| b == b'x'));
    // the structure: open and close parentheses at their positions, everything else skipped
    let mut parens: Vec<(usize, bool)> = vec![];
    let mut at = 0;
    while at < pattern.len() {
        match pattern[at] {
            b'\\' => at += 1,
            b'(' => parens.push((at, true)),
            b')' => parens.push((at, false)),
            b'#' if expanded => {
                while at < pattern.len() && pattern[at] != b'\n' {
                    at += 1;
                }
            }
            b'[' => {
                at += 1;
                if pattern.get(at) == Some(&b'^') {
                    at += 1;
                }
                // a ] right after the open bracket is part of the expression
                if pattern.get(at) == Some(&b']') {
                    at += 1;
                }
                while at < pattern.len() && pattern[at] != b']' {
                    match (pattern[at], pattern.get(at + 1)) {
                        (b'\\', _) => at += 1,
                        (b'[', Some(&kind @ (b':' | b'=' | b'.'))) => {
                            let close = [kind, b']'];
                            at = pattern[at + 2..].windows(2).position(|w| w == close).map_or(pattern.len(), |p| at + 2 + p + 1);
                        }
                        _ => {}
                    }
                    at += 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    // which groups have a quantifier after their close parenthesis
    let mut quantified = vec![false; pattern.len()];
    let mut open = vec![];
    for &(position, is_open) in &parens {
        if is_open {
            open.push(position);
        } else if let Some(start) = open.pop() {
            quantified[start] = matches!(pattern.get(position + 1), Some(b'*' | b'+' | b'{'));
        }
    }
    // the cost of each byte from the number of quantified groups it is in
    let mut cost: u64 = 0;
    let mut depth: u32 = 0;
    let mut stack = vec![];
    let mut next = parens.iter().peekable();
    for (i, _) in pattern.iter().enumerate() {
        if let Some(&&(position, is_open)) = next.peek() {
            if position == i {
                next.next();
                if is_open {
                    stack.push(quantified[i]);
                    depth += u32::from(quantified[i]);
                } else if let Some(was) = stack.pop() {
                    depth -= u32::from(was);
                }
            }
        }
        cost = cost.saturating_add(1u64 << depth.saturating_sub(1).min(62));
    }
    cost
}

/// Texts appended to a pattern so that the engine stops with a parse error after it: the
/// newline ends a comment of -expanded, then an open bracket expression (EBRACK), a quantifier
/// without an operand (BADRPT), a close parenthesis (EPAREN when no group is open, else EBRACK
/// after it), and `q`, which makes a backslash at the end an unknown escape (EESCAPE).
const PROBE_BRACKET: &[u8] = b"\n[";
const PROBE_QUANTIFIER: &[u8] = b"\n(*";
const PROBE_CLOSE: &[u8] = b"\n)\n[";
const PROBE_ESCAPE: &[u8] = b"q\n[";
const TCL_REGEX_EPAREN: &str = "couldn't compile regular expression pattern: parentheses () not balanced";
const TCL_REGEX_EESCAPE: &str = "couldn't compile regular expression pattern: invalid escape \\ sequence";

/// The error Tcl reports when it compiles `pattern` (counts already reduced), without
/// compiling a pattern that compiles.
///
/// The engine decides what a pattern means (an escaped brace, a bracket expression, a comment
/// of -expanded, `***=`), so Tcl compiles it, the scanner does not parse it. But the text is
/// untrusted, and compiling a valid pattern can take minutes: the stages after parsing are slow
/// for many groups, quantified groups and alternatives (a pattern of 625 bytes, `(a*)*` 125
/// times, takes longer than 5 seconds). Those stages run only for a pattern without an error.
/// So the pattern is first compiled with each `PROBE_` text after it: the engine parses from
/// left to right and stops at the first error, which is then either one in the pattern (the
/// same with both texts) or the probe's own. When both probes find their own error, the pattern
/// parses up to its end, and two more probes find the errors that only its end shows: a group
/// that is still open and a backslash that escapes nothing. Only a pattern found to have an
/// error is compiled as it is, for Tcl's own reason, and its compile stops at that error. When
/// a probe compiles without error, the text after the pattern was not parsed as regular
/// expression (`***=`, an open `(?#` comment), and the pattern is not checked.
fn regex_error(pattern: &[u8], flags: c_int) -> Option<String> {
    let probe = |suffix: &[u8]| rstcl::regex_compile_error(&[pattern, suffix].concat(), flags);
    let (Some(bracket), Some(quantifier)) = (probe(PROBE_BRACKET), probe(PROBE_QUANTIFIER)) else { return None };
    if bracket != quantifier {
        // \c takes the next character, whatever it is: probe with the c turned into q
        let head = match pattern.strip_suffix(b"c") {
            Some(head) if head.ends_with(b"\\") => head,
            _ => pattern,
        };
        let escape = rstcl::regex_compile_error(&[head, PROBE_ESCAPE].concat(), flags);
        let open_group = probe(PROBE_CLOSE).is_some_and(|error| error != TCL_REGEX_EPAREN);
        if escape.as_deref() != Some(TCL_REGEX_EESCAPE) && !open_group {
            return None;
        }
    }
    rstcl::regex_compile_error(pattern, flags)
}

/// The pattern with every valid repetition count `{m}`, `{m,}`, `{m,n}` made 0 or 1: a count
/// of 0 stays 0, any other becomes 1. A bound that does not compile stays one that does not
/// compile: a count above 255 stays as written, {5,3} becomes {1,0}. Only text in the shape of
/// a bound changes, and only its digits; where the engine reads it as literal text (an escaped
/// brace, a bracket expression) it stays literal text without a digit next to a `-`. With
/// -expanded, white space between the digits is skipped as the engine skips it.
fn reduce_counts(pattern: &[u8], expanded: bool) -> Vec<u8> {
    const MAX: u32 = 255;
    let mut out = Vec::with_capacity(pattern.len());
    let mut at = 0;
    while at < pattern.len() {
        if pattern[at] != b'{' {
            out.push(pattern[at]);
            at += 1;
            continue;
        }
        // {digits[,[digits]]}, with white space anywhere inside when expanded
        let mut i = at + 1;
        let number = |i: &mut usize| -> Option<u32> {
            let mut value: Option<u32> = None;
            while let Some(&b) = pattern.get(*i) {
                match b {
                    b'0'..=b'9' => value = Some(value.unwrap_or(0).saturating_mul(10).saturating_add(u32::from(b - b'0'))),
                    b' ' | b'\t' | b'\n' | b'\r' if expanded => {}
                    _ => break,
                }
                *i += 1;
            }
            value
        };
        let bound = number(&mut i).and_then(|m| match pattern.get(i) {
            Some(b'}') => Some((m, Some(m), false, i)),
            Some(b',') => {
                i += 1;
                let n = number(&mut i);
                (pattern.get(i) == Some(&b'}')).then_some((m, n, true, i))
            }
            _ => None,
        });
        let Some((m, n, range, close)) = bound else {
            out.push(b'{');
            at += 1;
            continue;
        };
        if m > MAX || n.is_some_and(|n| n > MAX) {
            out.extend_from_slice(&pattern[at..=close]);
        } else {
            let small = |v: u32| if v == 0 { "0" } else { "1" };
            let text = match n {
                _ if !range => format!("{{{}}}", small(m)),
                Some(n) if m > n => "{1,0}".to_string(),
                Some(n) => format!("{{{},{}}}", small(m), small(n)),
                None => format!("{{{},}}", small(m)),
            };
            out.extend_from_slice(text.as_bytes());
        }
        at = close + 1;
    }
    out
}

/// The value of a word without variable or command substitution: its text after backslash
/// substitution, as Tcl hands it to the command. None for a word with a substitution.
fn literal_value(token: &rstcl::TclToken) -> Option<Vec<u8>> {
    match token.ttype {
        TokenType::Text => Some(token.val.as_bytes().to_vec()),
        TokenType::Bs => rstcl::backslash_subst(token.val),
        TokenType::SimpleWord | TokenType::Word | TokenType::SubExpr => {
            let mut value = vec![];
            for part in &token.tokens {
                value.extend(literal_value(part)?);
            }
            Some(value)
        }
        _ => None,
    }
}

/// The value of an element of a braced list as written: braces keep the text as it is, other
/// elements get backslash substitution only (a list has no variable or command substitution).
fn list_element_value(element: &str) -> Option<Vec<u8>> {
    if let Some(inner) = element.strip_prefix('{').and_then(|e| e.strip_suffix('}')) {
        return Some(inner.as_bytes().to_vec());
    }
    rstcl::backslash_subst(element.strip_prefix('"').and_then(|e| e.strip_suffix('"')).unwrap_or(element))
}

/// The option of `table` that `word` names, as Tcl_GetIndexFromObj finds it: the exact name, or
/// with `prefixes` a unique prefix of one.
fn tcl_option<'t>(word: &[u8], table: &[&'t str], prefixes: bool) -> Option<&'t str> {
    if let Some(exact) = table.iter().find(|option| option.as_bytes() == word) {
        return Some(exact);
    }
    let mut candidates = table.iter().filter(|option| prefixes && !word.is_empty() && option.as_bytes().starts_with(word));
    match (candidates.next(), candidates.next()) {
        (Some(option), None) => Some(option),
        _ => None,
    }
}

/// Where the options of a command end, as Tcl reads them: up to the first word that does not
/// start with "-" (a word with a substitution counts as such) or after "--". `apply` is given
/// each option and its position and returns how many argument words it takes; None stops
/// the search (Tcl raises an error for the command).
fn options_end(tokens: &[rstcl::TclToken], table: &[&str], prefixes: bool, mut apply: impl FnMut(&str, usize) -> Option<usize>) -> Option<usize> {
    let mut i = 1;
    while let Some(token) = tokens.get(i) {
        let Some(word) = literal_value(token).filter(|word| word.starts_with(b"-")) else { break };
        let option = tcl_option(&word, table, prefixes)?;
        if option == "--" {
            return Some(i + 1);
        }
        i += 1 + apply(option, i)?;
    }
    Some(i)
}

/// The value of `word` as Tcl 8.4.6 reads an integer (strtoul with base 0): white space around
/// it, a sign, and decimal digits, octal digits after a 0 or hex digits after 0x.
fn tcl_integer(word: &[u8]) -> Option<i64> {
    let is_space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
    let start = word.iter().position(|b| !is_space(b))?;
    let end = word.iter().rposition(|b| !is_space(b))? + 1;
    let text = &word[start..end];
    let (negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let (digits, radix) = match digits {
        [b'0', b'x' | b'X', hex @ ..] => (hex, 16),
        [b'0', octal @ ..] if !octal.is_empty() => (octal, 8),
        decimal => (decimal, 10),
    };
    if digits.is_empty() || !digits.iter().all(|&b| char::from(b).is_digit(radix)) {
        return None;
    }
    let value = i64::from_str_radix(std::str::from_utf8(digits).ok()?, radix).ok()?;
    Some(if negative { -value } else { value })
}

/// Does Tcl_GetIntFromObj of Tcl 8.4.6 accept `word`: an integer of 32 bits.
fn is_tcl_int(word: &[u8]) -> bool {
    tcl_integer(word).is_some_and(|value| i32::try_from(value).is_ok())
}

/// Does TclGetIntForIndex of Tcl 8.4.6 accept `word`: an integer, "end" or a prefix of it, or
/// "end-" and an integer.
fn is_tcl_index(word: &[u8]) -> bool {
    match word.strip_prefix(b"end-") {
        Some(offset) => is_tcl_int(offset),
        None => tcl_integer(word).is_some() || (!word.is_empty() && b"end".starts_with(word)),
    }
}

/// Compile flags of the regexp and regsub switches.
fn regexp_flags(option: &str) -> c_int {
    match option {
        "-nocase" => tcl::TCL_REG_NOCASE,
        "-expanded" => tcl::TCL_REG_EXPANDED,
        "-line" => tcl::TCL_REG_NEWLINE,
        "-linestop" => tcl::TCL_REG_NLSTOP,
        "-lineanchor" => tcl::TCL_REG_NLANCH,
        _ => 0,
    }
}

/// Findings for the literal regular expressions of `regexp`, `regsub`, `lsearch -regexp` and
/// `switch -regexp` that do not compile. Options are read as Tcl 8.4.6 reads them; a command
/// with an option Tcl does not know raises another error first and is not checked.
fn check_regex_patterns<'a>(ctx: &'a str, tokens: &[rstcl::TclToken<'a>], scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let word = |i: usize| tokens.get(i);
    let mut hits = vec![];
    match tokens.first().map(|t| t.val) {
        Some(name @ ("regexp" | "regsub")) => {
            let mut table = vec!["-all", "-expanded", "-line", "-linestop", "-lineanchor", "-nocase", "-start", "--"];
            if name == "regexp" {
                table.extend(["-about", "-indices", "-inline"]);
            }
            let mut flags = tcl::TCL_REG_ADVANCED;
            let end = options_end(tokens, &table, false, |option, at| {
                flags |= regexp_flags(option);
                // Tcl reads the index of -start before it compiles the pattern
                if option == "-start" && word(at + 1).and_then(literal_value).is_some_and(|index| !is_tcl_int(&index)) {
                    return None;
                }
                Some(usize::from(option == "-start"))
            });
            if let Some(pattern) = end.and_then(word) {
                hits.extend(check_regex(ctx, pattern.val, literal_value(pattern), flags, scope));
            }
        }
        // lsearch ?options? list pattern: every word before the last two is an option
        Some("lsearch") if tokens.len() >= 3 => {
            const TABLE: &[&str] = &[
                "-all", "-ascii", "-decreasing", "-dictionary", "-exact", "-glob", "-increasing", "-inline", "-integer",
                "-not", "-real", "-regexp", "-sorted", "-start",
            ];
            let last_option = tokens.len() - 3;
            let mut regexp = false;
            let mut i = 1;
            while i <= last_option {
                let Some(option) = literal_value(&tokens[i]).and_then(|w| tcl_option(&w, TABLE, true)) else { return hits };
                match option {
                    "-regexp" => regexp = true,
                    "-exact" | "-glob" | "-sorted" => regexp = false,
                    "-start" if i + 1 > last_option => return hits,
                    // a literal index that is not one is an error before the pattern is compiled
                    "-start" if literal_value(&tokens[i + 1]).is_some_and(|index| !is_tcl_index(&index)) => return hits,
                    "-start" => i += 1,
                    _ => {}
                }
                i += 1;
            }
            if regexp {
                let pattern = &tokens[tokens.len() - 1];
                hits.extend(check_regex(ctx, pattern.val, literal_value(pattern), tcl::TCL_REG_ADVANCED | tcl::TCL_REG_NOSUB, scope));
            }
        }
        Some("switch") => {
            let mut regexp = false;
            let end = options_end(tokens, &["-exact", "-glob", "-regexp", "--"], true, |option, _| {
                regexp = option == "-regexp";
                Some(0)
            });
            let Some(end) = end.filter(|_| regexp) else { return hits };
            let flags = tcl::TCL_REG_ADVANCED | tcl::TCL_REG_NOSUB;
            // the patterns, without a last "default", which is not compiled
            let patterns = |count: usize, value: &dyn Fn(usize) -> Option<Vec<u8>>| -> Vec<usize> {
                (0..count)
                    .step_by(2)
                    .filter(|&k| !(k + 2 == count && value(k).as_deref() == Some(b"default".as_slice())))
                    .collect()
            };
            match &tokens[(end + 1).min(tokens.len())..] {
                // one braced word: a list of patterns and bodies
                [body] if body.val.starts_with('{') && body.val.ends_with('}') && body.val.len() >= 2 => {
                    let parses = rstcl::parse_script(&body.val[1..body.val.len() - 1]);
                    if parses.iter().any(|parse| parse.error.is_some()) {
                        return hits;
                    }
                    let elements: Vec<&rstcl::TclToken> = parses.iter().flat_map(|parse| parse.tokens.iter()).collect();
                    if elements.len() % 2 != 0 {
                        return hits;
                    }
                    for k in patterns(elements.len(), &|k| list_element_value(elements[k].val)) {
                        hits.extend(check_regex(ctx, elements[k].val, list_element_value(elements[k].val), flags, scope));
                    }
                }
                // patterns and bodies as separate words
                words if words.len() >= 2 && words.len() % 2 == 0 => {
                    for k in patterns(words.len(), &|k| literal_value(&words[k])) {
                        hits.extend(check_regex(ctx, words[k].val, literal_value(&words[k]), flags, scope));
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
    hits
}

/// Findings for the literal right operands of `matches_regex` in a parsed expression that do
/// not compile. BIG-IP does not raise an error for them, the operator is false.
fn check_matches_regex<'a>(ctx: &'a str, expression: &rstcl::TclToken<'a>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    expression
        .iter()
        .filter_map(|t| match t.tokens.as_slice() {
            [operator, _, pattern] if t.ttype == TokenType::SubExpr && operator.ttype == TokenType::Operator && operator.val == "matches_regex" => {
                // compiled like regexp does: BIG-IP accepts a back reference here (measured on 21.1.0.4)
                check_regex(ctx, pattern.val, literal_value(pattern), tcl::TCL_REG_ADVANCED, scope)
            }
            _ => None,
        })
        .collect()
}

fn check_command<'a>(ctx: &'a str, tokens: &Vec<rstcl::TclToken<'a>>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let mut results = vec![];
    // Argument text by position; a missing argument reads as "" so that a truncated
    // command ends up as "badly formed" instead of an out of bounds access.
    let arg = |i: usize| -> &'a str { tokens.get(i).map(|t| t.val).unwrap_or("") };

    for token in tokens.iter() {
        results.extend(check_token_characters(ctx, token, scope));
    }

    // First check all subcommands which will be substituted
    for tok in tokens.iter() {
        for subtok in tok.iter().filter(|t| t.ttype == TokenType::Command) {
            results.extend(scan_command(subtok.val, scope));
        }
    }
    // The empty command (caused by e.g. `[]`, `;;`, last parse in a script)
    if tokens.len() == 0 {
        return results;
    }
    // Now check if the command name itself isn't a literal
    if check_literal(ctx, &tokens[0], scope).len() > 0 {
        results.push(warn(scope, ctx, messages::NON_LITERAL_COMMAND, tokens[0].val));
        return results;
    }
    // A braced block as the first word: on its own after a blank or comment line, which BIG-IP
    // refuses. Its content is not scanned.
    if tokens[0].val.starts_with('{') {
        results.push(danger(scope, ctx, messages::BLOCK_WITHOUT_COMMAND, first_line(tokens[0].val)));
        return results;
    }
    // Commands a security advisory names as the vulnerable component
    for advisory in IRULE_ADVISORIES {
        if advisory.command == tokens[0].val && advisory.subcommand.is_none_or(|sub| arg(1) == sub) {
            let message = Message { rule: &rules::SECURITY_ADVISORY, text: advisory.message };
            results.push(warn(scope, ctx, message, tokens[0].val));
        }
    }
    results.extend(check_regex_patterns(ctx, tokens, scope));
    // Now check the command-specific interpretation of arguments etc
    let param_types = match tokens[0].val {
        // A rule object of a configuration file that was not recognised as one (text before it,
        // an indented export): its body is still iRule code. Other objects are not code.
        "ltm" | "gtm" if tokens.len() == 4 && arg(1) == "rule" => vec![Code::Literal, Code::Literal, Code::RuleBody],
        "rule" if tokens.len() == 3 => vec![Code::Literal, Code::RuleBody],
        // iRule when
        "when" => {
            // check <event_name> is part of IRULE_EVENTS
            if !IRULE_EVENTS.contains(&arg(1)) {
                results.push(warn(scope, ctx, messages::UNKNOWN_EVENT, arg(1)));
            }
            match tokens.len() {
                // when <event_name> [priority N] {}
                // when <event_name> [timing on|off] {}
                5 => vec![Code::Literal, Code::Literal, Code::Literal, Code::Block],
                // when <event_name> [timing on|off] [priority N] {}
                7 => vec![
                    Code::Literal,
                    Code::Literal,
                    Code::Literal,
                    Code::Literal,
                    Code::Literal,
                    Code::Block,
                ],
                // when <event_name> {}
                _ => vec![Code::Literal, Code::Block],
            }
        },
        // eval script
        "eval" => iter::repeat(Code::Block).take(tokens.len() - 1).collect(),
        // tcl8.4: catch script ?varName?
        "catch" => {
            let mut param_types = vec![Code::Block];
            if tokens.len() == 3 {
                let new_params: Vec<Code> =
                    iter::repeat(Code::Literal).take(tokens.len().saturating_sub(2)).collect();
                param_types.extend_from_slice(&new_params);
            }
            param_types
        }
        // expr [arg]+
        "expr" => tokens[1..].iter().map(|_| Code::Expr).collect(),
        // proc name args body
        "proc" => vec![Code::Literal, Code::Literal, Code::Block],
        // for init cond iter body
        "for" => vec![Code::Block, Code::Expr, Code::Block, Code::Block],
        // foreach varlist1 list1 ?varlist2 list2 ...? body
        "foreach" => {
            let mut param_types = vec![Code::Literal, Code::Normal];
            if tokens.len() > 4 {
                // foreach {i y} {a b c d} j {d e f g} { }
                let mut i = 2;
                while i < tokens.len() - 1 {
                    param_types.extend_from_slice(&vec![Code::Literal, Code::Normal]);
                    i = param_types.len() + 2;
                }
            }
            param_types.extend_from_slice(&vec![Code::Block]);
            param_types
        }
        // while cond body
        "while" => vec![Code::Expr, Code::Block],
        // if cond body [elseif cond body]* [else body]?
        "if" | "elseif" => {
            let mut param_types = vec![Code::Expr];
            let mut i = 2;
            while i < tokens.len() {
                param_types.extend_from_slice(&match arg(i) {
                    "then" => vec![Code::Literal],
                    "elseif" => {
                        if arg(i + 2) == "then" {
                            vec![Code::Literal, Code::Expr, Code::Literal, Code::Block]
                        } else {
                            vec![Code::Literal, Code::Expr, Code::Block]
                        }
                    }
                    "else" => vec![Code::Literal, Code::Block],
                    _ => vec![Code::Block],
                });
                i = param_types.len() + 1;
            }
            // a condition without a script after it: badly formed, so that the code it was
            // meant to guard is not silently left unscanned
            if !matches!(param_types.last(), Some(Code::Block)) {
                param_types.push(Code::Block);
            }
            param_types
        }
        // a command of its own only after a blank or comment line, which BIG-IP refuses
        "else" => vec![Code::Block],
        //list: list itself doesn't treat its arguments as anything in particular, but it does format them into items in a list. In a list, \ " and { operate the same way they do in Tcl. Tcl is designed this way so that a list is a properly-formatted command.
        //set: ( accesses a variable in an array.
        //string match: *, ?, [, and \ have special meaning.
        "after" => match arg(1) {
            "cancel" | "info" => {
                // after cancel|info 123
                // after cancel|info {123 987}
                // after cancel|info [list 12 34 56]
                if !(arg(1) == "cancel" && arg(2) == "-current") {
                    vec![Code::Literal, Code::Normal]
                } else {
                    // after cancel -current
                    vec![Code::Literal, Code::Literal]
                }
            }
            _ => match tokens.len() {
                // after <ms>
                2 => vec![Code::Normal],
                // after <ms> < script >
                3 => vec![Code::Normal, Code::Block],
                // after <ms> [-periodic] < script >
                _ => vec![Code::Normal, Code::Literal, Code::Block],
            },
        },
        // switch ?options? string pattern body ?pattern body …?
        //               options: -exact -glob -regexp --
        // switch -exact -glob -regexp --
        // switch -exact -glob -regexp -- string {switch_block}
        "switch" => {
            let mut options_terminated = false;
            let mut regex_mode = false;
            let mut i = 1;
            let mut param_types: Vec<Code> = vec![];
            while i < tokens.len() {
                match arg(i) {
                    "-exact" | "-glob" => {
                        param_types.extend_from_slice(&vec![Code::Literal]);
                        i += 1;
                    }
                    "-regexp" => {
                        param_types.extend_from_slice(&vec![Code::Literal]);
                        regex_mode = true;
                        i += 1;
                    }
                    "--" => {
                        param_types.extend_from_slice(&vec![Code::Literal]);
                        options_terminated = true;
                        i += 1;
                        break;
                    }
                    _ => {
                        break;
                    }
                };
            }
            if !options_terminated {
                results.push(danger(
                    scope,
                    ctx,
                    messages::MISSING_OPTIONS_TERMINATOR_SWITCH,
                    arg(i)
                ));
            }
            // patterns and bodies as separate words are substituted before switch sees them
            if (tokens.len() - i) != 2 {
                results.push(danger(scope, ctx, messages::DANGEROUS_SWITCH_BODY, arg(i)));
            }
            // the words after the string
            let rest = tokens.len().saturating_sub(i + 1);
            if rest >= 2 && rest % 2 == 0 {
                // string pattern body ?pattern body ...?: the bodies are code, "-" falls through
                param_types.push(Code::Normal);
                for body in (i + 2..tokens.len()).step_by(2) {
                    param_types.push(Code::Normal);
                    param_types.push(if arg(body) == "-" { Code::Normal } else { Code::Block });
                }
            } else if regex_mode {
                // If regex mode, the body's first parameter is a regex
                param_types.extend_from_slice(&vec![Code::Normal, Code::SwitchBodyRegex]);
            } else {
                // normal switch body
                param_types.extend_from_slice(&vec![Code::Normal, Code::SwitchBody]);
            }
            param_types
        }
        // class search [-index -name -value -element -all --] <class> <operator> <item>
        // class match [-index -name -value -element -all --] <item> <operator> <class>
        // class nextelement [-index -name -value --] <class> <search_id>
        // class element [-name -value --] <index> <class>
        "class" => {
            let tokens_total_len = match arg(1) {
                "search" | "match" => tokens.len().saturating_sub(3),
                _ => tokens.len().saturating_sub(2),
            };
            let mut options_terminated = match arg(1) {
                "search" | "match" | "nextelement" | "element" => false,
                _ => true,
            };
            let mut i = 2;
            while i < tokens_total_len {
                if arg(i) == "--" {
                    options_terminated = true;
                    break;
                }
                i += 1;
            }
            if !options_terminated {
                results.push(danger(
                    scope,
                    ctx,
                    messages::MISSING_OPTIONS_TERMINATOR_CLASS,
                    arg(i)
                ));
            }
            iter::repeat(Code::Normal).take(tokens.len() - 1).collect()
        }
        //unset -nocomplain -- var1 ?var2?
        "unset" => {
            let mut pos = 0;
            if arg(1) == "-nocomplain" {
                if arg(2) != "--" {
                    pos = 2;
                }
            } else if arg(1) != "--" {
                pos = 1;
            }
            if pos > 0 {
                results.push(danger(
                    scope,
                    ctx,
                    messages::MISSING_OPTIONS_TERMINATOR_UNSET,
                    arg(pos)
                ));
            }
            iter::repeat(Code::Normal).take(tokens.len() - 1).collect()
        }
        //regexp -about -expanded -indices -line -linestop -lineanchor -nocase -all -inline -start <index> --
        //regsub -all -expanded -line -linestop -lineanchor -nocase -start <index> --
        "regexp" | "regsub" => {
            let mut options_terminated = false;
            let mut i = 1;
            while i < tokens.len() {
                match arg(i) {
                    "-about" | "-all" | "-expanded" | "-indices" | "-inline" | "-line"
                    | "-lineanchor" | "-linestop" | "-nocase" => {
                        i += 1;
                    }
                    "-start" => {
                        i += 2;
                    }
                    "--" => {
                        options_terminated = true;
                        break;
                    }
                    _ => {
                        break;
                    }
                };
            }
            if !options_terminated {
                results.push(danger(
                    scope,
                    ctx,
                    messages::MISSING_OPTIONS_TERMINATOR_REGEXP,
                    arg(i)
                ));
            }
            iter::repeat(Code::Normal).take(tokens.len() - 1).collect()
        }
        // table set      [-notouch] [-subtable <name> | -georedundancy] [-mustexist|-excl] <key> <value> [<timeout> [<lifetime>]]
        // table add      [-notouch] [-subtable <name> | -georedundancy] <key> <value> [<timeout> [<lifetime>]]
        // table replace  [-notouch] [-subtable <name> | -georedundancy] <key> <value> [<timeout> [<lifetime>]]
        // table lookup   [-notouch] [-subtable <name> | -georedundancy] <key>
        // table incr     [-notouch] [-subtable <name> | -georedundancy] [-mustexist] <key> [<delta>]
        // table append   [-notouch] [-subtable <name> | -georedundancy] [-mustexist] <key>  <string>
        // table delete   [-subtable <name> | -georedundancy] <key>|-all
        // table timeout  [-subtable <name> | -georedundancy] [-remaining] <key>
        // table timeout  [-subtable <name> | -georedundancy] <key> [<value>]
        // table lifetime [-subtable <name> | -georedundancy] [-remaining] <key>
        // table lifetime [-subtable <name> | -georedundancy] <key> [<value>]
        // table keys -subtable <name> [-count|-notouch]
        "table" => {
            let mut options_terminated = false;
            let mut i = 1;
            while i < tokens.len() {
                match arg(i) {
                    "set" | "add" | "replace" | "lookup" | "incr" | "append" | "delete"
                    | "timeout" | "lifetime" | "-notouch" | "-georedundancy" | "-mustexist"
                    | "-count" | "-remaining" | "-excl" => {
                        i += 1;
                    }
                    "-subtable" => {
                        i += 2;
                    }
                    "keys" => {
                        options_terminated = true;
                        break;
                    }
                    "--" => {
                        options_terminated = true;
                        break;
                    }
                    _ => {
                        break;
                    }
                };
            }
            if !options_terminated {
                results.push(danger(
                    scope,
                    ctx,
                    messages::MISSING_OPTIONS_TERMINATOR_TABLE,
                    arg(i)
                ));
            }
            iter::repeat(Code::Normal).take(tokens.len() - 1).collect()
        }
        // default
        _ => {
            // Check if command is deprecated, unsupported, or unsafe
            if IRULE_COMMANDS_DEPRECATED.contains(&tokens[0].val) {
                results.push(warn(scope, ctx, messages::DEPRECATED_COMMAND, tokens[0].val));
            } else if IRULE_COMMANDS_UNSUPPORTED.contains(&tokens[0].val) {
                results.push(warn(scope, ctx, messages::UNSUPPORTED_COMMAND, tokens[0].val));
            } else if IRULE_COMMANDS_UNSAFE.contains(&tokens[0].val) {
                results.push(danger(scope, ctx, messages::UNSAFE_COMMAND, tokens[0].val));
            } else if IRULE_COMMANDS_NAMESPACED.contains(&tokens[0].val) {
                // pass
            } else if IRULE_COMMANDS.contains(&tokens[0].val) {
                // pass
            } else {
                results.push(warn(scope, ctx, messages::UNKNOWN_COMMAND, tokens[0].val));
            }

            iter::repeat(Code::Normal).take(tokens.len() - 1).collect()
        },
    };
    // A finding that points at a missing argument has nothing to show, "badly formed" covers it.
    results.retain(|hit| !hit.location.is_empty());
    if param_types.len() != tokens.len() - 1 {
        results.push(danger(scope, ctx, messages::BADLY_FORMED_COMMAND, tokens[0].val));
        return results;
    }
    for (param_type, param) in param_types.iter().zip(tokens[1..].iter()) {
        results.extend(match *param_type {
            Code::Block => check_block(ctx, param, scope),
            Code::RuleBody => check_rule_body(ctx, param, scope),
            Code::SwitchBody => check_switch_body(ctx, param, false, scope),
            Code::SwitchBodyRegex => check_switch_body(ctx, param, true, scope),
            Code::Expr => check_expr(ctx, param, scope),
            Code::Literal => check_literal(ctx, param, scope),
            Code::Normal => vec![],
        });
    }
    return results;
}

/// Scans a switch body (i.e. should be quoted) for danger
fn check_switch_body<'a>(ctx: &'a str, token: &rstcl::TclToken<'a>, regex_mode: bool, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let body_str = token.val;
    if !(body_str.starts_with("{") && body_str.ends_with("}")) {
        return vec![danger(scope, ctx, messages::DANGEROUS_UNSAFE_SWITCH_BODY, body_str)];
    }
    let script_str = &body_str[1..body_str.len() - 1];
    let mut all_results: Vec<Hit<'a>> = vec![];
    for parse_item in rstcl::parse_script(script_str) {
        if let Some(error) = &parse_item.error {
            all_results.push(unparsable(&parse_item, error));
        }
        for (i, inner_token) in parse_item.tokens.iter().enumerate() {
            if i % 2 == 0 || inner_token.val == "-" {
                // in regex mode a pattern may look like Tcl code, but switch reads it as a regex
                if !regex_mode {
                    all_results.extend(check_literal(ctx, inner_token, scope));
                }
            } else {
                // every 2nd token is a block unless it is a dash
                all_results.extend(check_block(ctx, inner_token, scope));
            }
        }
    }
    return all_results;
}

/// Scans a block (i.e. should be quoted) for danger. The commands of a braced block are not
/// covered by the directives of the command it belongs to.
fn check_block<'a>(ctx: &'a str, token: &rstcl::TclToken<'a>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let block_str = token.val;
    if !(block_str.starts_with("{") && block_str.ends_with("}")) {
        return vec![match is_safe_val(token) {
            true => warn(scope, ctx, messages::UNSAFE_CODE_BLOCK, block_str),
            false => danger(scope, ctx, messages::DANGEROUS_UNSAFE_CODE_BLOCK, block_str),
        }];
    }
    return scan_commands(&block_str[1..block_str.len() - 1], &Scope::default());
}

/// Scans the body of a rule object; its properties are not code.
fn check_rule_body<'a>(ctx: &'a str, token: &rstcl::TclToken<'a>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    match token.val.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        Some(body) => scan_rule_body(body),
        None => check_block(ctx, token, scope),
    }
}

/// Scans an expr (i.e. should be quoted) for danger
fn check_expr<'a>(ctx: &'a str, token: &rstcl::TclToken<'a>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let mut results = vec![];
    let expr_str = token.val;
    if !(expr_str.starts_with("{") && expr_str.ends_with("}")) {
        results.push(match is_safe_val(token) {
            true => warn(scope, ctx, messages::UNSAFE_EXPRESSION, expr_str),
            false => danger(scope, ctx, messages::DANGEROUS_UNSAFE_EXPRESSION, expr_str),
        });
        return results;
    };
    let expr_content_str = &expr_str[1..expr_str.len() - 1];
    let (parse_result, remaining) = rstcl::parse_expr(expr_content_str);
    if parse_result.tokens.len() != 1 || !remaining.is_empty() {
        // iRules only provide a few math functions, the parser names the one it does not know
        let unknown_function = parse_result.error.as_ref().and_then(|error| {
            let name = error.message.strip_prefix("unknown math function \"")?.split('"').next()?;
            // the parser stops at the name; the first occurrence can be part of a variable name
            if error.at.starts_with(name) {
                return Some(&error.at[..name.len()]);
            }
            let position = expr_content_str.find(name)?;
            Some(&expr_content_str[position..position + name.len()])
        });
        results.push(match unknown_function {
            Some(name) => warn(scope, ctx, messages::UNKNOWN_MATH_FUNCTION, name),
            None => warn(scope, ctx, messages::UNPARSABLE_EXPRESSION, expr_str),
        });
        return results;
    }
    // A function call is an operator token that is a name, but not one of the word operators.
    for function in parse_result.tokens[0].iter().filter(|t| {
        t.ttype == TokenType::Operator
            && t.val.starts_with(|c: char| c.is_ascii_alphabetic())
            && !IRULE_WORD_OPERATORS.contains(&t.val)
            && !IRULE_MATH_FUNCTIONS.contains(&t.val)
    }) {
        results.push(warn(scope, ctx, messages::UNKNOWN_MATH_FUNCTION, function.val));
    }
    results.extend(check_matches_regex(ctx, &parse_result.tokens[0], scope));
    for tok_in_expr in parse_result.tokens[0].iter().filter(|t| t.ttype == TokenType::Command) {
        results.extend(scan_command(tok_in_expr.val, scope));
    }
    return results;
}

/// Scans a TokenType::Command token (contained in '[]') for danger. Its commands are part of
/// the command that contains the substitution, so its directives apply to them.
fn scan_command<'a>(string: &'a str, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    assert!(string.starts_with("[") && string.ends_with("]"));
    return scan_commands(&string[1..string.len() - 1], scope);
}

/// Scans a sequence of commands for danger.
fn scan_commands<'a>(segment: &'a str, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    scan_commands_skipping(segment, &[], scope)
}

/// Scans the iRule code of a rule object, without its properties.
fn scan_rule_body<'a>(body: &'a str) -> Vec<Hit<'a>> {
    scan_commands_skipping(body, tmconf::RULE_PROPERTIES, &Scope::default())
}

/// One finding per line of the comment before a command with characters outside printable ASCII
/// and white space: BIG-IP refuses such a rule ("can't parse TCL script"), comments included.
/// A line is covered by the directives above it in the comment and on it; a first line that
/// trails the previous command (`trailing`, the directives of that command) by those.
fn check_comment_characters<'a>(comment: Option<&'a str>, trailing: Option<&[Directive<'a>]>, scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let mut above = vec![];
    let mut hits = vec![];
    for (i, line) in comment.into_iter().flat_map(|comment| comment.split('\n')).enumerate() {
        let trailing = trailing.filter(|_| i == 0);
        if trailing.is_none() {
            above.extend(parse_directive(line));
        }
        if !line.chars().all(is_allowed_character) {
            let line = trim_blanks(line);
            let own = trailing.map_or_else(|| above.clone(), <[Directive]>::to_vec);
            hits.push(warn(&scope.with(own), line, messages::NON_STANDARD_ASCII_CHARS, line));
        }
    }
    hits
}

/// Scans a sequence of commands, except those whose first word is one of `skip`.
fn scan_commands_skipping<'a>(segment: &'a str, skip: &[&str], scope: &Scope<'a>) -> Vec<Hit<'a>> {
    let parses = rstcl::parse_script(segment);
    let directives = command_directives(&parses, segment);
    let mut hits = vec![];
    for (k, parse) in parses.iter().enumerate() {
        let trailing = parse.comment.filter(|comment| k > 0 && is_trailing(&parses[k - 1], comment, segment));
        let previous = trailing.and_then(|_| directives.get(k - 1)).map(Vec::as_slice);
        hits.extend(check_comment_characters(parse.comment, previous, scope));
        let scope = scope.with(directives.get(k).cloned().unwrap_or_default());
        match &parse.error {
            Some(error) => hits.push(unparsable(parse, error)),
            None if parse.tokens.first().is_some_and(|word| skip.contains(&word.val)) => {}
            None => hits.extend(check_command(parse.command.unwrap_or(""), &parse.tokens, &scope)),
        }
    }
    hits
}

/// Longest iRule BIG-IP stores, in characters. Measured on BIG-IP 21.1.0.4: a rule definition
/// of 65,519 characters is stored, one of 65,520 is refused with "01070712:3: Max string size
/// exceeded during update of attribute:definition type:rule max:65520 received:65521".
const MAX_IRULE_CHARS: usize = 65_519;

fn trim_blanks(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_ascii_whitespace())
}

/// The first line of `text` that is not blank, without surrounding white space.
fn first_text_line(text: &str) -> Option<&str> {
    text.split('\n').map(trim_blanks).find(|line| !line.is_empty())
}

/// The directives in the comments before the first command of `segment` whose first word is
/// not one of `skip`, and before those commands: the ones that cover a whole rule.
fn leading_scope<'a>(segment: &'a str, skip: &[&str]) -> Scope<'a> {
    let mut directives = vec![];
    let mut rest = segment.trim_start();
    while !rest.is_empty() {
        let (parse, remaining) = rstcl::parse_command(rest);
        directives.extend(parse.comment.into_iter().flat_map(str::lines).filter_map(parse_directive));
        let skipped = parse.error.is_none() && parse.tokens.first().is_some_and(|word| skip.contains(&word.val));
        if !skipped || remaining.len() == rest.len() {
            break;
        }
        rest = remaining.trim_start();
    }
    Scope { directives }
}

/// The finding for an iRule file or a rule body that is longer than BIG-IP stores. The
/// definition is the text without the commands whose first word is one of `skip` (the
/// properties of a rule object) and without surrounding white space, counted in characters.
fn check_size<'a>(segment: &'a str, skip: &[&str]) -> Option<Hit<'a>> {
    // a character has at least one byte
    if trim_blanks(segment).len() <= MAX_IRULE_CHARS {
        return None;
    }
    let mut definition = String::with_capacity(segment.len());
    let mut first_line = None;
    let mut copied = 0;
    if !skip.is_empty() {
        for parse in rstcl::parse_script(segment) {
            let Some(command) = parse.command else { continue };
            let property = parse.error.is_none() && parse.tokens.first().is_some_and(|word| skip.contains(&word.val));
            match (property, offset_in(segment, command)) {
                (true, Some(start)) => {
                    definition.push_str(&segment[copied..start]);
                    copied = start + command.len();
                }
                _ if first_line.is_none() => first_line = first_text_line(parse.comment.unwrap_or(command)),
                _ => {}
            }
        }
    }
    definition.push_str(&segment[copied..]);
    if trim_blanks(&definition).chars().count() <= MAX_IRULE_CHARS {
        return None;
    }
    let line = first_line.or_else(|| first_text_line(segment))?;
    Some(warn(&leading_scope(segment, skip), line, messages::IRULE_TOO_LARGE, line))
}

/// The rule objects of a configuration file; nothing else in it is iRule code.
fn scan_tmconf(text: &str) -> Vec<(Hit<'_>, Option<&str>)> {
    let mut hits = vec![];
    for item in tmconf::items(text) {
        match item {
            tmconf::Item::Rule { name, body, .. } => {
                hits.extend(check_size(body, tmconf::RULE_PROPERTIES).map(|hit| (hit, Some(name))));
                hits.extend(scan_rule_body(body).into_iter().map(|hit| (hit, Some(name))));
            }
            tmconf::Item::Broken { header } => hits.push((unscanned(header, header), None)),
        }
    }
    hits
}

fn first_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or_default().trim_end()
}

/// Code that Tcl cannot parse is not scanned: the finding points where the parser gave up,
/// in the context of the first line of the failed command. Scanning continues after the failed
/// command (`rstcl::parse_command`), except after an open brace that is never closed: then the
/// rest of the text is the failed command, and nothing after the brace is scanned.
fn unparsable<'a>(parse: &rstcl::TclParse<'a>, error: &rstcl::ParseError<'a>) -> Hit<'a> {
    let context = first_line(parse.command.unwrap_or(error.at));
    let location = match first_line(error.at) {
        "" => context,
        at => at,
    };
    unscanned(context, location)
}

/// Tcl cannot read past a NUL byte: the text before it is scanned, the byte is a finding.
fn split_at_nul(script: &str) -> (&str, Option<Hit<'_>>) {
    let Some(nul) = script.find('\0') else { return (script, None) };
    let line_start = script[..nul].rfind('\n').map_or(0, |newline| newline + 1);
    let context = first_line(&script[line_start..]).trim_start();
    (&script[..nul], Some(unscanned(context, first_line(&script[nul..]))))
}

/// Byte offset of `part` in `base` when `part` is a slice of it.
fn offset_in(base: &str, part: &str) -> Option<usize> {
    let start = (part.as_ptr() as usize).checked_sub(base.as_ptr() as usize)?;
    (start + part.len() <= base.len()).then_some(start)
}

/// Line numbers of byte offsets, for texts of any size.
struct LineIndex {
    newlines: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        LineIndex { newlines: text.match_indices('\n').map(|(at, _)| at).collect() }
    }

    /// 1-based line of the byte at `offset`.
    fn line(&self, offset: usize) -> usize {
        self.newlines.partition_point(|&newline| newline < offset) + 1
    }
}

/// All findings in an iRule or a BIG-IP configuration file, in the order of the text.
pub fn scan(script: &str) -> Vec<Finding<'_>> {
    let lines = LineIndex::new(script);
    let (text, nul) = split_at_nul(script);
    let mut hits = match tmconf::is_tmconf(text) {
        true => scan_tmconf(text),
        false => check_size(script, &[]).into_iter().chain(scan_commands(text, &Scope::default())).map(|hit| (hit, None)).collect(),
    };
    hits.extend(nul.map(|hit| (hit, None)));
    hits.into_iter()
        .map(|(hit, object)| {
            let offset = offset_in(script, hit.location).or_else(|| offset_in(script, hit.context));
            debug_assert!(offset.is_some(), "{:?} is not part of the script", hit.location);
            Finding {
                severity: hit.severity,
                message: hit.message,
                location: hit.location,
                context: hit.context,
                line: offset.map_or(1, |at| lines.line(at)),
                suppressed_by: hit.suppressed_by.map(|(comment, reason)| Suppression {
                    comment,
                    line: offset_in(script, comment).map_or(1, |at| lines.line(at)),
                    reason,
                }),
                object,
            }
        })
        .collect()
}

/// The findings to report and the ones suppressed by comments.
#[derive(Debug, Default)]
pub struct Selection<'a> {
    pub reported: Vec<Finding<'a>>,
    pub suppressed: Vec<Finding<'a>>,
}

/// Applies the options to the findings of `scan`; the one place where findings are filtered.
/// The exclude options and --no-warn apply to suppressed findings too.
pub fn select<'a>(findings: Vec<Finding<'a>>, options: &ScanOptions) -> Selection<'a> {
    let wanted = |finding: &Finding| {
        let rule = finding.message.rule;
        !(options.exclude_unknown_commands && rule == &rules::UNKNOWN_COMMAND)
            && !(options.exclude_advisories && rule == &rules::SECURITY_ADVISORY)
            && !(options.no_warn && finding.severity == Severity::Warning)
    };
    let (suppressed, reported) =
        findings.into_iter().filter(wanted).partition(|finding| finding.suppressed_by.is_some() && !options.no_suppressions);
    Selection { reported, suppressed }
}

/// Is the newline at `newline` one that the former preprocessing joined with a `{` on the
/// next line? Returns the index of that `{`.
fn joined_brace(text: &str, newline: usize) -> Option<usize> {
    if newline > 0 && matches!(text.as_bytes()[newline - 1], b'\\' | b'{') {
        return None;
    }
    let rest = text[newline + 1..].trim_start();
    rest.starts_with('{').then(|| text.len() - rest.len())
}

/// The context as findings show it: one line, cut after 200 bytes. A newline, white space and
/// `{` read as " {", as they did when iRules were rewritten before scanning, so that contexts
/// stay what they were.
pub(crate) fn format_context(context: &str) -> String {
    const MAX_CONTEXT: usize = 200;
    let mut shown = String::with_capacity(context.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some(offset) = context[from..].find('\n') {
        let newline = from + offset;
        shown.push_str(&context[copied..newline]);
        match joined_brace(context, newline) {
            Some(brace) => {
                shown.push_str(" {");
                copied = brace + 1;
            }
            None => copied = newline + 1,
        }
        from = copied;
    }
    shown.push_str(&context[copied..]);
    if shown.len() > MAX_CONTEXT {
        // a cut inside a multi-byte character would panic
        shown.truncate(shown.floor_char_boundary(MAX_CONTEXT));
        shown.push_str(" <truncated>");
    }
    shown
}

fn finding_json(finding: &Finding) -> serde_json::Value {
    json!({
        "message": finding.message.text,
        "issue_location": finding.location,
        "context": format_context(finding.context),
        "line": finding.line
    })
}

/// A suppressed finding as --show-suppressed lists it.
fn suppressed_json(finding: &Finding) -> serde_json::Value {
    let mut entry = finding_json(finding);
    if let Some(object) = entry.as_object_mut() {
        let kind = match finding.severity {
            Severity::Warning => "warning",
            Severity::Dangerous => "dangerous",
        };
        object.insert("type".into(), kind.into());
        object.insert("rule".into(), finding.message.rule.name.into());
        if let Some(suppression) = finding.suppressed_by {
            object.insert("suppression_line".into(), suppression.line.into());
            object.insert("reason".into(), suppression.reason.into());
        }
    }
    entry
}

/// Scans (name, source) pairs into the JSON result list.
pub fn scan_and_format_results(scripts: &Vec<(String, String)>, options: &ScanOptions) -> serde_json::Value {
    let mut result_list = Vec::new();
    for (path, script) in scripts.iter() {
        let Selection { reported, suppressed } = select(scan(script), options);
        let by_severity = |severity: Severity| -> Vec<serde_json::Value> {
            reported.iter().filter(|f| f.severity == severity).map(finding_json).collect()
        };
        let (warning, dangerous) = (by_severity(Severity::Warning), by_severity(Severity::Dangerous));
        let shown_suppressed: Vec<serde_json::Value> = match options.show_suppressed {
            true => suppressed.iter().map(suppressed_json).collect(),
            false => vec![],
        };
        if options.exclude_empty_findings && warning.is_empty() && dangerous.is_empty() && shown_suppressed.is_empty() {
            continue;
        }
        let mut entry = json!({
            "filepath": path,
            "warning": warning,
            "dangerous": dangerous
        });
        if let (true, Some(object)) = (options.show_suppressed, entry.as_object_mut()) {
            object.insert("suppressed".into(), shown_suppressed.into());
        }
        result_list.push(entry);
    }
    serde_json::Value::Array(result_list)
}

#[cfg(test)]
mod format_tests {
    use super::*;

    // Inputs and results of the preprocessing of irulescan 3.0 that contexts reproduce.
    const PREPROCESSED: &[(&str, &str)] = &[
        ("when HTTP_REQUEST\n{\n  log local0. x\n}", "when HTTP_REQUEST {\n\n  log local0. x\n}"),
        ("if {$a} {\n  x\n}\nelse\n{\n  y\n}", "if {$a} {\n  x\n}\nelse {\n\n  y\n}"),
        ("if {$a} {\n  x\n} else {\n y\n}\nelseif {$b}\n{\n z\n}", "if {$a} {\n  x\n} else {\n y\n}\nelseif {$b} {\n\n z\n}"),
        ("when A\n\n\n   \n\t{\n x\n}", "when A {\n\n x\n}"),
        ("set a \\\n{x}", "set a \\\n{x}"),
        ("proc p {\n{x}", "proc p {\n{x}"),
        ("when A\r\n{\r\n x\r\n}\r\n", "when A\r {\n\r\n x\r\n}\r\n"),
        ("\n{ x }", " {\n x }"),
        ("when A\n{", "when A {\n"),
        ("while {1}\n{\n}", "while {1} {\n\n}"),
        ("x\\\n\n{y}", "x\\\n {\ny}"),
        ("foo \n \u{a0}{bar}", "foo  {\nbar}"),
        ("a\n{\n{\nb", "a {\n\n{\nb"),
        ("set x {\n}\n{y}", "set x {\n} {\ny}"),
        ("", ""),
    ];

    #[test]
    fn context_is_what_it_was_with_preprocessing() {
        for (input, preprocessed) in PREPROCESSED {
            assert_eq!(format_context(input), preprocessed.replace('\n', ""), "input {input:?}");
        }
    }

    #[test]
    fn context_cut_keeps_whole_characters() {
        let context = format!("expr {}\u{df} $x", "a".repeat(194));
        let shown = format_context(&context);
        assert_eq!(shown, format!("expr {} <truncated>", "a".repeat(194)));
        assert_eq!(format_context("a\nb"), "ab");
        assert_eq!(format_context(&"a".repeat(201)), format!("{} <truncated>", "a".repeat(200)));
    }

    #[test]
    fn nul_byte_does_not_panic() {
        let scripts = vec![("f".to_string(), "set b \"x\0y\"\neval $x".to_string())];
        let result = scan_and_format_results(&scripts, &ScanOptions::default());
        assert_eq!(result.as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn multi_byte_character_at_the_cut_does_not_panic() {
        let scripts = vec![("f".to_string(), format!("expr {}\u{df} $x", "a".repeat(194)))];
        let result = scan_and_format_results(&scripts, &ScanOptions::default());
        let context = result[0]["warning"][0]["context"].as_str().unwrap_or_default();
        assert!(context.ends_with("a <truncated>"), "{context}");
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    /// (severity, location, line) of every finding.
    fn lines(script: &str) -> Vec<(Severity, &str, usize)> {
        scan(script).iter().map(|f| (f.severity, f.location, f.line)).collect()
    }

    fn dangerous_lines(script: &str) -> Vec<(&str, usize)> {
        let all = lines(script);
        all.into_iter().filter(|f| f.0 == Severity::Dangerous).map(|f| (f.1, f.2)).collect()
    }

    #[test]
    fn line_is_where_the_location_starts() {
        let cases: &[(&str, &[(&str, usize)])] = &[
            // elseif and else bodies
            ("if {1} {\n  log a\n} elseif {2} {\n  log b\n} else {\n  eval $x\n}", &[("$x", 6)]),
            // else on its own line continues the if command
            ("if {1} {\n}\nelse\n{\n  eval $x\n}", &[("$x", 5)]),
            // switch body brace on a later line
            ("switch -- $a\n{\n  a { eval $x }\n}", &[("$x", 3)]),
            // multi-line command substitution
            ("set a [string tolower\n  [eval $x]]", &[("$x", 2)]),
            // multi-line unbraced expression
            ("expr 1 + \\\n  $x", &[("$x", 2)]),
            // the brace after a backslash-newline
            ("while {$n < 30} \\\n{\n  log local0. [expr $n]\n}", &[("$n", 3)]),
            // for with its arguments on several lines
            ("for \n {set i 0}\n {$i < 2}\n {incr i} {\n  eval $x\n}", &[("$x", 5)]),
            // code after "}{" is scanned
            ("when A {\n  if {1}{\n    eval $x }\n}", &[("$x", 3)]),
            // tmconf
            ("ltm rule /Common/r {\n  when HTTP_REQUEST {\n    eval $x\n  }\n}", &[("$x", 3)]),
            // CRLF line ends
            ("when A {\r\n  eval $x\r\n}\r\n", &[("$x", 2)]),
        ];
        for (script, expected) in cases {
            assert_eq!(dangerous_lines(script), *expected, "{script:?}");
        }
    }

    #[test]
    fn code_after_a_blank_line_and_a_brace_is_not_silently_clean() {
        // BIG-IP refuses both: the blank line ends the command before its body
        for script in ["when HTTP_REQUEST\n\n{ eval $x }", "if {1}\n\n{ eval $x }", "if {1} then\n\n{ eval $x }"] {
            let findings = scan(script);
            assert!(
                findings.iter().any(|f| f.message == messages::BADLY_FORMED_COMMAND && f.line == 1),
                "{script:?}: {findings:?}"
            );
        }
    }

    #[test]
    fn unparsable_code_is_dangerous_and_the_rest_is_scanned() {
        let script = "when HTTP_REQUEST {\n  set b [y\n  eval $one\n  set a \"x\n  eval $two\n}\nwhen HTTP_RESPONSE {\n  eval $three\n";
        let expected = [
            // the parser fails at the quote inside the bracket, which is outside this command
            ("set b [y", 2, "set b [y"),
            ("$one", 3, "eval $one"),
            ("\"x", 4, "set a \"x"),
            ("$two", 5, "eval $two"),
            ("{", 7, "when HTTP_RESPONSE {"),
            // nothing after a brace that is never closed is scanned: no finding for $three
        ];
        let found: Vec<_> = scan(script).iter().map(|f| (f.location, f.line, f.context.trim_end())).collect();
        assert_eq!(found, expected);
        let unparsable: Vec<_> = scan(script).into_iter().filter(|f| f.message == messages::UNPARSABLE_CODE).collect();
        assert_eq!(unparsable.len(), 3);
        assert!(unparsable.iter().all(|f| f.severity == Severity::Dangerous));
        let options = ScanOptions { no_warn: true, ..Default::default() };
        assert_eq!(select(unparsable, &options).reported.len(), 3);
    }

    #[test]
    fn unparsable_code_in_a_switch_body() {
        let found = scan("switch -- $a {\n  a { log x }\n  b \"y\n  c { eval $x }\n}");
        let found: Vec<_> = found.iter().map(|f| (f.message.rule.name, f.location, f.line)).collect();
        assert_eq!(found, [("unparsable-code", "\"y", 3), ("unsafe-code-block", "$x", 4)]);
    }

    #[test]
    fn nul_byte_is_unparsable_and_the_text_before_it_is_scanned() {
        let script = "eval $a\nset b x\0y\neval $c";
        let found: Vec<_> = scan(script).iter().map(|f| (f.message, f.location, f.context.trim_end(), f.line)).collect();
        assert_eq!(
            found,
            [
                (messages::DANGEROUS_UNSAFE_CODE_BLOCK, "$a", "eval $a", 1),
                (messages::UNPARSABLE_CODE, "\0y", "set b x\0y", 2),
            ]
        );
    }

    #[test]
    fn unknown_math_function_points_at_the_call() {
        let script = "expr {$sqrt + sqrt(4)}";
        let found = scan(script);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].message, messages::UNKNOWN_MATH_FUNCTION);
        assert_eq!(offset_in(script, found[0].location), Some(14));
    }

    fn rules_and_locations<'a>(found: &[Finding<'a>]) -> Vec<(&'static str, &'a str, usize)> {
        found.iter().map(|f| (f.message.rule.name, f.location, f.line)).collect()
    }

    #[test]
    fn configuration_file_scans_rule_objects_only() {
        let found = scan(include_str!("../tests/bigip/tmconf/bigip.conf"));
        let objects: Vec<_> = found.iter().map(|f| (f.line, f.object)).collect();
        assert_eq!(objects, [(68, Some("/Common/f1/f2/a")), (108, Some("/Common/signed")), (120, None)]);
    }

    #[test]
    fn rule_properties_are_not_code() {
        // the layout BIG-IP stores: properties before and after the code, in the same braces
        let rule = "ltm rule /Common/r {\n    nowrite nodelete\n    app-service none\n    partition Common\n    verification-status signature-verified\nwhen HTTP_REQUEST {\n    eval $x\n}\ndefinition-checksum 00ff\ndefinition-signature c2ln\nignore-verification true\nmetadata {\n    owner {\n        value v\n    }\n}\nsigning-key /Common/k\n}\n";
        let expected = [("unsafe-code-block", "$x", 7)];
        assert_eq!(rules_and_locations(&scan(rule)), expected);
        assert!(scan(rule).iter().all(|f| f.object == Some("/Common/r")));
        // the same object after iRule code is not detected as a configuration file
        let shifted = format!("set junk 1\n{rule}");
        let found = scan(&shifted);
        assert_eq!(rules_and_locations(&found), [("unsafe-code-block", "$x", 8)]);
        assert!(found.iter().all(|f| f.object.is_none()));
    }

    #[test]
    fn other_objects_in_irule_code_are_unknown_commands() {
        let script = "set junk 1\nltm pool /Common/p {\n    members {\n        eval $y {}\n    }\n}\ngtm rule /Common/g {\n    when DNS_REQUEST { eval $z }\n}\nrule r { when A { eval $w } }\nltm rule a b c { eval $v }\n";
        let expected = [
            ("unknown-command", "ltm", 2),
            ("unsafe-code-block", "$z", 8),
            ("unknown-event", "A", 10),
            ("unsafe-code-block", "$w", 10),
            ("unknown-command", "ltm", 11),
        ];
        assert_eq!(rules_and_locations(&scan(script)), expected);
    }

    #[test]
    fn configuration_file_with_a_nul_byte() {
        let found = scan("ltm rule r {\n    eval $x\n}\nltm rule s {\n    log \0\n}\n");
        let expected = [("unsafe-code-block", "$x", 2), ("unparsable-code", "ltm rule s {", 4), ("unparsable-code", "\0", 5)];
        assert_eq!(rules_and_locations(&found), expected);
    }

    #[test]
    fn directive_grammar() {
        fn names(line: &str) -> Option<(bool, Vec<&'static str>, &str)> {
            parse_directive(line).map(|d| (d.all, d.rules.iter().map(|r| r.name).collect(), d.reason))
        }
        let cases: &[(&str, Option<(bool, Vec<&str>, &str)>)] = &[
            ("# irulescan: ignore unknown-command", Some((false, vec!["unknown-command"], ""))),
            ("  #irulescan:ignore unknown-command -- why  ", Some((false, vec!["unknown-command"], "why"))),
            ("#irulescan: ignore unknown-command -- why  ", Some((false, vec!["unknown-command"], "why"))),
            ("## IRULESCAN: IGNORE Unknown-Command", Some((false, vec!["unknown-command"], ""))),
            ("# irulescan: ignore a-b, unknown-command,unsafe-command  literal-expected", Some((false, vec!["unknown-command", "unsafe-command", "literal-expected"], ""))),
            ("# irulescan: ignore all -- every rule", Some((true, vec![], "every rule"))),
            ("# irulescan: ignore no-such-rule", Some((false, vec![], ""))),
            ("# irulescan: ignore unknown-command --", Some((false, vec!["unknown-command"], ""))),
            ("# irulescan: ignore unknown-command --reason", Some((false, vec!["unknown-command"], ""))),
            ("# irulescan: ignore -- reason only", None),
            ("# irulescan: ignore", None),
            ("# irulescan: ignoreunknown-command", None),
            ("# note irulescan: ignore unknown-command", None),
            ("# # irulescan: ignore unknown-command", None),
            ("set a 1 # irulescan: ignore unknown-command", None),
            ("# irulescan: ignore unknown-command -- a -- b", Some((false, vec!["unknown-command"], "a -- b"))),
        ];
        for (line, expected) in cases {
            assert_eq!(names(line), *expected, "{line:?}");
        }
    }

    /// (rule, location, line) of the reported findings and of the suppressed ones.
    fn reported_and_suppressed(script: &str) -> (Vec<(&'static str, &str, usize)>, Vec<(&'static str, &str, usize)>) {
        let selection = select(scan(script), &ScanOptions::default());
        (rules_and_locations(&selection.reported), rules_and_locations(&selection.suppressed))
    }

    #[test]
    fn directive_scope() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            // leading, with a blank line in between, and trailing after ";"
            ("# irulescan: ignore unsafe-code-block\n\neval $a", &[], &["$a"]),
            ("eval $a ;# irulescan: ignore unsafe-code-block\neval $b", &["$b"], &["$a"]),
            // a trailing directive is not one for the next command
            ("eval $a\n# irulescan: ignore unsafe-code-block\neval $b ;# irulescan: ignore unknown-command\neval $c", &["$a", "$c"], &["$b"]),
            // trailing on the last line of a multi-line command
            ("if {1} {\n} else {\n} ; # irulescan: ignore unsafe-code-block\neval $a", &["$a"], &[]),
            ("expr $x ;# irulescan: ignore unsafe-expression\n", &[], &["$x"]),
            // bodies are not covered, substitutions and expressions are
            ("# irulescan: ignore unsafe-code-block\nwhile {1} { eval $a }", &["$a"], &[]),
            ("# irulescan: ignore unsafe-code-block\nset a [eval $a]", &[], &["$a"]),
            ("# irulescan: ignore unsafe-code-block\nset a [if {1} { eval $a }]", &["$a"], &[]),
            ("# irulescan: ignore unsafe-code-block\nexpr {[eval $a]}", &[], &["$a"]),
            // a directive inside a substitution or a body works for its commands
            ("set a [\n# irulescan: ignore unsafe-code-block\neval $a]", &[], &["$a"]),
            ("when HTTP_REQUEST {\n  # irulescan: ignore unsafe-code-block\n  eval $a\n  eval $b\n}", &["$b"], &["$a"]),
            // switch patterns are covered, arm bodies are not
            ("# irulescan: ignore literal-expected\nswitch -- $x { $p { eval $a } }", &["$a"], &["$p"]),
            // an opening brace line is not the line before the command
            ("when HTTP_REQUEST { ;# irulescan: ignore unsafe-code-block\n  eval $a\n}", &["$a"], &[]),
            // never suppressed
            ("# irulescan: ignore all\nif {1}", &["if"], &[]),
            ("# irulescan: ignore unparsable-code, badly-formed-command\nset a \"x", &["\"x"], &[]),
            ("# irulescan: ignore unknown-command\neval $a", &["$a"], &[]),
        ];
        for (script, reported, suppressed) in cases {
            let (r, s) = reported_and_suppressed(script);
            let r: Vec<&str> = r.iter().map(|f| f.1).collect();
            let s: Vec<&str> = s.iter().map(|f| f.1).collect();
            assert_eq!((r.as_slice(), s.as_slice()), (*reported, *suppressed), "{script:?}");
        }
    }

    #[test]
    fn suppression_in_a_configuration_file() {
        let conf = "ltm rule /Common/r {\n    nowrite nodelete\nwhen HTTP_REQUEST {\n    # irulescan: ignore unsafe-code-block -- reviewed\n    eval $a\n    eval $b\n}\n}\n";
        let selection = select(scan(conf), &ScanOptions::default());
        assert_eq!(rules_and_locations(&selection.reported), [("unsafe-code-block", "$b", 6)]);
        let suppression = selection.suppressed.first().and_then(|f| f.suppressed_by);
        assert_eq!(suppression.map(|s| (s.line, s.reason)), Some((4, "reviewed")));
        assert_eq!(selection.suppressed.first().and_then(|f| f.object), Some("/Common/r"));
    }

    #[test]
    fn suppression_options() {
        let script = "# irulescan: ignore unsafe-code-block -- reviewed\neval $a\nfoo";
        let all = |options: ScanOptions| scan_and_format_results(&vec![("f".to_string(), script.to_string())], &options);
        let default = all(ScanOptions::default());
        assert_eq!(default[0]["dangerous"].as_array().map(Vec::len), Some(0));
        assert!(default[0].get("suppressed").is_none());
        let shown = all(ScanOptions { show_suppressed: true, ..Default::default() });
        let expected = json!([{
            "message": "dangerous unsafe code block, use braces `{ .. }`", "issue_location": "$a", "context": "eval $a",
            "line": 2, "type": "dangerous", "rule": "unsafe-code-block", "suppression_line": 1, "reason": "reviewed"
        }]);
        assert_eq!(shown[0]["suppressed"], expected);
        let keys: Vec<&String> = shown[0].as_object().map(|o| o.keys().collect()).unwrap_or_default();
        assert_eq!(keys, ["filepath", "warning", "dangerous", "suppressed"]);
        let everything = all(ScanOptions { no_suppressions: true, ..Default::default() });
        assert_eq!(everything[0]["dangerous"].as_array().map(Vec::len), Some(1));
        // the filter options apply to suppressed findings too
        let no_warn = all(ScanOptions { show_suppressed: true, no_warn: true, ..Default::default() });
        assert_eq!(no_warn[0]["suppressed"].as_array().map(Vec::len), Some(1));
        let only_suppressed = "# irulescan: ignore unsafe-code-block\neval $a";
        let entries = |options: ScanOptions| {
            let options = ScanOptions { exclude_empty_findings: true, ..options };
            scan_and_format_results(&vec![("f".to_string(), only_suppressed.to_string())], &options).as_array().map_or(0, Vec::len)
        };
        assert_eq!(entries(ScanOptions::default()), 0);
        assert_eq!(entries(ScanOptions { show_suppressed: true, ..Default::default() }), 1);
    }

    /// (location, line) of the invalid-regex findings, reported or suppressed.
    fn regex_findings(script: &str) -> Vec<(&str, usize)> {
        scan(script).into_iter().filter(|f| f.message.rule == &rules::INVALID_REGEX).map(|f| (f.location, f.line)).collect()
    }

    /// The reason of each invalid-regex finding, without the common start of the message.
    fn regex_reasons(script: &str) -> Vec<&'static str> {
        let found = scan(script).into_iter().filter(|f| f.message.rule == &rules::INVALID_REGEX);
        found.map(|f| f.message.text.trim_start_matches("regular expression does not compile: ")).collect()
    }

    #[test]
    fn invalid_regex() {
        let cases: &[(&str, &[&str])] = &[
            ("regexp -- {a{255}} x", &[]),
            ("regexp -- {a{256}} x", &["{a{256}}"]),
            ("regexp -- {a{1,255}} x", &[]),
            ("regexp -- {a{1,256}} x", &["{a{1,256}}"]),
            ("regexp -- {a{256,}} x", &["{a{256,}}"]),
            ("regexp -- {a{0000000000000000000000256}} x", &["{a{0000000000000000000000256}}"]),
            ("regexp -- {a\\{256\\}} x", &[]),
            ("regexp -- {[{256}]} x", &[]),
            ("regexp -- {***=a{256}} x", &[]),
            ("regexp -- {***=a(} x", &[]),
            ("regexp -- {(?x)a # {256}} x", &[]),
            ("regexp -expanded -- {a # {256}} x", &[]),
            ("regexp -expanded -- {a # (} x", &[]),
            ("regexp -expanded -- {a{2 56}} x", &["{a{2 56}}"]),
            ("regexp -- \"a\\{256\\}\" x", &["\"a\\{256\\}\""]),
            ("regexp -- \"a\\\\{256\\\\}\" x", &[]),
            ("regexp -- a{256} x", &["a{256}"]),
            ("regexp -- \"a{256}$b\" x", &[]),
            ("regexp -- $re x", &[]),
            ("regexp -- [list a{256}] x", &[]),
            // every error of the pattern
            ("regexp -- {a{5,3}} x", &["{a{5,3}}"]),
            ("regexp -- {(a} x", &["{(a}"]),
            ("regexp -- {a)} x", &["{a)}"]),
            ("regexp -- {^a(} x", &["{^a(}"]),
            ("regexp -- {(a)(b)} x", &[]),
            ("regexp -- {a**} x", &["{a**}"]),
            ("regexp -- \"a\\\\\" x", &["\"a\\\\\""]),
            ("regexp -- {a\\c} x", &["{a\\c}"]),
            ("regexp -- {a\\cb} x", &[]),
            ("regexp -- {[a} x", &["{[a}"]),
            ("regexp -- {(?#comment} x", &[]),
            ("regexp -- {(?#comment)(} x", &["{(?#comment)(}"]),
            // options as Tcl reads them
            ("regexp -nocase -all -inline -start 3 -- {a{256}} x", &["{a{256}}"]),
            ("regexp -start 0x10 -- {a{256}} x", &["{a{256}}"]),
            ("regexp {a{256}} x", &["{a{256}}"]),
            ("regexp -no -- {a{256}} x", &[]),
            // -start takes "--" as its index and fails before the pattern is compiled
            ("regexp -start -- {a{256}} x", &[]),
            ("regexp -start end -- {a{256}} x", &[]),
            ("regexp -start $i -- {a{256}} x", &["{a{256}}"]),
            ("regsub -all -- {a{256}} x y z", &["{a{256}}"]),
            ("regsub -start -- {a{256}} x y z", &[]),
            ("regsub -about -- {a{256}} x y z", &[]),
            ("lsearch -regexp $l {a{256}}", &["{a{256}}"]),
            ("lsearch -reg -start 1 $l {a{256}}", &["{a{256}}"]),
            ("lsearch -regexp -start end-1 $l {a{256}}", &["{a{256}}"]),
            ("lsearch -regexp -start x $l {a{256}}", &[]),
            ("lsearch -regexp -glob $l {a{256}}", &[]),
            ("lsearch $l {a{256}}", &[]),
            ("lsearch -regexp {a{256}}", &[]),
            ("switch -regexp -- $x { {a{256}} {} \"b\\\\{256\\\\}\" {} c{256} - default {} }", &["{a{256}}", "c{256}"]),
            ("switch -regexp -- $x a{256} {} {b{256}} {}", &["a{256}", "{b{256}}"]),
            ("switch -glob -regexp -- $x { a{256} {} }", &["a{256}"]),
            ("switch -regexp -glob -- $x { a{256} {} }", &[]),
            ("switch -- $x { a{256} {} }", &[]),
            ("switch -regexp -- $x { a{256} }", &[]),
            ("expr {$x matches_regex {a{256}}}", &["{a{256}}"]),
            ("expr {$x matches_regex \"a{255}\"}", &[]),
            ("expr {$x matches_regex {^a(}}", &["{^a(}"]),
            ("expr {$x matches_regex $re}", &[]),
            ("if {[regexp -- {a{256}} $x]} {}", &["{a{256}}"]),
            ("when HTTP_REQUEST {\n  if {$a matches_regex {a{300}}} { log local0. x }\n}", &["{a{300}}"]),
        ];
        for (script, expected) in cases {
            let found: Vec<&str> = regex_findings(script).into_iter().map(|f| f.0).collect();
            assert_eq!(found, *expected, "{script:?}");
        }
        let found = scan("# irulescan: ignore invalid-regex -- why\nregexp -- {a{256}} x");
        assert!(found.iter().all(|f| f.message.rule != &rules::INVALID_REGEX || f.suppressed_by.is_some()));
        assert!(found.iter().all(|f| f.severity == Severity::Warning));
        assert_eq!(regex_findings("set a 1\nregexp -- \\\n {x{256}} y"), [("{x{256}}", 3)]);
    }

    #[test]
    fn switch_with_patterns_and_bodies_as_separate_words() {
        let found = |script: &'static str| -> Vec<(Message, &'static str)> { scan(script).into_iter().map(|f| (f.message, f.location)).collect() };
        // reported, and the bodies are code; "-" falls through
        assert_eq!(
            found("switch -- $x a { eval $a } b - c { expr $c } default {}"),
            [
                (messages::DANGEROUS_SWITCH_BODY, "$x"),
                (messages::DANGEROUS_UNSAFE_CODE_BLOCK, "$a"),
                (messages::DANGEROUS_UNSAFE_EXPRESSION, "$c"),
            ]
        );
        // patterns may be substitutions
        assert_eq!(found("switch -glob -- $x $static::a { log local0. a }"), [(messages::DANGEROUS_SWITCH_BODY, "$x")]);
        // an odd number of words, or none after the string: badly formed as before
        let badly_formed = |script: &'static str| found(script).iter().any(|f| f.0 == messages::BADLY_FORMED_COMMAND);
        assert!(badly_formed("switch -- $x a { eval $a } b"));
        assert!(!found("switch -- $x a { eval $a } b").iter().any(|f| f.1 == "$a"));
        assert!(badly_formed("switch -- $x"));
        assert!(!badly_formed("switch -- $x a {} b {}"));
        assert!(!badly_formed("switch -- $x { a {} }"));
    }

    #[test]
    fn block_without_a_command() {
        let found = |script: &'static str| -> Vec<(Message, &'static str, usize, bool)> {
            scan(script).into_iter().map(|f| (f.message, f.location, f.line, f.suppressed_by.is_some())).collect()
        };
        let block = messages::BLOCK_WITHOUT_COMMAND;
        assert_eq!(found("set x 1\n\n{ eval $x }"), [(block, "{ eval $x }", 3, false)]);
        // the first line of the block, its content is not scanned
        assert_eq!(found("when HTTP_REQUEST {\n  log x\n\n  {\n    eval $y\n  }\n}"), [(block, "{", 4, false)]);
        // never suppressed, always dangerous
        assert_eq!(found("# irulescan: ignore all\n{eval $z}"), [(block, "{eval $z}", 2, false)]);
        assert!(scan("{a}").iter().all(|f| f.severity == Severity::Dangerous));
        // a quoted first word is a command name
        assert_eq!(found("\"{a}\" x").first().map(|f| f.0), Some(messages::UNKNOWN_COMMAND));
    }

    #[test]
    fn non_ascii_characters_in_comments() {
        let found = |script: &'static str| -> Vec<(&'static str, usize, bool)> {
            let found = scan(script).into_iter().filter(|f| f.message == messages::NON_STANDARD_ASCII_CHARS && f.location.starts_with(['#', 'o']));
            found.map(|f| (f.location, f.line, f.suppressed_by.is_some())).collect()
        };
        assert_eq!(found("# caf\u{e9}\nset a 1"), [("# caf\u{e9}", 1, false)]);
        assert_eq!(found("# plain\nset a 1\n  # \u{fc}  \n"), [("# \u{fc}", 3, false)]);
        assert_eq!(found("set a 1 ;# \u{2013}\nset b 2"), [("# \u{2013}", 1, false)]);
        assert_eq!(found("# a \\\n on \u{e9}\nset a 1"), [("on \u{e9}", 2, false)]);
        // the directives above a line cover it, the ones below do not
        let script = "# \u{e9}\n# irulescan: ignore non-ascii-characters\n# \u{fc}\nset a 1";
        assert_eq!(found(script), [("# \u{e9}", 1, false), ("# \u{fc}", 3, true)]);
        // a trailing comment belongs to the command it trails
        let script = "# irulescan: ignore non-ascii-characters\nset a 1 ;# \u{e9}\n# \u{fc}\nset b 2";
        assert_eq!(found(script), [("# \u{e9}", 2, true), ("# \u{fc}", 3, false)]);
        // in a body and in a configuration file
        assert!(found("when A {\n  # \u{e9}\n}").contains(&("# \u{e9}", 2, false)));
        let conf = "ltm rule /Common/r {\n# \u{e9}\nwhen A {\n}\n}\n";
        let in_conf: Vec<_> = scan(conf).into_iter().filter(|f| f.location == "# \u{e9}").map(|f| (f.line, f.object)).collect();
        assert_eq!(in_conf, [(2, Some("/Common/r"))]);
        assert!(scan("# caf\u{e9}").iter().all(|f| f.severity == Severity::Warning));
    }

    #[test]
    fn invalid_regex_reasons() {
        let cases = [
            ("regexp -- {a{256}} x", "invalid repetition count(s)"),
            ("regexp -- {a{5,3}} x", "invalid repetition count(s)"),
            ("regexp -- \"a\\{2\" x", "braces {} not balanced"),
            ("regexp -- {^a(} x", "parentheses () not balanced"),
            ("regexp -- {[a} x", "brackets [] not balanced"),
            ("regexp -- \"a\\\\\" x", "invalid escape \\ sequence"),
            ("regexp -- {a\\q} x", "invalid escape \\ sequence"),
            ("regexp -- {a\\1} x", "invalid backreference number"),
            ("regexp -- {[[:foo:]]} x", "invalid character class"),
            ("regexp -- {[z-a]} x", "invalid character range"),
            ("regexp -- {*a} x", "quantifier operand invalid"),
            ("regexp -- {(?z)a} x", "invalid embedded option"),
            ("regexp -- {[[.foo.]]} x", "invalid collating element"),
            // lsearch and switch compile without subexpressions (NOSUB) and cannot have back references
            ("lsearch -regexp $l {(a)\\1}", "invalid backreference number"),
            ("switch -regexp -- $x { {(a)\\1} { } }", "invalid backreference number"),
        ];
        for (script, reason) in cases {
            assert_eq!(regex_reasons(script), [reason], "{script:?}");
        }
        assert_eq!(regex_reasons("regexp -- {(a)\\1} x"), [] as [&str; 0]);
        // matches_regex accepts them like regexp does, on BIG-IP as well
        assert_eq!(regex_reasons("expr {$x matches_regex {(a)\\1}}"), [] as [&str; 0]);
    }

    /// The probes find exactly the errors that compiling the whole pattern finds.
    #[test]
    fn regex_probes_agree_with_compiling() {
        const PIECES: &[&str] = &[
            "{", "}", "256", "2", ",", "\\", "[", "]", "(", ")", "*", "+", "?", "a", "q", "x", " ", "\n", "#", "|", "^",
            "$", "(?x)", "(?:", ":", "=", "***=", "0", "1", "-", ".", "[:", ":]", "c", "(?", "\\1", "e", "{1,", "(?#",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20000 {
            let pattern: String = (0..next() % 10).map(|_| PIECES[(next() % PIECES.len() as u64) as usize]).collect();
            for flags in [tcl::TCL_REG_ADVANCED, tcl::TCL_REG_ADVANCED | tcl::TCL_REG_EXPANDED, tcl::TCL_REG_ADVANCED | tcl::TCL_REG_NOSUB] {
                let whole = rstcl::regex_compile_error(pattern.as_bytes(), flags);
                let probed = regex_error(pattern.as_bytes(), flags);
                // an open (?# comment swallows the probes: such a pattern is not checked
                if probed.is_none() && whole.is_some() && pattern.contains("(?#") {
                    continue;
                }
                assert_eq!(probed, whole, "{pattern:?} {flags}");
            }
        }
    }

    #[test]
    fn regex_parse_cost_counts_nested_quantified_groups() {
        assert_eq!(regex_parse_cost(b"abc", false), 3);
        assert_eq!(regex_parse_cost(b"(a)*", false), 4);
        assert_eq!(regex_parse_cost(b"((a)*)*", false), 1 + 1 + 2 + 2 + 1 + 1 + 1);
        // escaped, in a bracket expression, in a comment: not a group
        assert_eq!(regex_parse_cost(b"\\(\\(a\\)*\\)*", false), 11);
        assert_eq!(regex_parse_cost(b"[(][(]a[)]*[)]*", false), 15);
        assert_eq!(regex_parse_cost(b"#(\n#(\na)*)*", true), 11);
        let nested = |n: usize| "(".repeat(n) + "a" + &")*".repeat(n);
        assert!(regex_parse_cost(nested(15).as_bytes(), false) <= MAX_REGEX_PARSE_COST);
        assert!(regex_parse_cost(nested(16).as_bytes(), false) > MAX_REGEX_PARSE_COST);
        assert!(regex_parse_cost("(a*)*".repeat(13000).as_bytes(), false) <= MAX_REGEX_PARSE_COST);
        // over the limit: not checked
        assert_eq!(regex_findings(&format!("regexp -- {{{}x{{256}}}} y", nested(16))), []);
        assert_eq!(regex_findings(&format!("regexp -- {{{}x{{256}}}} y", nested(15))).len(), 1);
    }

    #[test]
    fn large_regex_patterns_compile_fast() {
        // the slow cases of the engine: nested counts, long sequences of groups and stars
        let patterns = [
            "((a{255}){255}){255}".to_string(),
            "(a*)*".repeat(5000) + "x{256}",
            "(a*)*".repeat(5000) + "[{256}]",
            "(a)".repeat(20000) + "x{256}",
            "(".repeat(5000) + "a{256}" + &")".repeat(5000),
            "(".repeat(60000) + "a{256}",
            "(a)".repeat(21000) + "x{256}",
            ("(a|b)".repeat(1000) + "[{256}]").repeat(20),
            // valid patterns that take seconds or minutes to compile as a whole
            "(a*)*".repeat(5000),
            "(".repeat(15) + "a" + &")*".repeat(15),
            "(".repeat(200) + "a" + &")*".repeat(200),
            "(".repeat(20000) + "a" + &")".repeat(20000),
            "(a)\\1".repeat(13000),
            format!("^({})+$", (0..7000).map(|i| format!("w{i}")).collect::<Vec<_>>().join("|")),
        ];
        let start = std::time::Instant::now();
        for pattern in patterns {
            let _ = scan(&format!("regexp -- {{{pattern}}} x"));
            let _ = scan(&format!("regexp -expanded -- {{{}}} x", pattern.replace("[{256}]", "# {256}")));
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "{:?}", start.elapsed());
    }

    #[test]
    fn regex_patterns_do_not_panic() {
        const PIECES: &[&str] = &["{", "}", "256", "255", ",", "\\", "[", "]", "(", ")", "*", "a", " ", "\n", "#", "\"", "$", "\u{e9}", "x", "0"];
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let pattern: String = (0..next() % 24).map(|_| PIECES[(next() % PIECES.len() as u64) as usize]).collect();
            for script in [
                format!("regexp -- {{{pattern}}} x"),
                format!("regexp -expanded -- \"{pattern}\" x"),
                format!("switch -regexp -- $x {{ {pattern} {{}} }}"),
                // without quotes: some quoted texts make the expression parser loop (an old bug)
                format!("expr {{$x matches_regex {{{}}}}}", pattern.replace('"', "")),
                format!("lsearch -regexp $l {pattern}"),
            ] {
                let _ = scan(&script);
            }
        }
    }

    /// (location, line, object, suppressed) of the irule-too-large findings.
    fn size_findings(script: &str) -> Vec<(&str, usize, Option<&str>, bool)> {
        let found = scan(script).into_iter().filter(|f| f.message == messages::IRULE_TOO_LARGE);
        found.map(|f| (f.location, f.line, f.object, f.suppressed_by.is_some())).collect()
    }

    /// An iRule of exactly `chars` characters, `fill` repeated in a comment.
    fn irule_of(chars: usize, fill: char) -> String {
        let (head, tail) = ("when HTTP_REQUEST {\n    #", "\n}");
        let rule = format!("{head}{}{tail}", fill.to_string().repeat(chars - head.len() - tail.len()));
        assert_eq!(rule.chars().count(), chars);
        rule
    }

    #[test]
    fn irule_too_large() {
        assert_eq!(size_findings(&irule_of(MAX_IRULE_CHARS, 'a')), []);
        assert_eq!(size_findings(&irule_of(MAX_IRULE_CHARS + 1, 'a')), [("when HTTP_REQUEST {", 1, None, false)]);
        // white space around the rule does not count, the line is that of the first text
        let padded = format!("\n \t\r\n\n{}\n\n  \t\n", irule_of(MAX_IRULE_CHARS, 'a'));
        assert_eq!(size_findings(&padded), []);
        let padded = format!("\n \t\r\n\n{}\n\n  \t\n", irule_of(MAX_IRULE_CHARS + 1, 'a'));
        assert_eq!(size_findings(&padded), [("when HTTP_REQUEST {", 4, None, false)]);
        // characters, not bytes
        let wide = irule_of(MAX_IRULE_CHARS, '\u{e9}');
        assert!(wide.len() > MAX_IRULE_CHARS);
        assert_eq!(size_findings(&wide), []);
        assert_eq!(size_findings(&irule_of(MAX_IRULE_CHARS + 1, '\u{e9}')).len(), 1);
        // a directive before the first command covers it
        let directive = "# irulescan: ignore irule-too-large -- split later\n";
        let rule = format!("{directive}{}", &irule_of(MAX_IRULE_CHARS + 1 - directive.len(), 'a'));
        assert_eq!(size_findings(&rule), [("# irulescan: ignore irule-too-large -- split later", 1, None, true)]);
        assert!(select(scan(&rule), &ScanOptions::default()).reported.iter().all(|f| f.message != messages::IRULE_TOO_LARGE));
        let rule = format!("set a 1\n{directive}{}", &irule_of(MAX_IRULE_CHARS, 'a'));
        assert_eq!(size_findings(&rule), [("set a 1", 1, None, false)]);
        assert!(scan(&irule_of(MAX_IRULE_CHARS + 1, 'a')).iter().all(|f| f.severity == Severity::Warning));
    }

    #[test]
    fn configuration_file_with_a_large_rule() {
        let object = |code: &str| {
            format!("ltm rule /Common/big {{\n    nowrite nodelete\n    partition Common\n{code}\ndefinition-checksum 00ff\nmetadata {{\n    owner {{\n        value v\n    }}\n}}\n}}\nltm rule /Common/small {{\nwhen A {{ }}\n}}\n")
        };
        // the properties are not part of the definition
        assert_eq!(size_findings(&object(&irule_of(MAX_IRULE_CHARS, 'a'))), []);
        let conf = object(&irule_of(MAX_IRULE_CHARS + 1, 'a'));
        assert_eq!(size_findings(&conf), [("when HTTP_REQUEST {", 4, Some("/Common/big"), false)]);
        let suppressed = object(&format!("# irulescan: ignore irule-too-large\n{}", irule_of(MAX_IRULE_CHARS, 'a')));
        assert_eq!(size_findings(&suppressed), [("# irulescan: ignore irule-too-large", 4, Some("/Common/big"), true)]);
        // a configuration file is not one rule
        let two = format!("ltm rule /Common/a {{\n{0}\n}}\nltm rule /Common/b {{\n{0}\n}}\n", irule_of(MAX_IRULE_CHARS - 10, 'a'));
        assert_eq!(size_findings(&two), []);
    }

    #[test]
    fn line_index() {
        let index = LineIndex::new("a\nb\n\nc");
        let lines: Vec<usize> = (0..7).map(|at| index.line(at)).collect();
        assert_eq!(lines, [1, 1, 2, 2, 3, 4, 4]);
        assert_eq!(offset_in("abc", &"abc"[1..]), Some(1));
        assert_eq!(offset_in("abc", "x"), None);
    }

    #[test]
    fn select_applies_the_options() {
        let script = "unknown_cmd\nexpr $x\nPEM::subscriber info";
        let count = |options: ScanOptions| select(scan(script), &options).reported.len();
        let all = count(ScanOptions::default());
        assert_eq!(count(ScanOptions { exclude_unknown_commands: true, ..Default::default() }), all - 1);
        assert!(count(ScanOptions { exclude_advisories: true, ..Default::default() }) < all);
        let no_warn = select(scan(script), &ScanOptions { no_warn: true, ..Default::default() }).reported;
        assert!(!no_warn.is_empty() && no_warn.iter().all(|f| f.severity == Severity::Dangerous));
    }

    fn fixtures(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for path in entries.flatten().map(|e| e.path()) {
            if path.is_dir() {
                fixtures(&path, found);
            } else if path.extension().is_some_and(|e| ["irule", "irul", "tcl", "f5irule"].contains(&e.to_str().unwrap_or(""))) {
                found.push(path);
            }
        }
    }

    #[test]
    fn every_finding_line_shows_its_location() {
        let tests = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let mut files = vec![];
        for dir in ["basic", "bigip", "issues"] {
            fixtures(&tests.join(dir), &mut files);
        }
        assert!(files.len() > 20, "fixtures not found in {}", tests.display());
        let mut checked = 0;
        for path in files {
            let Ok(script) = std::fs::read_to_string(&path) else { continue };
            for finding in scan(&script) {
                assert!(offset_in(&script, finding.location).is_some(), "{}: {finding:?}", path.display());
                let line = script.split('\n').nth(finding.line - 1).unwrap_or_default();
                let start = finding.location.split('\n').next().unwrap_or_default();
                assert!(line.contains(start), "{}:{}: {:?} not on {line:?}", path.display(), finding.line, start);
                checked += 1;
            }
        }
        assert!(checked > 100, "only {checked} findings");
    }
    /// A quoted string in an expression that holds an unclosed "[" followed by a quoted word
    /// made the patched Tcl parser loop forever; each of these must come back.
    #[test]
    fn unclosed_bracket_in_a_quoted_expression_string_ends() {
        for code in [
            "expr {\"[\"a\"}",
            "expr {\"[\" \"}",
            "expr {$ eq\"[\"\"}",
            "expr {\"[\"\"}",
            "expr {$ matches_regex\"[\"\"}",
            "if {\"a[\"\"} { }",
        ] {
            let findings = scan(code);
            assert!(!findings.is_empty(), "{code}");
        }
    }

}
