//! The texts of findings. Each names its rule, so a message cannot be without one.
//! The texts are part of the output format: do not change them.

use crate::rules::{self, Rule};

/// The message of a literal regular expression that does not compile, for one reason of Tcl.
macro_rules! invalid_regex {
    ($reason:literal) => {
        Message { rule: &rules::INVALID_REGEX, text: concat!("regular expression does not compile: ", $reason) }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub rule: &'static Rule,
    pub text: &'static str,
}

pub const LITERAL_EXPECTED_DOLLAR_NO_QUOTES: Message = Message { rule: &rules::LITERAL_EXPECTED, text: "literal expected, found `$`, use braces `{ .. }`" };
pub const LITERAL_EXPECTED_DOLLAR_QUOTES: Message = Message { rule: &rules::LITERAL_EXPECTED, text: r#"literal expected, found `$`, use braces `{ .. }` instead of quotes `" .. "`"# };
pub const LITERAL_EXPECTED_BRACKET_NO_QUOTES: Message = Message { rule: &rules::LITERAL_EXPECTED, text: "literal expected, found `[`, use braces `{ .. }`" };
pub const LITERAL_EXPECTED_BRACKET_QUOTES: Message = Message { rule: &rules::LITERAL_EXPECTED, text: r#"literal expected, found `[`, use braces `{ .. }` instead of quotes `" .. "`"# };
pub const NON_STANDARD_ASCII_CHARS: Message = Message { rule: &rules::NON_ASCII_CHARACTERS, text: "token contains character(s) outside the standard ascii printable/whitespace set" };
pub const NON_LITERAL_COMMAND: Message = Message { rule: &rules::NON_LITERAL_COMMAND, text: "non-literal command, cannot scan" };
pub const UNKNOWN_EVENT: Message = Message { rule: &rules::UNKNOWN_EVENT, text: "event unknown" };
pub const DANGEROUS_SWITCH_BODY: Message = Message { rule: &rules::UNSAFE_SWITCH_BODY, text: "dangerous switch body, use braces `{ .. }`" };
pub const MISSING_OPTIONS_TERMINATOR_SWITCH: Message = Message { rule: &rules::MISSING_OPTIONS_TERMINATOR, text: "missing options terminator `--` permits argument injection" };
pub const MISSING_OPTIONS_TERMINATOR_CLASS: Message = Message { rule: &rules::MISSING_OPTIONS_TERMINATOR, text: "missing options terminator `--` permits argument injection" };
pub const MISSING_OPTIONS_TERMINATOR_UNSET: Message = Message { rule: &rules::MISSING_OPTIONS_TERMINATOR, text: "missing options terminator `--` permits argument injection" };
pub const MISSING_OPTIONS_TERMINATOR_REGEXP: Message = Message { rule: &rules::MISSING_OPTIONS_TERMINATOR, text: "missing options terminator `--` permits argument injection" };
pub const MISSING_OPTIONS_TERMINATOR_TABLE: Message = Message { rule: &rules::MISSING_OPTIONS_TERMINATOR, text: "missing options terminator `--` permits argument injection" };
pub const DEPRECATED_COMMAND: Message = Message { rule: &rules::DEPRECATED_COMMAND, text: "command is deprecated" };
pub const UNSUPPORTED_COMMAND: Message = Message { rule: &rules::UNSUPPORTED_COMMAND, text: "command is unsupported" };
pub const UNSAFE_COMMAND: Message = Message { rule: &rules::UNSAFE_COMMAND, text: "command is unsafe" };
pub const UNKNOWN_COMMAND: Message = Message { rule: &rules::UNKNOWN_COMMAND, text: "command is unknown" };
pub const BADLY_FORMED_COMMAND: Message = Message { rule: &rules::BADLY_FORMED_COMMAND, text: "command is badly formed, cannot scan code" };
pub const BLOCK_WITHOUT_COMMAND: Message = Message { rule: &rules::BADLY_FORMED_COMMAND, text: "block without a command, cannot scan code" };
pub const DANGEROUS_UNSAFE_SWITCH_BODY: Message = Message { rule: &rules::UNSAFE_SWITCH_BODY, text: r"dangerous unsafe switch body, use braces `{ .. }`" };
pub const UNSAFE_CODE_BLOCK: Message = Message { rule: &rules::UNSAFE_CODE_BLOCK, text: "unsafe code block, use braces `{ .. }`" };
pub const DANGEROUS_UNSAFE_CODE_BLOCK: Message = Message { rule: &rules::UNSAFE_CODE_BLOCK, text: "dangerous unsafe code block, use braces `{ .. }`" };
pub const UNSAFE_EXPRESSION: Message = Message { rule: &rules::UNSAFE_EXPRESSION, text: "unsafe expression, use braces `{ .. }`" };
pub const DANGEROUS_UNSAFE_EXPRESSION: Message = Message { rule: &rules::UNSAFE_EXPRESSION, text: "dangerous unsafe expression, use braces `{ .. }`" };
pub const UNKNOWN_MATH_FUNCTION: Message = Message { rule: &rules::UNKNOWN_MATH_FUNCTION, text: "math function is not available in iRules" };
pub const UNPARSABLE_EXPRESSION: Message = Message { rule: &rules::UNPARSABLE_EXPRESSION, text: "expression cannot be parsed, cannot scan" };
pub const UNPARSABLE_CODE: Message = Message { rule: &rules::UNPARSABLE_CODE, text: "code cannot be parsed, cannot scan" };
pub const IRULE_TOO_LARGE: Message = Message { rule: &rules::IRULE_TOO_LARGE, text: "iRule is larger than 65519 characters, BIG-IP cannot store it" };
// A literal regular expression that does not compile: "regular expression does not compile: "
// and the reason Tcl 8.4.6 gives (generic/regerrs.h), see `invalid_regex`.
pub const INVALID_REGEX_BADPAT: Message = invalid_regex!("invalid regexp (reg version 0.8)");
pub const INVALID_REGEX_ECOLLATE: Message = invalid_regex!("invalid collating element");
pub const INVALID_REGEX_ECTYPE: Message = invalid_regex!("invalid character class");
pub const INVALID_REGEX_EESCAPE: Message = invalid_regex!("invalid escape \\ sequence");
pub const INVALID_REGEX_ESUBREG: Message = invalid_regex!("invalid backreference number");
pub const INVALID_REGEX_EBRACK: Message = invalid_regex!("brackets [] not balanced");
pub const INVALID_REGEX_EPAREN: Message = invalid_regex!("parentheses () not balanced");
pub const INVALID_REGEX_EBRACE: Message = invalid_regex!("braces {} not balanced");
pub const INVALID_REGEX_BADBR: Message = invalid_regex!("invalid repetition count(s)");
pub const INVALID_REGEX_ERANGE: Message = invalid_regex!("invalid character range");
pub const INVALID_REGEX_BADRPT: Message = invalid_regex!("quantifier operand invalid");
pub const INVALID_REGEX_BADOPT: Message = invalid_regex!("invalid embedded option");
/// For an error text of Tcl that is none of the above.
pub const INVALID_REGEX_OTHER: Message = invalid_regex!("invalid regular expression");

/// Every constant above; a unit test in `rules` checks that none is missing.
pub const ALL: &[Message] = &[
    LITERAL_EXPECTED_DOLLAR_NO_QUOTES,
    LITERAL_EXPECTED_DOLLAR_QUOTES,
    LITERAL_EXPECTED_BRACKET_NO_QUOTES,
    LITERAL_EXPECTED_BRACKET_QUOTES,
    NON_STANDARD_ASCII_CHARS,
    NON_LITERAL_COMMAND,
    UNKNOWN_EVENT,
    DANGEROUS_SWITCH_BODY,
    MISSING_OPTIONS_TERMINATOR_SWITCH,
    MISSING_OPTIONS_TERMINATOR_CLASS,
    MISSING_OPTIONS_TERMINATOR_UNSET,
    MISSING_OPTIONS_TERMINATOR_REGEXP,
    MISSING_OPTIONS_TERMINATOR_TABLE,
    DEPRECATED_COMMAND,
    UNSUPPORTED_COMMAND,
    UNSAFE_COMMAND,
    UNKNOWN_COMMAND,
    BADLY_FORMED_COMMAND,
    BLOCK_WITHOUT_COMMAND,
    DANGEROUS_UNSAFE_SWITCH_BODY,
    UNSAFE_CODE_BLOCK,
    DANGEROUS_UNSAFE_CODE_BLOCK,
    UNSAFE_EXPRESSION,
    DANGEROUS_UNSAFE_EXPRESSION,
    UNKNOWN_MATH_FUNCTION,
    UNPARSABLE_EXPRESSION,
    UNPARSABLE_CODE,
    INVALID_REGEX_BADPAT,
    INVALID_REGEX_ECOLLATE,
    INVALID_REGEX_ECTYPE,
    INVALID_REGEX_EESCAPE,
    INVALID_REGEX_ESUBREG,
    INVALID_REGEX_EBRACK,
    INVALID_REGEX_EPAREN,
    INVALID_REGEX_EBRACE,
    INVALID_REGEX_BADBR,
    INVALID_REGEX_ERANGE,
    INVALID_REGEX_BADRPT,
    INVALID_REGEX_BADOPT,
    INVALID_REGEX_OTHER,
    IRULE_TOO_LARGE,
];

/// The reasons of the INVALID_REGEX_ messages, in Tcl's words.
const INVALID_REGEX_REASONS: &[Message] = &[
    INVALID_REGEX_BADPAT,
    INVALID_REGEX_ECOLLATE,
    INVALID_REGEX_ECTYPE,
    INVALID_REGEX_EESCAPE,
    INVALID_REGEX_ESUBREG,
    INVALID_REGEX_EBRACK,
    INVALID_REGEX_EPAREN,
    INVALID_REGEX_EBRACE,
    INVALID_REGEX_BADBR,
    INVALID_REGEX_ERANGE,
    INVALID_REGEX_BADRPT,
    INVALID_REGEX_BADOPT,
];

/// The message for the error Tcl reports when a pattern does not compile ("couldn't compile
/// regular expression pattern: <reason>"). None for an error that says nothing about the
/// pattern: "out of memory" depends on the machine that compiles, "can't happen" is a bug of
/// the engine, and a text without Tcl's prefix is not a compile error.
pub fn invalid_regex(tcl_error: &str) -> Option<Message> {
    let reason = tcl_error.strip_prefix("couldn't compile regular expression pattern: ")?;
    if matches!(reason, "out of memory" | "\"can't happen\" -- you found a bug") {
        return None;
    }
    let known = INVALID_REGEX_REASONS.iter().find(|m| m.text.strip_prefix("regular expression does not compile: ") == Some(reason));
    Some(known.copied().unwrap_or(INVALID_REGEX_OTHER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_regex_reasons_are_tcl_s() {
        let error = |reason: &str| format!("couldn't compile regular expression pattern: {reason}");
        assert_eq!(invalid_regex(&error("invalid repetition count(s)")), Some(INVALID_REGEX_BADBR));
        assert_eq!(invalid_regex(&error("invalid escape \\ sequence")), Some(INVALID_REGEX_EESCAPE));
        assert_eq!(invalid_regex(&error("something new")), Some(INVALID_REGEX_OTHER));
        assert_eq!(invalid_regex(&error("out of memory")), None);
        assert_eq!(invalid_regex("expected integer but got \"--\""), None);
        assert_eq!(INVALID_REGEX_BADBR.text, "regular expression does not compile: invalid repetition count(s)");
        assert_eq!(INVALID_REGEX_EESCAPE.text, "regular expression does not compile: invalid escape \\ sequence");
        assert_eq!(INVALID_REGEX_REASONS.len() + 1, ALL.iter().filter(|m| m.rule == &rules::INVALID_REGEX).count());
    }
}
