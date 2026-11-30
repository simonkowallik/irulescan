//! The rules behind the findings: one name per kind of finding, used by SARIF output and
//! by options that select findings. The message texts stay in `messages`.

#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    /// Stable kebab-case name.
    pub name: &'static str,
    /// What the rule finds, in one line.
    pub summary: &'static str,
    /// How to fix a finding.
    pub help: &'static str,
    /// False for rules whose finding means that code was not scanned: hiding one would hide
    /// an unknown amount of code.
    pub suppressible: bool,
    /// True when findings of the rule are, or can be, of type "dangerous" (SARIF default level).
    pub dangerous: bool,
    /// SARIF "security-severity" (a string to avoid float formatting); None for quality rules.
    pub security_severity: Option<&'static str>,
    /// SARIF "precision": how often a finding of the rule is a real problem.
    pub precision: &'static str,
    /// SARIF "tags".
    pub tags: &'static [&'static str],
}

const INJECTION: &[&str] = &["security", "injection", "irule"];

pub const UNSAFE_EXPRESSION: Rule = Rule {
    name: "unsafe-expression",
    summary: "expression that is not braced and is substituted twice",
    help: "brace the expression: `expr {1 + $one}`, `if {$a eq \"b\"} {..}`, `while {..} {..}`",
    suppressible: true,
    dangerous: true,
    security_severity: Some("8.0"),
    precision: "high",
    tags: INJECTION,
};
pub const UNSAFE_CODE_BLOCK: Rule = Rule {
    name: "unsafe-code-block",
    summary: "script argument that is not braced and is substituted twice",
    help: "brace the script argument of `if`, `eval`, `catch`, `after`, `for`, `foreach`, `proc`, ...",
    suppressible: true,
    dangerous: true,
    security_severity: Some("8.0"),
    precision: "high",
    tags: INJECTION,
};
pub const UNSAFE_SWITCH_BODY: Rule = Rule {
    name: "unsafe-switch-body",
    summary: "switch patterns and bodies that are not one braced block",
    help: "write all patterns and bodies as one braced block: `switch -- $x { a {..} default {..} }`",
    suppressible: true,
    dangerous: true,
    security_severity: Some("8.0"),
    precision: "high",
    tags: INJECTION,
};
pub const LITERAL_EXPECTED: Rule = Rule {
    name: "literal-expected",
    summary: "substitution where the command expects a literal",
    help: "use a fixed word or a braced value, never a substitution or a quoted string",
    suppressible: true,
    dangerous: true,
    security_severity: Some("7.0"),
    precision: "high",
    tags: &["security", "injection"],
};
pub const MISSING_OPTIONS_TERMINATOR: Rule = Rule {
    name: "missing-options-terminator",
    summary: "options not ended with `--`, an argument can be read as an option",
    help: "add `--` after the last option of `switch`, `regexp`, `regsub`, `unset`, `class` and `table`",
    suppressible: true,
    dangerous: true,
    security_severity: Some("5.0"),
    precision: "high",
    tags: &["security", "injection"],
};
pub const UNSAFE_COMMAND: Rule = Rule {
    name: "unsafe-command",
    summary: "command that evaluates its arguments as code",
    help: "restructure without `uplevel` or `history` (a `proc` with parameters, `upvar`)",
    suppressible: true,
    dangerous: true,
    security_severity: Some("7.5"),
    precision: "high",
    tags: &["security", "injection"],
};
pub const DEPRECATED_COMMAND: Rule = Rule {
    name: "deprecated-command",
    summary: "command that iRules deprecated",
    help: "use the namespaced replacement, e.g. `HTTP::uri` for `http_uri`",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "high",
    tags: &["maintainability", "irule"],
};
pub const UNSUPPORTED_COMMAND: Rule = Rule {
    name: "unsupported-command",
    summary: "Tcl command that is disabled in iRules",
    help: "remove the command, iRules do not provide it",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "high",
    tags: &["correctness", "irule"],
};
pub const UNKNOWN_COMMAND: Rule = Rule {
    name: "unknown-command",
    summary: "command that irulescan does not know",
    help: "check spelling and case, or verify the command against the F5 iRules reference",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "medium",
    tags: &["correctness", "irule"],
};
pub const UNKNOWN_EVENT: Rule = Rule {
    name: "unknown-event",
    summary: "`when` event that irulescan does not know",
    help: "check the event name for a typo",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "medium",
    tags: &["correctness", "irule"],
};
pub const BADLY_FORMED_COMMAND: Rule = Rule {
    name: "badly-formed-command",
    summary: "command with a wrong number or order of arguments, its code is not scanned",
    help: "check the command syntax; code in its arguments is not scanned until it is fixed",
    suppressible: false,
    dangerous: true,
    security_severity: None,
    precision: "high",
    tags: &["correctness"],
};
pub const NON_LITERAL_COMMAND: Rule = Rule {
    name: "non-literal-command",
    summary: "command name that is a substitution, the command cannot be scanned",
    help: "call commands by name so the code can be checked",
    suppressible: true,
    dangerous: false,
    security_severity: Some("3.0"),
    precision: "medium",
    tags: &["security", "analysis-limitation"],
};
pub const NON_ASCII_CHARACTERS: Rule = Rule {
    name: "non-ascii-characters",
    summary: "token or comment with characters outside printable ASCII and white space",
    help: "remove or escape non-ASCII characters (look-alike letters, invisible spaces, smart quotes)",
    suppressible: true,
    dangerous: false,
    security_severity: Some("5.0"),
    precision: "medium",
    tags: &["security", "obfuscation"],
};
pub const UNKNOWN_MATH_FUNCTION: Rule = Rule {
    name: "unknown-math-function",
    summary: "math function that iRule expressions do not provide",
    help: "use only `abs`, `double`, `int`, `rand`, `round`, `srand` and `wide`",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "high",
    tags: &["correctness", "irule"],
};
pub const UNPARSABLE_EXPRESSION: Rule = Rule {
    name: "unparsable-expression",
    summary: "braced expression that is not valid iRule expression syntax, it is not scanned",
    help: "fix the expression syntax; its content is not scanned until then",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "high",
    tags: &["correctness"],
};
pub const UNPARSABLE_CODE: Rule = Rule {
    name: "unparsable-code",
    summary: "code that cannot be parsed, it is not scanned",
    help: "add the missing close brace, quote or bracket; the code is not scanned until then",
    suppressible: false,
    dangerous: true,
    security_severity: None,
    precision: "high",
    tags: &["correctness"],
};
pub const SECURITY_ADVISORY: Rule = Rule {
    name: "security-advisory",
    summary: "command named as the vulnerable component in an F5 security advisory",
    help: "check in the K article of the message whether the BIG-IP version is affected",
    suppressible: true,
    dangerous: false,
    security_severity: Some("5.0"),
    precision: "low",
    tags: &["security", "advisory"],
};
pub const INVALID_REGEX: Rule = Rule {
    name: "invalid-regex",
    summary: "literal regular expression that does not compile",
    help: "fix the pattern (the message gives Tcl's reason): `regexp`, `regsub`, `lsearch -regexp` and `switch -regexp` raise a runtime error for it and `matches_regex` is false for every string; a repetition count may be 255 at most, check a longer length with `string length` instead",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "very-high",
    tags: &["correctness", "irule"],
};
pub const IRULE_TOO_LARGE: Rule = Rule {
    name: "irule-too-large",
    summary: "iRule larger than BIG-IP stores",
    help: "BIG-IP refuses an iRule of more than 65,519 characters: split it into several rules, for example procs in a library rule called with `call lib::proc`",
    suppressible: true,
    dangerous: false,
    security_severity: None,
    precision: "very-high",
    tags: &["correctness", "irule"],
};

/// Every rule, in a fixed order (SARIF uses the position as ruleIndex).
pub const RULES: &[&Rule] = &[
    &UNSAFE_EXPRESSION,
    &UNSAFE_CODE_BLOCK,
    &UNSAFE_SWITCH_BODY,
    &LITERAL_EXPECTED,
    &MISSING_OPTIONS_TERMINATOR,
    &UNSAFE_COMMAND,
    &DEPRECATED_COMMAND,
    &UNSUPPORTED_COMMAND,
    &UNKNOWN_COMMAND,
    &UNKNOWN_EVENT,
    &BADLY_FORMED_COMMAND,
    &NON_LITERAL_COMMAND,
    &NON_ASCII_CHARACTERS,
    &UNKNOWN_MATH_FUNCTION,
    &UNPARSABLE_EXPRESSION,
    &UNPARSABLE_CODE,
    &SECURITY_ADVISORY,
    &INVALID_REGEX,
    &IRULE_TOO_LARGE,
];

/// The rule of that name, ignoring ASCII case.
pub fn by_name(name: &str) -> Option<&'static Rule> {
    RULES.iter().copied().find(|rule| rule.name.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irule_data::IRULE_ADVISORIES;
    use crate::messages;

    #[test]
    fn names_are_unique_kebab_case_and_not_all() {
        for (i, rule) in RULES.iter().enumerate() {
            assert!(
                rule.name.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase())),
                "{}",
                rule.name
            );
            assert_ne!(rule.name, "all");
            assert!(RULES[i + 1..].iter().all(|other| other.name != rule.name), "{} twice", rule.name);
        }
        assert_eq!(RULES.len(), 19);
    }

    #[test]
    fn sarif_fields_are_valid() {
        for rule in RULES {
            assert!(["high", "medium", "low", "very-high"].contains(&rule.precision), "{}", rule.name);
            assert!(!rule.tags.is_empty(), "{}", rule.name);
            if let Some(severity) = rule.security_severity {
                assert!(severity.parse::<f32>().is_ok_and(|s| (0.0..=10.0).contains(&s)), "{}", rule.name);
                assert!(rule.tags.contains(&"security"), "{}", rule.name);
            }
        }
    }

    #[test]
    fn every_rule_has_a_message() {
        for rule in RULES {
            let used = messages::ALL.iter().any(|m| m.rule == *rule);
            assert!(used || **rule == SECURITY_ADVISORY, "{} has no message", rule.name);
        }
    }

    #[test]
    fn a_text_names_one_rule() {
        for (i, message) in messages::ALL.iter().enumerate() {
            for other in &messages::ALL[i + 1..] {
                assert!(other.text != message.text || other.rule == message.rule, "{}", message.text);
            }
            assert!(IRULE_ADVISORIES.iter().all(|a| a.message != message.text), "{}", message.text);
        }
    }

    #[test]
    fn every_message_constant_is_listed() {
        // one more for ALL itself
        assert_eq!(include_str!("messages.rs").matches("pub const ").count(), messages::ALL.len() + 1);
    }

    #[test]
    fn skill_names_every_rule() {
        let skill = include_str!("../skills/irulescan/SKILL.md");
        for rule in RULES {
            assert!(skill.contains(&format!("`{}`", rule.name)), "{} missing in SKILL.md", rule.name);
        }
    }

    #[test]
    fn lookup_ignores_case() {
        assert_eq!(by_name("Unknown-Command"), Some(&UNKNOWN_COMMAND));
        assert_eq!(by_name("all"), None);
    }
}
