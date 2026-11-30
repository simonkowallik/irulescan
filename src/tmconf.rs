//! Finds the rule objects in a BIG-IP configuration file (bigip.conf, output of "tmsh list").
//!
//! The module only locates rule objects and hands out slices of the input; it does not scan
//! anything. Format rules it relies on (measured on BIG-IP 21.1.0.4):
//!
//! * A stored file starts with "#TMSH-VERSION: ..."; "tmsh list" output has no such line.
//! * An object starts at column 0 with "<module> <type words> <name> {" and nested lines are
//!   indented. Rule objects are "ltm rule <name> {", "gtm rule <name> {" and, in very old
//!   exports, "rule <name> {". The name is one word without white space.
//! * The iRule text inside a rule object is stored as its author wrote it, so lines can start at
//!   column 0 and a lone "}" at column 0 is normal. The end of the object is therefore found by
//!   brace matching only, with the rules of Tcl braces: "{" opens, "}" closes, a backslash makes
//!   the next character ordinary (backslash-newline included). Quotes and comments do not protect
//!   braces. BIG-IP refuses rules that do not balance this way, so this is exact.
//! * Properties ("nowrite nodelete", "partition P", "definition-signature ...") sit inside the
//!   same braces as the code. They are not separated here; [RULE_PROPERTIES] tells the caller
//!   which top level commands of a body are not iRule code.
//! * CRLF line ends are accepted, and a byte order mark in front of the text is skipped.
//!
//! Accepted limitation: other objects (pools, monitors, data groups, iApp templates, cli scripts)
//! are never parsed, because their text may hold unbalanced braces or quotes and one cannot know
//! where they end without interpreting them. A rule header is recognised only at column 0 at the
//! start of a line with exactly the shape above. A line inside another object that starts at
//! column 0 with "ltm rule x {" is taken for a rule; this errs on the side of scanning more.
//! After a rule object scanning continues on the line after its closing brace, after a broken
//! header on the next line.
//!
//! All results are sub-slices of the input, so callers can compute line numbers from offsets.
//! The input is untrusted: nothing here panics and the run time is linear in the input size.

use std::collections::HashMap;

/// Words that start a property of a rule object, not iRule code (top level of a rule body).
pub const RULE_PROPERTIES: &[&str] = &[
    "app-service",
    "definition-checksum",
    "definition-signature",
    "ignore-verification",
    "metadata",
    "nodelete",
    "nowrite",
    "partition",
    "signing-key",
    "verification-status",
];

/// Modules a configuration object can start with.
const MODULES: &[&str] = &[
    "ltm", "gtm", "net", "sys", "auth", "cm", "apm", "asm", "security", "pem", "cli", "analytics", "wom", "ilx",
    "ips", "subscriber-management", "util", "vcmp", "wam",
];

/// Editors on Windows put a byte order mark in front of the text; it is not part of the first line.
fn without_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// How a rule object is introduced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// "ltm rule"
    Ltm,
    /// "gtm rule"
    Gtm,
    /// "rule"
    Bare,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    /// A rule object. name as written in the header ("/Common/f/r", "r", "Common/r").
    /// body is the text between the object's braces, a slice of the input.
    Rule { kind: Kind, name: &'a str, body: &'a str },
    /// A header that looks like a rule object but whose braces never close, or whose line does
    /// not have the shape "<kind> <name> {". header is that line, a slice of the input.
    Broken { header: &'a str },
}

/// True when the text is a BIG-IP configuration file rather than an iRule.
pub fn is_tmconf(text: &str) -> bool {
    let text = without_bom(text);
    if text.starts_with("#TMSH-VERSION:") {
        return true;
    }
    // A comment before the first object is common; blank lines may carry white space or "\r".
    let first = text.lines().find(|l| !l.trim().is_empty() && !l.starts_with('#'));
    let Some(line) = first else { return false };
    let Some((word, _)) = line.split_once(' ') else { return false };
    (MODULES.contains(&word) || word == "rule") && line.contains('{')
}

/// Index of the "}" that closes the "{" at byte index open, by the rules of Tcl braces.
/// None when s has no "{" there or the braces never balance.
pub fn matching_brace(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open;
    // Only ASCII bytes are compared, and a UTF-8 continuation byte is never ASCII, so skipping
    // one byte after a backslash cannot split a character into something that looks like a brace.
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\\' => i += 1,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Every "{" from index from on with the "}" that closes it. Used once the first search ran to
/// the end of the text without success: asking each following header on its own would rescan
/// the rest of the text every time. A header's "{" follows white space, so it is never the
/// character a backslash escapes, and it is a token of this scan as well as of its own.
fn all_pairs(s: &str, from: usize) -> HashMap<usize, usize> {
    let bytes = s.as_bytes();
    let mut pairs = HashMap::new();
    let mut stack = Vec::new();
    let mut i = from;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\\' => i += 1,
            b'{' => stack.push(i),
            b'}' => {
                if let Some(open) = stack.pop() {
                    pairs.insert(open, i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    pairs
}

/// Kind and prefix length when the line starts like a rule header.
fn header_prefix(line: &str) -> Option<(Kind, usize)> {
    [("ltm rule ", Kind::Ltm), ("gtm rule ", Kind::Gtm), ("rule ", Kind::Bare)]
        .iter()
        .find(|(p, _)| line.starts_with(p))
        .map(|&(p, k)| (k, p.len()))
}

/// All rule objects of the text, in order.
pub fn items(text: &str) -> Vec<Item<'_>> {
    let mut out = Vec::new();
    let mut pairs: Option<HashMap<usize, usize>> = None;
    let mut pos = text.len() - without_bom(text).len();
    while pos < text.len() {
        let line_end = text[pos..].find('\n').map_or(text.len(), |o| pos + o);
        let next_line = (line_end + 1).min(text.len());
        let line = &text[pos..line_end];
        let Some((kind, prefix)) = header_prefix(line) else {
            pos = next_line;
            continue;
        };
        let header = line.strip_suffix('\r').unwrap_or(line);
        let rest = &header[prefix..];
        let name_len = rest.find([' ', '\t']).unwrap_or(rest.len());
        let after_name = rest[name_len..].trim_start_matches([' ', '\t']);
        if name_len == 0 || !after_name.starts_with('{') {
            out.push(Item::Broken { header });
            pos = next_line;
            continue;
        }
        let open = pos + header.len() - after_name.len();
        let close = match &pairs {
            Some(p) => p.get(&open).copied(),
            None => {
                let found = matching_brace(text, open);
                if found.is_none() {
                    pairs = Some(all_pairs(text, open));
                }
                found
            }
        };
        match close {
            Some(close) => {
                out.push(Item::Rule { kind, name: &rest[..name_len], body: &text[open + 1..close] });
                pos = text[close..].find('\n').map_or(text.len(), |o| close + o + 1);
            }
            None => {
                out.push(Item::Broken { header });
                pos = next_line;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/bigip/tmconf/bigip.conf");

    #[test]
    fn matching_brace_cases() {
        let cases: &[(&str, usize, Option<usize>)] = &[
            ("{}", 0, Some(1)),
            ("{a{b}c}", 0, Some(6)),
            ("{a{b}c}", 2, Some(4)),
            ("x{}", 1, Some(2)),
            ("{a\\}b}", 0, Some(5)),
            ("{a\\{b}", 0, Some(5)),
            ("{a\\\\}", 0, Some(4)),
            ("{a\\\n}", 0, Some(4)),
            ("{\"}\"}", 0, Some(2)),
            ("{\"{\"}", 0, None),
            ("{# }\n}", 0, Some(3)),
            ("{# {\n}", 0, None),
            ("{a", 0, None),
            ("{a{b}", 0, None),
            ("{a\\", 0, None),
            ("{\\", 0, None),
            ("a}", 0, None),
            ("{}", 5, None),
            ("{\u{e9}\\\u{e9}}", 0, Some(6)),
            ("", 0, None),
        ];
        for &(s, open, want) in cases {
            assert_eq!(matching_brace(s, open), want, "input {s:?} at {open}");
        }
    }

    #[test]
    fn is_tmconf_cases() {
        let cases: &[(&str, bool)] = &[
            ("#TMSH-VERSION: 21.1.0.4\n", true),
            ("#TMSH-VERSION: 21.1.0.4", true),
            ("ltm rule /Common/r {\n}\n", true),
            ("# note\n\n  \n#more\nltm pool p {\n}\n", true),
            ("# note\r\n\r\nltm rule r {\r\n}\r\n", true),
            ("rule r {\n}\n", true),
            ("sys application template /Common/t {\n}", true),
            ("ilx workspace w {\n}", true),
            ("ltm rule r\n", false),
            ("ltm\n", false),
            ("ltm {\n", true),
            ("rule\n", false),
            ("rule {\n", true),
            ("when HTTP_REQUEST {\n}\n", false),
            ("proc p {} {\n}\n", false),
            ("priority 1\nwhen A {\n}", false),
            ("timing on\nwhen A {\n}", false),
            ("  ltm rule r {\n}\n", false),
            ("# comment\nwhen A {\n}\n", false),
            ("\u{feff}#TMSH-VERSION: 21.1.0.4\n", true),
            ("\u{feff}ltm rule r {\n}\n", true),
            ("\u{feff}when A {\n}\n", false),
            ("subscriber-management profile /Common/p {\n}\n", true),
            ("# only\n# comments\n", false),
            ("", false),
            ("\n\n", false),
            ("foo bar {\n", false),
        ];
        for &(s, want) in cases {
            assert_eq!(is_tmconf(s), want, "input {s:?}");
        }
        assert!(is_tmconf(include_str!("../tests/bigip/tmconf.irule")));
        assert!(is_tmconf(FIXTURE));
    }

    /// Compact form of the items: "ltm:name:body" or "broken:header".
    fn show(text: &str) -> Vec<String> {
        items(text)
            .iter()
            .map(|i| match i {
                Item::Rule { kind, name, body } => {
                    let k = match kind {
                        Kind::Ltm => "ltm",
                        Kind::Gtm => "gtm",
                        Kind::Bare => "rule",
                    };
                    format!("{k}:{name}:{body}")
                }
                Item::Broken { header } => format!("broken:{header}"),
            })
            .collect()
    }

    #[test]
    fn items_cases() {
        let cases: &[(&str, &[&str])] = &[
            ("", &[]),
            ("ltm rule r {\n x\n}\n", &["ltm:r:\n x\n"]),
            ("ltm rule /Common/f/r {\n x\n}", &["ltm:/Common/f/r:\n x\n"]),
            ("ltm rule Common/r {a}\n", &["ltm:Common/r:a"]),
            ("gtm rule /Common/g {\n x\n}\n", &["gtm:/Common/g:\n x\n"]),
            ("rule Folder/r {\n x\n}\n", &["rule:Folder/r:\n x\n"]),
            ("ltm rule /Common/r { when A { pool p } }\n", &["ltm:/Common/r: when A { pool p } "]),
            ("ltm rule r {\nwhen A {\n x\n}\n}\n", &["ltm:r:\nwhen A {\n x\n}\n"]),
            ("ltm rule r\n", &["broken:ltm rule r"]),
            ("ltm rule r x\n", &["broken:ltm rule r x"]),
            ("ltm rule a b {\n}\n", &["broken:ltm rule a b {"]),
            ("ltm rule r\n{\n}\n", &["broken:ltm rule r"]),
            ("ltm rule  {\n}\n", &["broken:ltm rule  {"]),
            ("ltm rule r {\n x\n", &["broken:ltm rule r {"]),
            ("ltm rule r {} tail {\nltm rule s {x}\n", &["ltm:r:", "ltm:s:x"]),
            ("ltm rule r {x}\nltm rule s {y}\n", &["ltm:r:x", "ltm:s:y"]),
            ("ltm rule r {x}ltm rule s {y}\n", &["ltm:r:x"]),
            ("ltm rule r {x}\n ltm rule s {y}\n", &["ltm:r:x"]),
            (" ltm rule r {x}\n", &[]),
            ("ltm pool p {\n}\nltm rule r {x}\nltm monitor m {\n send \"{\n}\n", &["ltm:r:x"]),
            ("ltm rule r {\r\n x\r\n}\r\nltm rule s\r\n", &["ltm:r:\r\n x\r\n", "broken:ltm rule s"]),
            ("ltm rule r {\\\n}\n}\nltm rule s {y}\n", &["ltm:r:\\\n", "ltm:s:y"]),
            ("ltm rule a {\nltm rule b {y}\n", &["broken:ltm rule a {", "ltm:b:y"]),
            ("ltm rule a {\nltm rule b {\n", &["broken:ltm rule a {", "broken:ltm rule b {"]),
            ("ltm rule r\t{x}\n", &["ltm:r:x"]),
            ("\u{feff}ltm rule r {x}\nltm rule s {y}\n", &["ltm:r:x", "ltm:s:y"]),
            ("ltm rule-x r {x}\nltmrule r {x}\n", &[]),
        ];
        for &(text, want) in cases {
            assert_eq!(show(text), want, "input {text:?}");
        }
    }

    #[test]
    fn large_inputs_finish() {
        // 50,000 lines of closed rules
        let good = "ltm rule /Common/r {\nwhen A {\n x\n}\n}\n".repeat(10_000);
        assert_eq!(items(&good).len(), 10_000);
        // 50,000 headers whose braces never close must not rescan the text each time
        let open = "ltm rule /Common/r {\n".repeat(50_000);
        assert_eq!(items(&open).len(), 50_000);
        // nested unclosed headers where only some close
        let mixed = "ltm rule r {\n".repeat(25_000) + &"}\n".repeat(10_000);
        // 15,000 unclosed headers, then one that closes at the last "}" and swallows the rest
        assert_eq!(items(&mixed).len(), 15_001);
        let junk = "x {\n".repeat(50_000);
        assert!(items(&junk).is_empty());
    }

    fn inside(text: &str, part: &str) -> bool {
        let start = text.as_ptr() as usize;
        let p = part.as_ptr() as usize;
        p >= start && p + part.len() <= start + text.len()
    }

    /// Checks the promises about the items of one text.
    fn check_items(text: &str) {
        for item in items(text) {
            match item {
                Item::Rule { name, body, .. } => {
                    assert!(inside(text, name) && inside(text, body), "slice outside of input");
                    assert!(!name.is_empty() && !name.contains([' ', '\t', '\n']));
                    let wrapped = format!("{{{body}}}");
                    assert_eq!(matching_brace(&wrapped, 0), Some(wrapped.len() - 1), "unbalanced {body:?}");
                }
                Item::Broken { header } => {
                    assert!(inside(text, header), "slice outside of input");
                    assert!(!header.contains('\n'));
                }
            }
        }
        let _ = is_tmconf(text);
    }

    #[test]
    fn slices_come_from_the_input() {
        check_items(FIXTURE);
        let crlf = FIXTURE.replace('\n', "\r\n");
        check_items(&crlf);
        assert_eq!(show(&crlf).len(), show(FIXTURE).len());
    }

    #[test]
    fn fixture_items() {
        let found: Vec<(Kind, &str, &str, &str)> = items(FIXTURE)
            .into_iter()
            .map(|i| match i {
                Item::Rule { kind, name, body } => {
                    let b = body.trim_matches(|c| c == '\n' || c == '\r');
                    (kind, name, b.lines().next().unwrap_or(""), b.lines().last().unwrap_or(""))
                }
                Item::Broken { header } => (Kind::Bare, "BROKEN", header, ""),
            })
            .collect();
        let want = vec![
            (Kind::Ltm, "/Common/f1/f2/a", "when HTTP_REQUEST {", "}"),
            (Kind::Gtm, "/Common/g", "    when DNS_REQUEST {", "    }"),
            (
                Kind::Ltm,
                "/Common/_sys_https_redirect",
                "    nowrite nodelete",
                "definition-signature dGhpcyBpcyBub3QgYSByZWFsIHNpZ25hdHVyZSwganVzdCBiYXNlNjQgdGV4dA==",
            ),
            (Kind::Ltm, "/P/app.app/r", "    app-service none", "}"),
            (Kind::Ltm, "/Common/oneline", " when HTTP_REQUEST { pool web_pool } ", " when HTTP_REQUEST { pool web_pool } "),
            (Kind::Ltm, "/Common/escaped", "    when HTTP_REQUEST {", "    }"),
            (Kind::Ltm, "/Common/signed", "    nowrite nodelete", "signing-key /Common/signing_key"),
            (Kind::Bare, "BROKEN", "ltm rule /Common/unterminated {", ""),
        ];
        assert_eq!(found, want);
        let bodies: Vec<&str> = items(FIXTURE)
            .iter()
            .filter_map(|i| if let Item::Rule { body, .. } = i { Some(*body) } else { None })
            .collect();
        assert!(bodies[0].contains("\n}\nwhen CLIENT_CLOSED {"));
        assert!(bodies[0].contains("expr [HTTP::uri]"));
        assert!(bodies[5].contains("\\{ and close \\}"));
    }

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn no_panic_on_prefixes_and_random_text() {
        for end in 0..=FIXTURE.len() {
            if FIXTURE.is_char_boundary(end) {
                check_items(&FIXTURE[..end]);
            }
        }
        const PIECES: &[&str] = &[
            "ltm rule ", "gtm rule ", "rule ", "ltm ", " {", "{", "}", "\\", "\n", "\r\n", "\r", "x", "name", " ", "\t", "#",
            "\"", "\u{e9}", "\u{feff}", "\u{1f600}", "when A ", "#TMSH-VERSION: 1\n", "\0",
        ];
        let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
        for _ in 0..600 {
            let n = (rng.next() % 60) as usize;
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(PIECES[(rng.next() % PIECES.len() as u64) as usize]);
            }
            check_items(&s);
        }
        // arbitrary bytes that happen to be valid UTF-8
        for _ in 0..300 {
            let n = (rng.next() % 80) as usize;
            let bytes: Vec<u8> = (0..n).map(|_| (rng.next() % 256) as u8).collect();
            if let Ok(s) = std::str::from_utf8(&bytes) {
                check_items(s);
            }
        }
    }

    #[test]
    fn properties_are_sorted_words() {
        let mut sorted = RULE_PROPERTIES.to_vec();
        sorted.sort();
        assert_eq!(sorted, RULE_PROPERTIES);
    }
}
