#![allow(deprecated)]
use std::ffi::CString;
use std::ffi::CStr;
use std::mem::zeroed;
use std::os::raw::{c_char, c_int};
use std::sync::Mutex;

use self::TokenType::*;
use crate::tcl_ffi as tcl;

// One Tcl interpreter for the whole process. Tcl interpreters are not safe to share between
// threads, so every use goes through this lock (the API and MCP servers scan on several threads).
struct Interp(*mut tcl::Tcl_Interp);
unsafe impl Send for Interp {}
static INTERP: Mutex<Option<Interp>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TokenType {
    Word = 1, // TCL_TOKEN_WORD
    SimpleWord = 2, // TCL_TOKEN_SIMPLE_WORD
    Text = 4, // TCL_TOKEN_TEXT
    Bs = 8, // TCL_TOKEN_BS
    Command = 16, // TCL_TOKEN_COMMAND
    Variable = 32, // TCL_TOKEN_VARIABLE
    SubExpr = 64, // TCL_TOKEN_SUB_EXPR
    Operator = 128, // TCL_TOKEN_OPERATOR
    ExpandWord = 256, // TCL_TOKEN_EXPAND_WORD (Tcl 8.5+, never produced by Tcl 8.4)
}

impl TokenType {
    fn from_raw(value: i64) -> Option<TokenType> {
        Some(match value {
            1 => Word,
            2 => SimpleWord,
            4 => Text,
            8 => Bs,
            16 => Command,
            32 => Variable,
            64 => SubExpr,
            128 => Operator,
            256 => ExpandWord,
            _ => return None,
        })
    }
}

#[derive(Debug, PartialEq)]
pub struct TclParse<'a> {
    pub comment: Option<&'a str>,
    /// The command; after a parse error the text that was skipped for it.
    pub command: Option<&'a str>,
    pub tokens: Vec<TclToken<'a>>,
    pub error: Option<ParseError<'a>>,
}

/// Why and where the Tcl parser gave up.
#[derive(Debug, PartialEq)]
pub struct ParseError<'a> {
    pub message: String,
    /// The input from the position the parser names (an open brace, quote or bracket that is
    /// not closed, for example) to its end.
    pub at: &'a str,
}
#[derive(Debug, PartialEq)]
pub struct TclToken<'a> {
    pub ttype: TokenType,
    pub val: &'a str,
    pub tokens: Vec<TclToken<'a>>,
}
impl<'b> TclToken<'b> {
    pub fn iter<'a>(&'a self) -> TclTokenIter<'a, 'b> {
        TclTokenIter {
            token: self,
            cur: 0,
        }
    }
    fn traverse(&self, num: usize) -> (usize, Option<&TclToken<'b>>) {
        if num == 0 {
            return (0, Some(self));
        }
        let mut numleft = num - 1;
        for subtok in self.tokens.iter() {
            match subtok.traverse(numleft) {
                (0, Some(tok)) => {
                    return (0, Some(tok));
                }
                (n, None) => {
                    numleft = n;
                }
                _ => assert!(false),
            }
        }
        return (numleft, None);
    }
}
pub struct TclTokenIter<'a, 'b: 'a> {
    token: &'a TclToken<'b>,
    cur: usize,
}
impl<'b, 'c: 'b> Iterator for TclTokenIter<'b, 'c> {
    type Item = &'b TclToken<'c>;
    fn next(&mut self) -> Option<&'b TclToken<'c>> {
        self.cur += 1;
        let ret: Option<&'b TclToken<'c>> = match self.token.traverse(self.cur - 1) {
            (0, Some(tok)) => Some(tok),
            (0, None) => None,
            x => panic!(
                "ERROR: Invalid traverse return {:?}, iterator called after finish?",
                x
            ),
        };
        return ret;
    }
}

/// `text` with every backslash sequence replaced the way Tcl substitutes a word, in Tcl's
/// internal encoding (so not always UTF-8: "\0" becomes the bytes C0 80). None for text with a
/// NUL byte, which Tcl cannot read.
pub fn backslash_subst(text: &str) -> Option<Vec<u8>> {
    if !text.contains('\\') {
        return Some(text.as_bytes().to_vec());
    }
    let c_text = CString::new(text).ok()?;
    let bytes = text.as_bytes();
    let mut value = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        // a backslash at the end of a word stays a backslash, as the parser leaves it
        if bytes[at] == b'\\' && at + 1 == bytes.len() {
            value.push(b'\\');
            break;
        }
        if bytes[at] != b'\\' {
            value.push(bytes[at]);
            at += 1;
            continue;
        }
        let mut read: c_int = 0;
        let mut out = [0 as c_char; 8];
        // SAFETY: the source pointer is inside the NUL-terminated copy (at < its length), and
        // a character follows the backslash (the case above). Tcl reads no further than the NUL:
        // every sequence ends at a character that is not a digit, hex digit or white space. It writes at most TCL_UTF_MAX (3) bytes into `out`.
        // The function uses no interpreter, so it needs no lock.
        let written = unsafe { tcl::Tcl_UtfBackslash(c_text.as_ptr().add(at), &mut read, out.as_mut_ptr()) };
        let written = usize::try_from(written).unwrap_or(0).min(out.len());
        value.extend(out[..written].iter().map(|&b| b as u8));
        // at least the backslash, at most the rest of the text
        at += usize::try_from(read).unwrap_or(0).clamp(1, bytes.len() - at);
    }
    Some(value)
}

/// Longest pattern that is compiled, in bytes. BIG-IP stores no iRule longer than 65,519
/// characters, so a longer pattern cannot be on a device.
pub const MAX_REGEX_PATTERN: usize = 65_536;

/// Stack of the thread that compiles. The engine recurses per nested group and per element of
/// a sequence of groups; a pattern of MAX_REGEX_PATTERN bytes needs some 50 MB at most, more than
/// the threads of the servers have. The memory is reserved, only the used part is taken.
const REGEX_STACK: usize = 256 << 20;

/// The error Tcl reports when it compiles `pattern` as a regular expression with `flags`
/// (TCL_REG_* of tcl_ffi), as the regexp commands do; None when the pattern compiles. The
/// pattern is in Tcl's internal encoding, as `backslash_subst` returns it. A pattern with a NUL
/// byte is not compiled (None): the compiler's cache compares patterns as C strings. Neither is
/// one longer than MAX_REGEX_PATTERN. Compiling takes time and memory that grow fast with
/// repetition counts and groups: callers make the pattern small first.
pub fn regex_compile_error(pattern: &[u8], flags: c_int) -> Option<String> {
    if pattern.contains(&0) || pattern.len() > MAX_REGEX_PATTERN {
        return None;
    }
    let length = c_int::try_from(pattern.len()).ok()?;
    let compile = || {
        let mut guard = INTERP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        // SAFETY: the interpreter is used under the lock only (Tcl is built without thread
        // support, so an interpreter may be used from any thread, one at a time).
        // Tcl_NewStringObj copies `length` bytes of `pattern`, which has that length. The
        // object is ours alone: one reference is taken before the compiler sees it and dropped
        // at the end, which frees it and its compiled form (the compiler keeps its own copy in
        // its cache). The error message is copied out of the interpreter's result before
        // anything else uses the interpreter. Nothing here calls back into Rust, so the lock is
        // not held across the scanner.
        unsafe {
            let interp = guard.get_or_insert_with(|| Interp(tcl::Tcl_CreateInterp())).0;
            let file = c"rstcl.rs".as_ptr();
            let object = tcl::Tcl_NewStringObj(pattern.as_ptr().cast(), length);
            tcl::Tcl_DbIncrRefCount(object, file, 0);
            let error = tcl::Tcl_GetRegExpFromObj(interp, object, flags)
                .is_null()
                .then(|| CStr::from_ptr(tcl::Tcl_GetStringResult(interp)).to_string_lossy().into_owned());
            tcl::Tcl_DbDecrRefCount(object, file, 0);
            error
        }
    };
    // a thread that cannot be started leaves the pattern unchecked
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().name("regex".into()).stack_size(REGEX_STACK).spawn_scoped(scope, compile);
        thread.ok()?.join().ok()?
    })
}

pub fn parse_command<'a>(string: &'a str) -> (TclParse<'a>, &'a str) {
    return parse(string, true, false);
}

pub fn parse_script<'a>(script: &'a str) -> Vec<TclParse<'a>> {
    let mut commands = vec![];
    let mut rest = script.trim_start();
    while !rest.is_empty() {
        let (parse, remaining) = parse_command(rest);
        let consumed = rest.len() - remaining.len();
        commands.push(parse);
        rest = match consumed {
            // cannot happen for text that starts with a non-space character, but would loop forever
            0 => rest.split_once('\n').map_or("", |(_, next)| next),
            _ => remaining,
        }
        .trim_start();
    }
    return commands;
}

/// Length of a command that failed to parse: up to the end of the first line on which its
/// braces are balanced, or all of it. Parsing goes on after it, so that one error hides as
/// little code as possible. Not after an open brace that is never closed: the command then
/// takes the rest of the text, and nothing after that brace is parsed or scanned.
fn failed_command_len(command: &str) -> usize {
    let bytes = command.as_bytes();
    let mut depth: i64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // "${" of a variable name that is not closed is the likely error, not a block
            b'\\' | b'$' if bytes[i] == b'\\' || bytes.get(i + 1) == Some(&b'{') => i += 1,
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'\n' if depth <= 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

pub fn parse_expr<'a>(string: &'a str) -> (TclParse<'a>, &'a str) {
    return parse(string, false, true);
}

fn parse<'a>(string: &'a str, is_command: bool, is_expr: bool) -> (TclParse<'a>, &'a str) {
    // Tcl reads a C string: a NUL byte would end it early, so the text from the command on
    // is refused (the scanner cuts its input at the first NUL byte before parsing).
    let Ok(string_cstr) = CString::new(string.as_bytes()) else {
        let at = string.find('\0').map_or("", |nul| &string[nul..]);
        let error = ParseError { message: "NUL character".to_string(), at };
        return (TclParse { comment: None, command: Some(string), tokens: vec![], error: Some(error) }, "");
    };
    // A panic further down (an assertion on an unexpected token tree) must not block later scans.
    let mut guard = INTERP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    unsafe {
        let interp = guard.get_or_insert_with(|| Interp(tcl::Tcl_CreateInterp())).0;
        let mut parse_struct: tcl::Tcl_Parse = zeroed();
        let parse_ptr: *mut tcl::Tcl_Parse = &mut parse_struct;

        let string_ptr = string_cstr.as_ptr();
        let string_start_addr = string_ptr as usize;

        let parsed_status = match (is_command, is_expr) {
            (true, false) => tcl::Tcl_ParseCommand(interp, string_ptr, -1, 0, parse_ptr),
            (false, true) => tcl::Tcl_ParseExpr(interp, string_ptr, -1, parse_ptr),
            _ => panic!("UNPARSABLE: Invalid parse configuration"),
        };

        if parsed_status != 0 {
            let message = CStr::from_ptr(tcl::Tcl_GetStringResult(interp)).to_string_lossy().into_owned();
            let offset = |ptr: *const c_char| {
                (ptr as usize)
                    .checked_sub(string_start_addr)
                    .filter(|&at| at <= string.len() && string.is_char_boundary(at))
            };
            let start = if is_command { offset(parse_struct.commandStart).unwrap_or(0) } else { 0 };
            let at = offset(parse_struct.term).filter(|&at| at >= start).unwrap_or(start);
            tcl::Tcl_FreeParse(parse_ptr);
            let end = if is_command { start + failed_command_len(&string[start..]) } else { string.len() };
            // Tcl names the innermost error: for an open quote or bracket that runs into a
            // later line's error, that position says nothing about this command.
            let at = if at < end { at } else { start };
            let error = ParseError { message, at: &string[at..] };
            let command = is_command.then(|| &string[start..end]);
            return (TclParse { comment: None, command, tokens: vec![], error: Some(error) }, &string[end..]);
        }

        let tokens = make_tokens(string, string_start_addr, &parse_struct);

        let (tclparse_result, remaining_str) = match (is_command, is_expr) {
            (true, false) => {
                assert!(tokens.len() == parse_struct.numWords as usize);
                let comment_str = match parse_struct.commentSize as usize {
                    0 => None,
                    l => {
                        let offset = parse_struct.commentStart as usize - string_start_addr;
                        Some(&string[offset..offset + l])
                    }
                };
                let command_len = parse_struct.commandSize as usize;
                let command_off = parse_struct.commandStart as usize - string_start_addr;
                let command_val = Some(&string[command_off..command_off + command_len]);
                let remaining_after_command = &string[command_off + command_len..];
                (
                    TclParse {
                        comment: comment_str,
                        command: command_val,
                        tokens: tokens,
                        error: None,
                    },
                    remaining_after_command,
                )
            }
            (false, true) => (
                TclParse {
                    comment: None,
                    command: None,
                    tokens: tokens,
                    error: None,
                },
                "", // Tcl_ParseExpr consumes the whole string or errors
            ),
            _ => panic!("UNPARSABLE: Unreachable state after successful parse"),
        };

        tcl::Tcl_FreeParse(parse_ptr);
        return (tclparse_result, remaining_str);
    }
}

unsafe fn make_tokens<'a>(
    string: &'a str,
    string_start: usize,
    tcl_parse: &tcl::Tcl_Parse,
) -> Vec<TclToken<'a>> { unsafe {
    let mut acc = vec![];
    for i in (0..tcl_parse.numTokens as isize).rev() {
        let tcl_token = *(tcl_parse.tokenPtr).offset(i);
        assert!(tcl_token.start as usize > 0);
        let offset = tcl_token.start as usize - string_start;
        let token_size = tcl_token.size as usize;
        let tokenval = &string[offset..offset + token_size];
        make_tcltoken(&tcl_token, tokenval, &mut acc);
    }
    acc.reverse();
    return acc;
}}

fn count_tokens(token: &TclToken) -> usize {
    token.tokens.iter().map(|t| count_tokens(t)).sum::<usize>() + 1
}

fn make_tcltoken<'a>(tcl_token: &tcl::Tcl_Token, tokenval: &'a str, acc: &mut Vec<TclToken<'a>>) {
    let token_type: TokenType = TokenType::from_raw(tcl_token.type_ as i64)
        .unwrap_or_else(|| panic!("ERROR: unknown Tcl token type {}", tcl_token.type_));
    let num_subtokens = tcl_token.numComponents as usize;

    let subtokens = match token_type {
        Word | ExpandWord => {
            let mut subtokens = vec![];
            let mut count = 0;
            while count < num_subtokens {
                assert!(acc.len() > 0);
                let tok = acc.pop().unwrap();
                count += count_tokens(&tok);
                subtokens.push(tok);
            }
            assert!(count == num_subtokens);
            subtokens
        }
        SimpleWord => {
            assert!(acc.len() > 0);
            assert!(num_subtokens == 1);
            let tok = acc.pop().unwrap();
            assert!(tok.ttype == Text);
            vec![tok]
        }
        Text | Bs => {
            assert!(num_subtokens == 0);
            vec![]
        }
        Command => {
            assert!(tokenval.chars().nth(0) == Some('['));
            assert!(num_subtokens == 0);
            vec![]
        }
        Variable => {
            assert!(acc.len() > 0);
            let tok = acc.pop().unwrap();
            assert!(tok.ttype == Text);
            let mut subtokens = vec![tok];
            let mut count = 1;
            while count < num_subtokens {
                assert!(acc.len() > 0);
                let tok = acc.pop().unwrap();
                count += match tok.ttype {
                    Text | Bs | Command | Variable => count_tokens(&tok),
                    _ => panic!("ERROR: Invalid token type {:?}", tok.ttype),
                };
                subtokens.push(tok);
            }
            assert!(count == num_subtokens);
            subtokens
        }
        SubExpr => {
            assert!(acc.len() > 0);
            let start_ttype = acc[acc.len() - 1].ttype;
            let mut subtokens = vec![];
            let mut count = 0;
            if start_ttype == Operator {
                subtokens.push(acc.pop().unwrap());
                count += 1;
            }
            while count < num_subtokens {
                assert!(acc.len() > 0);
                let tok = acc.pop().unwrap();
                if start_ttype == Operator {
                    assert!(tok.ttype == SubExpr);
                }
                match tok.ttype {
                    Word | Text | Bs | Command | Variable | SubExpr => count += count_tokens(&tok),
                    _ => panic!("ERROR: Invalid token {:?}", tok.ttype),
                }
                subtokens.push(tok);
            }
            assert!(count == num_subtokens);
            subtokens
        }
        Operator => {
            // An operator without anything after it is a function call without arguments, e.g. rand()
            assert!(num_subtokens == 0);
            vec![]
        }
    };
    acc.push(TclToken {
        val: tokenval,
        tokens: subtokens,
        ttype: token_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nul_byte_is_a_parse_error() {
        let (parse, remaining) = parse_command("set a \0b");
        let error = parse.error.as_ref().map(|e| (e.message.as_str(), e.at));
        assert_eq!(error, Some(("NUL character", "\0b")));
        assert!(parse.tokens.is_empty());
        assert_eq!(remaining, "");
        let (parse, _) = parse_expr("1 + \0");
        assert!(parse.error.is_some());
    }

    /// (command, where the error is, what follows) of the first parse of `script`.
    fn failure(script: &str) -> (Option<&str>, Option<&str>, &str) {
        let (parse, remaining) = parse_command(script);
        (parse.command, parse.error.map(|e| e.at), remaining)
    }

    #[test]
    fn parsing_resumes_after_a_failed_command() {
        let cases = [
            ("set a \"x\neval $x", (Some("set a \"x\n"), Some("\"x\neval $x"), "eval $x")),
            ("set a [x\neval $x", (Some("set a [x\n"), Some("[x\neval $x"), "eval $x")),
            ("log ${x\neval $x", (Some("log ${x\n"), Some("{x\neval $x"), "eval $x")),
            ("when A {\n  x\n", (Some("when A {\n  x\n"), Some("{\n  x\n"), "")),
            ("set a {\n} [x\neval $x", (Some("set a {\n} [x\n"), Some("[x\neval $x"), "eval $x")),
        ];
        for (script, expected) in cases {
            assert_eq!(failure(script), expected, "{script:?}");
        }
        assert_eq!(failed_command_len("a \\{\nb"), 5);
        assert_eq!(failed_command_len("a {\\}\nb"), 7);
        assert_eq!(failed_command_len("a ${x}}\nb"), 8);
    }

    #[test]
    fn lax_irule_syntax_parses() {
        for script in ["if {1}{ set a 1 }", "list {a}{b}", "if {1} {\n}\nelse {\n}", "when A\n  {\n}"] {
            let (parse, remaining) = parse_command(script);
            assert_eq!((parse.error, remaining), (None, ""), "{script:?}");
        }
        assert_eq!(parse_script("when A\n\n{ x }").len(), 2);
        assert_eq!(parse_command("list {a}{b}").0.tokens.len(), 3);
    }

    #[test]
    fn backslash_substitution_is_tcl_s() {
        let cases: &[(&str, &[u8])] = &[
            ("a", b"a"),
            ("\\{", b"{"),
            ("a\\{256\\}", b"a{256}"),
            ("\\\\{", b"\\{"),
            ("\\x41\\101", b"AA"),
            ("\\n\\t", b"\n\t"),
            ("\\0", &[0xc0, 0x80]),
            ("a\\", b"a\\"),
            ("\\\n   x", b" x"),
            ("\u{e9}\\\u{e9}", "\u{e9}\u{e9}".as_bytes()),
        ];
        for (text, value) in cases {
            assert_eq!(backslash_subst(text).as_deref(), Some(*value), "{text:?}");
        }
        assert_eq!(backslash_subst("a\0\\b"), None);
    }

    #[test]
    fn regex_compile_errors() {
        let flags = tcl::TCL_REG_ADVANCED;
        assert_eq!(regex_compile_error(b"a{255}", flags), None);
        let error = regex_compile_error(b"a{256}", flags);
        assert_eq!(error.as_deref(), Some("couldn't compile regular expression pattern: invalid repetition count(s)"));
        assert!(regex_compile_error(b"(a", flags).is_some());
        assert_eq!(regex_compile_error(b"a\0{256}", flags), None);
        assert_eq!(regex_compile_error(b"[{256}]", flags), None);
        assert_eq!(regex_compile_error(b"a # {256}", flags | tcl::TCL_REG_EXPANDED), None);
        assert!(regex_compile_error(b"a # {256}", flags).is_some());
    }

    #[test]
    fn comment_is_none_when_absent() {
        assert_eq!(parse_command("set a 1").0.comment, None);
        assert_eq!(parse_command("# c\nset a 1").0.comment, Some("# c\n"));
    }
}
