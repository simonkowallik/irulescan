//! Bindings to the parser entry points of the patched Tcl 8.4.6 library (libtcl-irulescan).
//!
//! Written by hand from generic/tcl.h and generic/tclDecls.h of Tcl 8.4.6: irulescan uses a few
//! functions and two structs of a library that no longer changes, so generating bindings at build time (and
//! needing libclang for it) is not worth it. The assertions below fail the build if a target
//! lays the structs out differently from what the C compiler does on 64-bit Linux.
#![allow(non_camel_case_types, non_snake_case)]

use std::os::raw::{c_char, c_int};

/// Only ever handled through a pointer.
#[repr(C)]
pub struct Tcl_Interp {
    _opaque: [u8; 0],
}

/// Only ever handled through a pointer (Tcl_NewStringObj makes one, Tcl_DbDecrRefCount frees it).
#[repr(C)]
pub struct Tcl_Obj {
    _opaque: [u8; 0],
}

/// Only ever handled through a pointer; owned by the Tcl_Obj it was compiled for.
#[repr(C)]
pub struct Tcl_RegExp_ {
    _opaque: [u8; 0],
}

/// Flags of Tcl_GetRegExpFromObj (TCL_REG_* of tcl.h), the ones the regexp commands set.
pub const TCL_REG_ADVANCED: c_int = 0o3;
pub const TCL_REG_NOCASE: c_int = 0o10;
pub const TCL_REG_NOSUB: c_int = 0o20;
pub const TCL_REG_EXPANDED: c_int = 0o40;
pub const TCL_REG_NLSTOP: c_int = 0o100;
pub const TCL_REG_NLANCH: c_int = 0o200;
pub const TCL_REG_NEWLINE: c_int = 0o300;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tcl_Token {
    pub type_: c_int,
    pub start: *const c_char,
    pub size: c_int,
    pub numComponents: c_int,
}

pub const NUM_STATIC_TOKENS: usize = 20;

#[repr(C)]
pub struct Tcl_Parse {
    pub commentStart: *const c_char,
    pub commentSize: c_int,
    pub commandStart: *const c_char,
    pub commandSize: c_int,
    pub numWords: c_int,
    pub tokenPtr: *mut Tcl_Token,
    pub numTokens: c_int,
    pub tokensAvailable: c_int,
    pub errorType: c_int,
    // private to the parser from here on
    pub string: *const c_char,
    pub end: *const c_char,
    pub interp: *mut Tcl_Interp,
    pub term: *const c_char,
    pub incomplete: c_int,
    pub staticTokens: [Tcl_Token; NUM_STATIC_TOKENS],
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Tcl_Token>() == 24 && align_of::<Tcl_Token>() == 8);
    assert!(offset_of!(Tcl_Token, start) == 8);
    assert!(offset_of!(Tcl_Token, size) == 16);
    assert!(offset_of!(Tcl_Token, numComponents) == 20);
    assert!(size_of::<Tcl_Parse>() == 576 && align_of::<Tcl_Parse>() == 8);
    assert!(offset_of!(Tcl_Parse, commandStart) == 16);
    assert!(offset_of!(Tcl_Parse, commandSize) == 24);
    assert!(offset_of!(Tcl_Parse, numWords) == 28);
    assert!(offset_of!(Tcl_Parse, tokenPtr) == 32);
    assert!(offset_of!(Tcl_Parse, numTokens) == 40);
    assert!(offset_of!(Tcl_Parse, errorType) == 48);
    assert!(offset_of!(Tcl_Parse, interp) == 72);
    assert!(offset_of!(Tcl_Parse, incomplete) == 88);
    assert!(offset_of!(Tcl_Parse, staticTokens) == 96);
};
#[cfg(not(target_pointer_width = "64"))]
compile_error!("irulescan's Tcl bindings are only verified for 64-bit targets");

unsafe extern "C" {
    pub fn Tcl_CreateInterp() -> *mut Tcl_Interp;
    pub fn Tcl_GetStringResult(interp: *mut Tcl_Interp) -> *const c_char;
    pub fn Tcl_FreeParse(parsePtr: *mut Tcl_Parse);
    pub fn Tcl_ParseCommand(
        interp: *mut Tcl_Interp,
        start: *const c_char,
        numBytes: c_int,
        nested: c_int,
        parsePtr: *mut Tcl_Parse,
    ) -> c_int;
    pub fn Tcl_ParseExpr(
        interp: *mut Tcl_Interp,
        start: *const c_char,
        numBytes: c_int,
        parsePtr: *mut Tcl_Parse,
    ) -> c_int;
    // Backslash substitution of a literal word, exactly as the parser's evaluation does it.
    // Reads the sequence at src (NUL-terminated), writes at most TCL_UTF_MAX (3) bytes to dst,
    // returns their count and stores the number of bytes read in readPtr.
    pub fn Tcl_UtfBackslash(src: *const c_char, readPtr: *mut c_int, dst: *mut c_char) -> c_int;
    // Compiling a pattern with the regexp engine of the device (the same Tcl 8.4.6 code) and the
    // flags of the command: Tcl_RegExpCompile has no flags, and -expanded changes what a pattern
    // means. The pattern goes in a Tcl_Obj; the two Db functions are the refcount macros of
    // tcl.h as functions (without TCL_MEM_DEBUG they only count).
    pub fn Tcl_NewStringObj(bytes: *const c_char, length: c_int) -> *mut Tcl_Obj;
    pub fn Tcl_DbIncrRefCount(objPtr: *mut Tcl_Obj, file: *const c_char, line: c_int);
    pub fn Tcl_DbDecrRefCount(objPtr: *mut Tcl_Obj, file: *const c_char, line: c_int);
    pub fn Tcl_GetRegExpFromObj(interp: *mut Tcl_Interp, patObj: *mut Tcl_Obj, flags: c_int) -> *mut Tcl_RegExp_;
}
