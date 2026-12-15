//! Recognize a deliberately conservative subset of Linux executable headers.
//! This never opens a file, executes a program, or resolves an interpreter.
use crate::Rewrite;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unknown { NotRecognized, Truncated, Malformed, RelativeInterpreter, UnsupportedElf }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header<'a> {
    NativeElfCandidate,
    Script { interpreter: &'a [u8], option: Option<&'a [u8]> },
    Unknown(Unknown),
}
impl Header<'_> {
    pub fn rewrite(&self) -> Option<Rewrite> {
        match self {
            Self::Script { interpreter, option } => Some(Rewrite { interpreter_bytes: interpreter.len() as u64, option_bytes: option.map(|s| s.len() as u64) }),
            _ => None,
        }
    }
}
fn space(b:u8)->bool { b == b' ' || b == b'\t' }

/// `eof` must mean the supplied bytes reach the actual end of file.
/// Only the first 256 bytes are considered. Full-window lines without a
/// newline are deliberately unknown, even when Linux could parse them.
/// ELF identification is not ELF validation or proof of a launchable file.
pub fn classify(bytes: &[u8], eof: bool) -> Header<'_> {
    let buf = &bytes[..bytes.len().min(256)];
    if buf.starts_with(b"\x7fELF") {
        if buf.len() < 64 { return Header::Unknown(Unknown::Truncated); }
        if buf[4] != 2 || buf[5] != 1 || buf[6] != 1 || !matches!(u16::from_le_bytes([buf[16],buf[17]]),2|3) || u16::from_le_bytes([buf[18],buf[19]]) != 62 || u32::from_le_bytes(buf[20..24].try_into().unwrap()) != 1 || u16::from_le_bytes([buf[52],buf[53]]) != 64 { return Header::Unknown(Unknown::UnsupportedElf); }
        return Header::NativeElfCandidate;
    }
    if !buf.starts_with(b"#!") { return Header::Unknown(Unknown::NotRecognized); }
    let end = match buf.iter().position(|b| *b == b'\n') {
        Some(n) if n < 255 => n,
        None if eof && bytes.len() < 256 => buf.len(),
        _ => return Header::Unknown(Unknown::Truncated),
    };
    let line = &buf[2..end];
    // NUL and CR are intentionally not modeled; CR is not whitespace on Linux.
    if line.contains(&0) || line.contains(&b'\r') { return Header::Unknown(Unknown::Malformed); }
    let start = match line.iter().position(|b| !space(*b)) { Some(n)=>n,None=>return Header::Unknown(Unknown::Malformed) };
    let end = line.iter().rposition(|b| !space(*b)).unwrap()+1;
    let line = &line[start..end];
    let sep = line.iter().position(|b| space(*b)).unwrap_or(line.len());
    let interpreter = &line[..sep];
    if !interpreter.starts_with(b"/") { return Header::Unknown(Unknown::RelativeInterpreter); }
    let rest = &line[sep..];
    let option = rest.iter().position(|b| !space(*b)).map(|n| &rest[n..]);
    let header = Header::Script { interpreter, option };
    // Keep the accepted subset within the frozen core's rewrite contract.
    if let Some(r) = header.rewrite() {
        if r.interpreter_bytes > 253 || r.option_bytes.is_some_and(|n| n > 252) || r.interpreter_bytes+1+r.option_bytes.map_or(0,|n|n+1)>255 { return Header::Unknown(Unknown::Truncated); }
    }
    header
}
