#![forbid(unsafe_code)]
use execbudget::{profile, resolve, predict, Group, Input, Verdict};
use std::{ffi::OsString, io::{self, Read, Write}, path::Path, process::ExitCode};
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_GROUPS: usize = 8192;
const HELP: &str = "execbudget --path EXECUTABLE < lengths.txt\n\nLength-only budget prediction for native Linux x86-64. No command is executed.\nInput (ASCII, decimal byte lengths excluding NUL):\n  argv0 N | argv0 none\n  env-mode explicit\n  arg LENGTH COUNT\n  env LENGTH COUNT\nOne argv0 and env-mode declaration required; group lines optional.\nUse the complete intended environment, not just overrides. No inherited environment is counted.\nExit: 0 within modeled budget, 2 over budget, 3 unknown, 64 invalid input, 74 I/O.\n";
#[derive(Debug, PartialEq, Eq)]
struct Plan { argv0: Option<u64>, tail: Vec<Group>, env: Vec<Group> }
fn number(s: &str) -> Result<u64, &'static str> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return Err("expected unsigned decimal integer"); }
    s.parse().map_err(|_| "integer out of range")
}
fn parse(bytes: &[u8]) -> Result<Plan, &'static str> {
    if bytes.len() as u64 > MAX_INPUT { return Err("input too large"); }
    if !bytes.iter().all(|b| matches!(b, b'\n' | b'\r' | b'\t' | b' '..=b'~')) { return Err("input must be ASCII text"); }
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid text")?;
    let mut argv0 = None;
    let mut explicit = false;
    let mut tail = Vec::new();
    let mut env = Vec::new();
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        let Some(key) = words.next() else { continue; };
        match key {
            "argv0" if argv0.is_none() => {
                let s = words.next().ok_or("missing argv0 value")?;
                argv0 = Some(if s == "none" { None } else { Some(number(s)?) });
            }
            "env-mode" if !explicit => {
                if words.next() != Some("explicit") { return Err("expected explicit environment declaration"); }
                explicit = true;
            }
            "arg" | "env" => {
                if tail.len() + env.len() >= MAX_GROUPS { return Err("too many groups"); }
                let bytes = number(words.next().ok_or("missing length")?)?;
                let count = number(words.next().ok_or("missing count")?)?;
                if count == 0 || count > execbudget::MAX_COUNT { return Err("invalid group count"); }
                let list = if key == "arg" { &mut tail } else { &mut env };
                list.push(Group { bytes, count });
            }
            _ => return Err("unknown or duplicate declaration"),
        }
        if words.next().is_some() { return Err("extra fields"); }
    }
    let argv0 = argv0.ok_or("missing argv0 declaration")?;
    if !explicit { return Err("missing env-mode explicit declaration"); }
    if argv0.is_none() && !tail.is_empty() { return Err("argv0 none requires an empty argument vector"); }
    Ok(Plan { argv0, tail, env })
}
fn error(message: &str, code: u8) -> u8 {
    let _ = writeln!(io::stderr().lock(), "execbudget: {message}");
    code
}
fn output(text: &str, code: u8) -> u8 {
    match io::stdout().lock().write_all(text.as_bytes()) {
        Ok(()) => code,
        Err(_) => error("output write failed", 74),
    }
}
#[cfg(unix)]
fn path_len(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let b = path.as_os_str().as_bytes();
    if b.is_empty() || b.len()>4095 || b.contains(&0) { None } else { Some(b.len() as u64) }
}
#[cfg(not(unix))]
fn path_len(_: &Path) -> Option<u64> { None }
fn run(args: Vec<OsString>) -> u8 {
    if args.len()==1 && args[0]=="--help" { return output(HELP,0); }
    if args.len()==1 && args[0]=="--version" { return output(concat!("execbudget ",env!("CARGO_PKG_VERSION"),"\n"),0); }
    if args.len()!=2 || args[0]!="--path" { return error("usage: execbudget --path EXECUTABLE < lengths.txt (see --help)",64); }
    let path = Path::new(&args[1]);
    let Some(path_bytes) = path_len(path) else { return error("invalid or unsupported path",64); };
    let mut buf = Vec::new();
    if io::stdin().lock().take(MAX_INPUT+1).read_to_end(&mut buf).is_err() { return error("input read failed",74); }
    let plan = match parse(&buf) { Ok(p)=>p, Err(e)=>return error(e,64) };
    let profile = match profile::discover() {
        Ok(p)=>p,
        Err(e)=>return output(&format!("verdict=Unknown\nprofile_error={e:?}\n"),3),
    };
    let resolution = resolve::resolve(path);
    let p = match predict(Input { stack_bytes:profile.stack_bytes, path_bytes, argv0_bytes:plan.argv0, tail:&plan.tail, env:&plan.env, chain:resolution.chain() }) {
        Ok(p)=>p,
        Err(e)=>return error(&format!("accounting input rejected: {e:?}"),64),
    };
    let code = match p.verdict { Verdict::WithinBudget=>0, Verdict::OverBudget=>2, Verdict::Unknown=>3 };
    let chain = match &resolution {
        resolve::Resolution::Resolved(v)=>format!("chain=resolved\nrewrites={}\n",v.len()),
        resolve::Resolution::Unknown{reason,observed_rewrites}=>format!("chain=unknown\nchain_reason={reason:?}\nrewrites_observed={observed_rewrites}\n"),
    };
    // Only enums and length/count data. Never echo path, raw input or environment.
    let s = format!("verdict={:?}\n{}budget_bytes={}\nargv_bytes={}\nenv_bytes={}\npath_bytes={}\npointer_bytes={}\nargc={}\nenvc={}\npeak_bytes={}\nheadroom_bytes={}\nstages_bytes={:?}\ncauses={:?}\nsynthetic_argv0={}\n",p.verdict,chain,p.budget_bytes,p.argv_bytes,p.env_bytes,p.path_bytes,p.pointer_bytes,p.argc,p.envc,p.peak_bytes,p.headroom_bytes,p.stages_bytes,p.causes,p.synthetic_argv0);
    output(&s,code)
}
fn main() -> ExitCode { ExitCode::from(run(std::env::args_os().skip(1).collect())) }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn grouped_lengths() {
        let p=parse(b"argv0 4\nenv-mode explicit\narg 0 100000\nenv 7 2\n").unwrap();
        assert_eq!(p.argv0,Some(4)); assert_eq!(p.tail,vec![Group{bytes:0,count:100000}]); assert_eq!(p.env,vec![Group{bytes:7,count:2}]);
    }
    #[test] fn empty_vector() { assert_eq!(parse(b"argv0 none\nenv-mode explicit\n").unwrap().argv0,None); }
    #[test] fn invalid_plans() {
        for p in ["", "argv0 4", "argv0 4\nenv-mode inherit", "argv0 none\nenv-mode explicit\narg 0 1", "argv0 4\nargv0 5\nenv-mode explicit", "argv0 4\nenv-mode explicit\nenv 0 0", "argv0 4\nenv-mode explicit\narg 0 2147483648", "argv0 -1\nenv-mode explicit", "argv0 4\nenv-mode explicit\narg 1 1 extra", "argv0 18446744073709551616\nenv-mode explicit", "argv0 4\nenv-mode explicit\nSECRET=private"] { assert!(parse(p.as_bytes()).is_err()); }
        assert!(parse(b"argv0 4\nenv-mode explicit\n\x00").is_err());
    }
    #[test] fn bounds() {
        assert!(parse(&vec![b' ';MAX_INPUT as usize+1]).is_err());
        let s=format!("argv0 4\nenv-mode explicit\n{}","arg 0 1\n".repeat(MAX_GROUPS+1));
        assert!(parse(s.as_bytes()).is_err());
    }
}
