#![cfg(all(target_os="linux",target_arch="x86_64",target_pointer_width="64",target_endian="little"))]
use execbudget::{resolve::{resolve, Reason, Resolution}, predict, Input, Verdict, Rewrite, Group};
use std::{fs, os::unix::{ffi::OsStrExt, fs::{PermissionsExt, symlink}, net::UnixListener}, path::PathBuf, sync::atomic::{AtomicU64,Ordering}};
static NEXT:AtomicU64=AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new()->Self {
        loop {
            let p=std::env::temp_dir().join(format!("execbudget-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
            match fs::create_dir(&p) { Ok(())=>return Self(p),Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>continue,Err(e)=>panic!("temp directory: {e}") }
        }
    }
}
impl Drop for Temp { fn drop(&mut self){let _=fs::remove_dir_all(&self.0);} }
fn write_executable(p:&std::path::Path, bytes:&[u8]) {fs::write(p,bytes).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o700)).unwrap();}
#[test] fn local_files_and_links() {
    let t=Temp::new(); let elf=t.0.join("native");
    let mut b=[0u8;64]; b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01"); b[16]=3;b[18]=62;b[20]=1;b[52]=64;
    write_executable(&elf,&b);
    // Shebang interpreter names cannot contain space or tab. This test
    // uses an artificial ELF header, never executes it.
    let raw=elf.as_os_str().as_bytes();
    assert!(!raw.iter().any(|b|matches!(*b,b' '|b'\t'|b'\r'|b'\n'|0)),"test requires ordinary temporary directory");
    let script=t.0.join("script"); let mut line=b"#!".to_vec();line.extend(raw);line.extend(b" -x -y\n");write_executable(&script,&line);
    let alias=t.0.join("alias-with-a-different-length");symlink(&script,&alias).unwrap();
    assert_eq!(resolve(&elf),Resolution::Resolved(vec![]));
    let resolution=resolve(&alias);
    assert_eq!(resolution,Resolution::Resolved(vec![Rewrite{interpreter_bytes:raw.len() as u64,option_bytes:Some(5)}]));
    let a=predict(Input{stack_bytes:Some(8388608),path_bytes:alias.as_os_str().as_bytes().len() as u64,argv0_bytes:Some(1),tail:&[],env:&[],chain:resolution.chain()}).unwrap();
    assert_eq!(a.verdict,Verdict::WithinBudget);
    assert_eq!(a.path_bytes,alias.as_os_str().as_bytes().len() as u64+1);
    fs::set_permissions(&elf,fs::Permissions::from_mode(0o600)).unwrap();
    let unknown=resolve(&alias);
    assert_eq!(unknown,Resolution::Unknown{reason:Reason::NoExecuteBits,observed_rewrites:1});
    let check=|tail:&[Group]|predict(Input{stack_bytes:Some(8388608),path_bytes:1,argv0_bytes:Some(1),tail,env:&[],chain:unknown.chain()}).unwrap().verdict;
    assert_eq!(check(&[]),Verdict::Unknown);
    assert_eq!(check(&[Group{bytes:131072,count:1}]),Verdict::OverBudget);
}
#[test] fn rejects_nonregular_and_missing() {
    let t=Temp::new(); assert_eq!(resolve(&t.0),Resolution::Unknown{reason:Reason::NonRegular,observed_rewrites:0});
    let socket=t.0.join("sock");let _listener=UnixListener::bind(&socket).unwrap();
    assert_eq!(resolve(&socket),Resolution::Unknown{reason:Reason::NonRegular,observed_rewrites:0});
    assert_eq!(resolve(&t.0.join("missing")),Resolution::Unknown{reason:Reason::Io,observed_rewrites:0});
}
#[test] fn live_elf_if_requested() {
    if std::env::var_os("EXECBUDGET_TEST_LIVE_PROFILE").is_some(){
        assert_eq!(resolve(std::path::Path::new("/bin/true")),Resolution::Resolved(vec![]));
    }
}
