use std::{io::Write, process::{Command, Output, Stdio}};
fn cli(args: &[&str], input: &[u8]) -> Output {
    let mut p=Command::new(env!("CARGO_BIN_EXE_execbudget")).args(args)
        .env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    p.stdin.take().unwrap().write_all(input).unwrap();
    p.wait_with_output().unwrap()
}
#[test] fn help_and_version() {
    let p=cli(&["--help"],b""); assert!(p.status.success());
    assert!(String::from_utf8_lossy(&p.stdout).contains("No command is executed"));
    let p=cli(&["--version"],b""); assert!(p.status.success());
    assert_eq!(String::from_utf8_lossy(&p.stdout).trim(),concat!("execbudget ",env!("CARGO_PKG_VERSION")));
}
#[test] fn invalid_is_redacted() {
    let p=cli(&["--path","/secret-path"],b"PRIVATE_TOKEN=secret\n");
    assert_eq!(p.status.code(),Some(64)); assert!(p.stdout.is_empty());
    let s=String::from_utf8_lossy(&p.stderr); assert!(!s.contains("secret")); assert!(!s.contains("PRIVATE_TOKEN"));
}
#[test] fn live_cli_if_requested() {
    if std::env::var_os("EXECBUDGET_TEST_LIVE_PROFILE").is_none() { return; }
    let p=cli(&["--path","/bin/true"],b"argv0 4\nenv-mode explicit\n");
    assert_eq!(p.status.code(),Some(0),"{:?}",p); let s=String::from_utf8_lossy(&p.stdout); assert!(s.contains("verdict=WithinBudget\n")); assert!(s.contains("envc=0\n"));
    let p=cli(&["--path","/bin/true"],b"argv0 4\nenv-mode explicit\narg 131072 1\n");
    assert_eq!(p.status.code(),Some(2),"{:?}",p); assert!(String::from_utf8_lossy(&p.stdout).contains("ArgumentString"));
    let p=cli(&["--path","/proc/self/fd/-1"],b"argv0 4\nenv-mode explicit\n");
    assert_eq!(p.status.code(),Some(3),"{:?}",p); assert!(String::from_utf8_lossy(&p.stdout).contains("chain=unknown"));
    let p=cli(&["--path","/proc/self/fd/-1"],b"argv0 4\nenv-mode explicit\nenv 131072 1\n");
    assert_eq!(p.status.code(),Some(2),"{:?}",p); assert!(String::from_utf8_lossy(&p.stdout).contains("EnvironmentString"));
}
