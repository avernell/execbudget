//! Best-effort observation of native ELF / absolute shebang chains.
//! Intended for trusted, stable local paths, not a sandbox or a security check.
use crate::{Chain, Rewrite};
use crate::header::{self, Header};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    UnsupportedPlatform, InvalidPath, Io, NonRegular, NoExecuteBits,
    ChangedDuringRead, UnrecognizedHeader(header::Unknown), Cycle, DepthLimit,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Resolved(Vec<Rewrite>),
    Unknown { reason: Reason, observed_rewrites: usize },
}
impl Resolution {
    /// Incomplete chains are never treated as fully resolved.
    pub fn chain(&self) -> Chain<'_> {
        match self { Self::Resolved(v) => Chain::Resolved(v), Self::Unknown { .. } => Chain::Unknown }
    }
}

#[cfg(all(target_os="linux",target_arch="x86_64",target_pointer_width="64",target_endian="little"))]
mod native {
    use super::*;
    use std::{ffi::OsStr, fs::{self, Metadata, OpenOptions}, io::Read,
              os::unix::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}}, path::PathBuf};
    type Identity = (u64, u64);
    struct Prefix { bytes: Vec<u8>, eof: bool, identity: Identity }
    fn signature(m: &Metadata) -> (Identity, u32, u64, i64, i64, i64, i64) {
        ((m.dev(),m.ino()),m.mode(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
    }
    fn read_prefix(path: &Path) -> Result<Prefix, Reason> {
        let before = fs::metadata(path).map_err(|_| Reason::Io)?;
        if !before.is_file() { return Err(Reason::NonRegular); }
        if before.mode() & 0o111 == 0 { return Err(Reason::NoExecuteBits); }
        // Linux native x86-64 O_NONBLOCK. Avoid waiting on a FIFO substituted
        // between metadata and open. This is NOT protection against arbitrary
        // devices, remote filesystems or hostile filesystem mutation.
        let mut file = OpenOptions::new().read(true).custom_flags(0o4000)
            .open(path).map_err(|_| Reason::Io)?;
        let opened = file.metadata().map_err(|_| Reason::Io)?;
        if !opened.is_file() { return Err(Reason::NonRegular); }
        if signature(&before) != signature(&opened) { return Err(Reason::ChangedDuringRead); }
        let mut bytes = Vec::with_capacity(256);
        (&mut file).take(256).read_to_end(&mut bytes).map_err(|_| Reason::Io)?;
        let after = file.metadata().map_err(|_| Reason::Io)?;
        if signature(&opened) != signature(&after) { return Err(Reason::ChangedDuringRead); }
        let eof = bytes.len() < 256;
        Ok(Prefix { bytes, eof, identity: (after.dev(), after.ino()) })
    }
    fn walk(path: &Path, mut load: impl FnMut(&Path) -> Result<Prefix, Reason>) -> Resolution {
        let mut current = path.to_path_buf();
        let mut rewrites = Vec::with_capacity(4);
        let mut seen = Vec::with_capacity(5);
        loop {
            let unknown = |reason| Resolution::Unknown { reason, observed_rewrites: rewrites.len() };
            let raw = current.as_os_str().as_bytes();
            if raw.is_empty() || raw.len()>4095 || raw.contains(&0) { return unknown(Reason::InvalidPath); }
            let prefix = match load(&current) { Ok(v)=>v, Err(e)=>return unknown(e) };
            if seen.contains(&prefix.identity) { return unknown(Reason::Cycle); }
            seen.push(prefix.identity);
            match header::classify(&prefix.bytes, prefix.eof) {
                Header::NativeElfCandidate => return Resolution::Resolved(rewrites),
                Header::Unknown(reason) => return unknown(Reason::UnrecognizedHeader(reason)),
                h @ Header::Script { interpreter, .. } => {
                    if rewrites.len() == 4 { return unknown(Reason::DepthLimit); }
                    let rewrite = h.rewrite().expect("script header has rewrite");
                    current = PathBuf::from(OsStr::from_bytes(interpreter));
                    rewrites.push(rewrite);
                }
            }
        }
    }
    pub(super) fn resolve(path: &Path) -> Resolution { walk(path, read_prefix) }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn elf() -> Vec<u8> {
            let mut b=vec![0;64];b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");b[16]=3;b[18]=62;b[20]=1;b[52]=64;b
        }
        fn p(bytes:Vec<u8>, id:u64)->Prefix { Prefix{bytes,eof:true,identity:(1,id)} }
        #[test] fn exact_spelling_and_nested_options() {
            let mut paths=Vec::new();
            let r=walk(Path::new("./start"),|path|{
                paths.push(path.as_os_str().as_bytes().to_vec());
                match path.as_os_str().as_bytes(){
                    b"./start"=>Ok(p(b"#!/a//b  -x -y\n".to_vec(),1)),
                    b"/a//b"=>Ok(p(b"#!/\xff\n".to_vec(),2)),
                    b"/\xff"=>Ok(p(elf(),3)),_=>Err(Reason::Io),
                }
            });
            assert_eq!(paths,vec![b"./start".to_vec(),b"/a//b".to_vec(),b"/\xff".to_vec()]);
            assert_eq!(r,Resolution::Resolved(vec![Rewrite{interpreter_bytes:5,option_bytes:Some(5)},Rewrite{interpreter_bytes:2,option_bytes:None}]));
        }
        #[test] fn depth_boundary() {
            for n in [4,5] {
                let mut i=0;
                let r=walk(Path::new("/start"),|_|{i+=1;Ok(p(if i<=n {b"#!/next\n".to_vec()}else{elf()},i))});
                if n==4 { assert!(matches!(r,Resolution::Resolved(v) if v.len()==4)); }
                else {assert_eq!(r,Resolution::Unknown{reason:Reason::DepthLimit,observed_rewrites:4});}
            }
        }
        #[test] fn aliases_detect_cycle() {
            let r=walk(Path::new("/a"),|_|Ok(p(b"#!/alias\n".to_vec(),1)));
            assert_eq!(r,Resolution::Unknown{reason:Reason::Cycle,observed_rewrites:1});
            assert!(matches!(r.chain(),Chain::Unknown));
        }
        #[test] fn incomplete_chain_is_unknown() {
            let r=walk(Path::new("/a"),|path|if path==Path::new("/a"){Ok(p(b"#!/missing\n".to_vec(),1))}else{Err(Reason::Io)});
            assert_eq!(r,Resolution::Unknown{reason:Reason::Io,observed_rewrites:1});
            assert!(matches!(r.chain(),Chain::Unknown));
        }
        #[test] fn invalid_path_never_opened() {
            for path in [PathBuf::new(),PathBuf::from(OsStr::from_bytes(b"a\0b")),PathBuf::from("a".repeat(4096))] {
                assert_eq!(walk(&path,|_|panic!("must not open")),Resolution::Unknown{reason:Reason::InvalidPath,observed_rewrites:0});
            }
        }
    }
}

/// Follows filesystem symlinks but does not canonicalize path spellings.
/// At most five executable headers are read (four modeled script rewrites).
/// This is a snapshot only: no credentials, mount flags, ELF loaders,
/// binfmt_misc, or shell fallback are validated, and files may change later.
pub fn resolve(path: &Path) -> Resolution {
    #[cfg(all(target_os="linux",target_arch="x86_64",target_pointer_width="64",target_endian="little"))]
    { native::resolve(path) }
    #[cfg(not(all(target_os="linux",target_arch="x86_64",target_pointer_width="64",target_endian="little")))]
    { let _=path; Resolution::Unknown{reason:Reason::UnsupportedPlatform,observed_rewrites:0} }
}
