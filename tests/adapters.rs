use execbudget::{header::{classify, Header, Unknown}, profile::*, Rewrite};
fn aux(page:u64)->Vec<u8>{ [6u64,page,0,0].into_iter().flat_map(u64::to_le_bytes).collect() }
#[test] fn limits() {
    assert_eq!(parse_stack_limits("Max stack size 8388608 unlimited bytes\n"),Ok(Some(8388608)));
    assert_eq!(parse_stack_limits("Max stack size unlimited unlimited bytes\n"),Ok(None));
    for bad in ["", "Max stack size unlimited 123 bytes", "Max stack size 2 1 bytes", "Max stack size 1 2 kB", "Max stack size 1 2 bytes\nMax stack size 1 2 bytes", "Max stack size 1 2 bytes extra"] { assert_eq!(parse_stack_limits(bad),Err(ProfileError::InvalidLimits)); }
}
#[test] fn auxv() {
    assert_eq!(parse_page_size(&aux(4096)),Ok(4096));
    assert_eq!(parse_page_size(&aux(65536)),Ok(65536));
    assert_eq!(parse_page_size(&aux(0)),Err(ProfileError::InvalidAuxv));
    assert_eq!(parse_page_size(&aux(4096)[..16]),Err(ProfileError::InvalidAuxv));
    assert_eq!(parse_page_size(&[0;15]),Err(ProfileError::InvalidAuxv));
}
#[test] fn profile_gate() {
    let l="Max stack size 8388608 unlimited bytes";
    if cfg!(all(target_os="linux",target_arch="x86_64",target_pointer_width="64",target_endian="little")) {
        assert_eq!(from_observations("6.18.64",l,&aux(4096)),Ok(Profile{stack_bytes:Some(8388608),page_bytes:4096}));
        assert_eq!(from_observations("5.15.0",l,&aux(4096)),Err(ProfileError::UnsupportedKernel));
        assert_eq!(from_observations("7.3.8",l,&aux(65536)),Err(ProfileError::UnsupportedPageSize));
    } else { assert_eq!(from_observations("6.18.64",l,&aux(4096)),Err(ProfileError::UnsupportedPlatform)); }
}
#[test] fn script_basic() {
    let h=classify(b"#! \t/bin/sh  \t-e -x \t\nbody",false);
    assert_eq!(h,Header::Script{interpreter:b"/bin/sh",option:Some(b"-e -x")});
    assert_eq!(h.rewrite(),Some(Rewrite{interpreter_bytes:7,option_bytes:Some(5)}));
    assert_eq!(classify(b"#!/bin/sh",true),Header::Script{interpreter:b"/bin/sh",option:None});
    assert_eq!(classify(b"#!/bin/\xff\n",false),Header::Script{interpreter:b"/bin/\xff",option:None});
}
#[test] fn script_unknown() {
    assert_eq!(classify(b"#!sh\n",true),Header::Unknown(Unknown::RelativeInterpreter));
    assert_eq!(classify(b"#!  \n",true),Header::Unknown(Unknown::Malformed));
    assert_eq!(classify(b"#!/bin/sh\r\n",true),Header::Unknown(Unknown::Malformed));
    assert_eq!(classify(b"#!/bin/sh\0\n",true),Header::Unknown(Unknown::Malformed));
    assert_eq!(classify(b"#!/bin/sh",false),Header::Unknown(Unknown::Truncated));
    let mut long=b"#!/bin/sh ".to_vec(); long.resize(256,b'x');
    assert_eq!(classify(&long,true),Header::Unknown(Unknown::Truncated));
    assert_eq!(classify(b"plain text",true),Header::Unknown(Unknown::NotRecognized));
}
#[test] fn elf_candidate() {
    let mut b=[0u8;64]; b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01"); b[16]=3;b[18]=62;b[20]=1;b[52]=64;
    assert_eq!(classify(&b,false),Header::NativeElfCandidate);
    b[18]=183;assert_eq!(classify(&b,false),Header::Unknown(Unknown::UnsupportedElf));
    assert_eq!(classify(b"\x7fELF",true),Header::Unknown(Unknown::Truncated));
}
#[test] fn live_profile_if_requested() {
    if std::env::var_os("EXECBUDGET_TEST_LIVE_PROFILE").is_some() {
        let p=discover().expect("supported native profile required for opted-in test");
        assert_eq!(p.page_bytes,4096);
        println!("Observed profile: {p:?}");
    }
}
