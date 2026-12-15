use execbudget::*;
fn basic()->Input<'static>{Input{stack_bytes:Some(8*1024*1024),path_bytes:9,argv0_bytes:Some(4),tail:&[],env:&[],chain:Chain::Resolved(&[])}}
#[test] fn empty_and_unknown(){
    assert_eq!(predict(Input{argv0_bytes:None,..basic()}).unwrap().peak_bytes,19);
    assert_eq!(predict(Input{chain:Chain::Unknown,..basic()}).unwrap().verdict,Verdict::Unknown);
    assert_eq!(predict(Input{chain:Chain::Unknown,env:&[Group{bytes:SINGLE,count:1}],..basic()}).unwrap().verdict,Verdict::OverBudget);
}
#[test] fn invalid_inputs(){
    assert_eq!(predict(Input{path_bytes:0,..basic()}),Err(Error::PathLength));
    assert_eq!(predict(Input{tail:&[Group{bytes:0,count:0}],..basic()}),Err(Error::Multiplicity));
    assert_eq!(predict(Input{argv0_bytes:None,tail:&[Group{bytes:0,count:1}],..basic()}),Err(Error::MissingArgv0));
    assert_eq!(predict(Input{chain:Chain::Resolved(&[Rewrite{interpreter_bytes:253,option_bytes:Some(252)}]),..basic()}),Err(Error::ShebangLength));
    assert_eq!(predict(Input{chain:Chain::Resolved(&[Rewrite{interpreter_bytes:1,option_bytes:None};5]),..basic()}),Err(Error::ChainDepth));
}
#[test] fn huge_values_do_not_wrap(){
    let p=predict(Input{tail:&[Group{bytes:u64::MAX,count:MAX_COUNT}],..basic()}).unwrap();
    assert_eq!(p.verdict,Verdict::OverBudget);
    assert!(p.causes.contains(&Cause::ArgumentString));
    assert!(p.peak_bytes>u128::from(u64::MAX));
}
