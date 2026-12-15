//! Length-only accounting for modern native Linux x86-64, 4 KiB pages.
//! This is not an execution guarantee or a complete executable parser.
//! No OS queries, environment access, unsafe code or external dependencies.
#![forbid(unsafe_code)]

pub const MAX_COUNT: u64 = 2_147_483_647;
pub const FLOOR: u64 = 131_072;
pub const CAP: u64 = 6 * 1024 * 1024;
pub const SINGLE: u64 = 32 * 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group { pub bytes: u64, pub count: u64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rewrite { pub interpreter_bytes: u64, pub option_bytes: Option<u64> }
#[derive(Debug, Clone, Copy)]
pub enum Chain<'a> { Unknown, Resolved(&'a [Rewrite]) }
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// None means an explicitly unlimited stack, not a missing measurement.
    pub stack_bytes: Option<u64>,
    pub path_bytes: u64,
    pub argv0_bytes: Option<u64>,
    pub tail: &'a [Group],
    pub env: &'a [Group],
    pub chain: Chain<'a>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict { WithinBudget, OverBudget, Unknown }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause { VectorCount, ArgumentString, EnvironmentString, InitialAggregate, RewriteAggregate }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error { PathLength, Multiplicity, MissingArgv0, ChainDepth, ShebangLength, Overflow }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prediction {
    pub verdict: Verdict, pub causes: Vec<Cause>, pub budget_bytes: u64,
    pub argv_bytes: u128, pub env_bytes: u128, pub path_bytes: u64,
    pub pointer_bytes: u128, pub argc: u128, pub envc: u128,
    pub stages_bytes: Vec<u128>, pub peak_bytes: u128, pub headroom_bytes: i128,
    pub synthetic_argv0: bool,
}
fn add(a:u128,b:u128)->Result<u128,Error>{a.checked_add(b).ok_or(Error::Overflow)}
fn sub(a:u128,b:u128)->Result<u128,Error>{a.checked_sub(b).ok_or(Error::Overflow)}
fn mul(a:u128,b:u128)->Result<u128,Error>{a.checked_mul(b).ok_or(Error::Overflow)}
fn summarize(groups:&[Group])->Result<(u128,u128,bool),Error>{
    let (mut count,mut bytes,mut oversized)=(0u128,0u128,false);
    for g in groups {
        if g.count==0 || g.count>MAX_COUNT {return Err(Error::Multiplicity)}
        let length=u128::from(g.bytes)+1;
        count=add(count,u128::from(g.count))?;
        bytes=add(bytes,mul(length,u128::from(g.count))?)?;
        oversized|=length>u128::from(SINGLE);
    }
    Ok((count,bytes,oversized))
}
pub fn predict(input:Input<'_>)->Result<Prediction,Error>{
    if !(1..=4095).contains(&input.path_bytes){return Err(Error::PathLength)}
    let (ac,a,ao)=summarize(input.tail)?;
    let (ec,e,eo)=summarize(input.env)?;
    if input.argv0_bytes.is_none() && ac!=0{return Err(Error::MissingArgv0)}
    let argc=add(ac,if input.argv0_bytes.is_some(){1}else{0})?;
    let mut first=u128::from(input.argv0_bytes.unwrap_or(0))+1;
    let a=add(a,first)?;
    let budget=input.stack_bytes.map_or(CAP,|s|(s/4).clamp(FLOOR,CAP));
    let pointers=mul(add(argc.max(1),ec)?,8)?;
    let path=input.path_bytes+1;
    let base=add(add(add(u128::from(path),a)?,e)?,pointers)?;
    let mut causes=Vec::with_capacity(5);
    if argc>u128::from(MAX_COUNT)||ec>u128::from(MAX_COUNT){causes.push(Cause::VectorCount)}
    if ao||first>u128::from(SINGLE){causes.push(Cause::ArgumentString)}
    if eo{causes.push(Cause::EnvironmentString)}
    if base>u128::from(budget){causes.push(Cause::InitialAggregate)}
    let mut stages=vec![base];
    let mut current=u128::from(path);
    let mut last=base;
    if let Chain::Resolved(chain)=input.chain {
        if chain.len()>4{return Err(Error::ChainDepth)}
        for step in chain {
            if !(1..=253).contains(&step.interpreter_bytes){return Err(Error::ShebangLength)}
            let interp=u128::from(step.interpreter_bytes)+1;
            let option=match step.option_bytes {
                None=>0,
                Some(n) if (1..=252).contains(&n)=>u128::from(n)+1,
                Some(_)=>return Err(Error::ShebangLength),
            };
            if interp+option>255{return Err(Error::ShebangLength)}
            last=add(add(add(sub(last,first)?,current)?,interp)?,option)?;
            stages.push(last);
            current=interp;first=interp;
        }
        if stages.iter().skip(1).any(|s|*s>u128::from(budget)){causes.push(Cause::RewriteAggregate)}
    }
    let peak=stages.iter().copied().max().ok_or(Error::Overflow)?;
    let headroom=i128::from(budget).checked_sub(i128::try_from(peak).map_err(|_|Error::Overflow)?).ok_or(Error::Overflow)?;
    let verdict=if !causes.is_empty(){Verdict::OverBudget}else if matches!(input.chain,Chain::Unknown){Verdict::Unknown}else{Verdict::WithinBudget};
    Ok(Prediction{verdict,causes,budget_bytes:budget,argv_bytes:a,env_bytes:e,path_bytes:path,pointer_bytes:pointers,argc,envc:ec,stages_bytes:stages,peak_bytes:peak,headroom_bytes:headroom,synthetic_argv0:argc==0})
}

pub mod profile;
pub mod header;

pub mod resolve;
