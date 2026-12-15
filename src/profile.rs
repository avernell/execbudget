//! Conservative profile discovery for the native Linux model.
//! A discovered profile is an observation, not kernel provenance attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile { pub stack_bytes: Option<u64>, pub page_bytes: u64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError { UnsupportedPlatform, UnsupportedKernel, UnsupportedPageSize, InvalidLimits, InvalidAuxv, Unavailable }

pub fn parse_stack_limits(text: &str) -> Result<Option<u64>, ProfileError> {
    let mut result = None;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Max stack size") else { continue };
        if result.is_some() { return Err(ProfileError::InvalidLimits); }
        let mut fields = rest.split_whitespace();
        let soft = fields.next().ok_or(ProfileError::InvalidLimits)?;
        let hard = fields.next().ok_or(ProfileError::InvalidLimits)?;
        let parse = |s: &str| if s == "unlimited" { Ok(None) } else { s.parse::<u64>().map(Some).map_err(|_| ProfileError::InvalidLimits) };
        let soft = parse(soft)?;
        let hard = parse(hard)?;
        if fields.next() != Some("bytes") || fields.next().is_some() || matches!((soft,hard), (None,Some(_))) || matches!((soft,hard), (Some(s),Some(h)) if s > h) { return Err(ProfileError::InvalidLimits); }
        result = Some(soft);
    }
    result.ok_or(ProfileError::InvalidLimits)
}

/// Parse native little-endian 64-bit auxv. Ignore values other than AT_PAGESZ.
pub fn parse_page_size(auxv: &[u8]) -> Result<u64, ProfileError> {
    if auxv.len() % 16 != 0 { return Err(ProfileError::InvalidAuxv); }
    let mut page = None;
    for pair in auxv.chunks_exact(16) {
        let key = u64::from_le_bytes(pair[..8].try_into().unwrap());
        let value = u64::from_le_bytes(pair[8..].try_into().unwrap());
        match key {
            0 if value == 0 => return page.ok_or(ProfileError::InvalidAuxv),
            0 => return Err(ProfileError::InvalidAuxv),
            6 if page.is_none() && value != 0 => page = Some(value),
            6 => return Err(ProfileError::InvalidAuxv),
            _ => {},
        }
    }
    Err(ProfileError::InvalidAuxv)
}

/// Intentionally exclude older kernels, including some compatible backports.
pub fn from_observations(release: &str, limits: &str, auxv: &[u8]) -> Result<Profile, ProfileError> {
    if !cfg!(all(target_os="linux", target_arch="x86_64", target_pointer_width="64", target_endian="little")) { return Err(ProfileError::UnsupportedPlatform); }
    let mut v = release.trim().split('.');
    let major: u64 = v.next().and_then(|s| s.parse().ok()).ok_or(ProfileError::UnsupportedKernel)?;
    let minor: u64 = v.next().and_then(|s| s.parse().ok()).ok_or(ProfileError::UnsupportedKernel)?;
    // Restrict the initial product to the modern 6.x/7.x kernel family.
    if !((major == 6 || major == 7) && minor <= 99) { return Err(ProfileError::UnsupportedKernel); }
    let page_bytes = parse_page_size(auxv)?;
    if page_bytes != 4096 { return Err(ProfileError::UnsupportedPageSize); }
    Ok(Profile { stack_bytes: parse_stack_limits(limits)?, page_bytes })
}

/// No environment enumeration, subprocesses, privilege changes or unsafe code.
pub fn discover() -> Result<Profile, ProfileError> {
    use std::fs;
    if !cfg!(all(target_os="linux", target_arch="x86_64", target_pointer_width="64", target_endian="little")) { return Err(ProfileError::UnsupportedPlatform); }
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|_| ProfileError::Unavailable)?;
    let limits = fs::read_to_string("/proc/self/limits").map_err(|_| ProfileError::Unavailable)?;
    let auxv = fs::read("/proc/self/auxv").map_err(|_| ProfileError::Unavailable)?;
    from_observations(&release, &limits, &auxv)
}
