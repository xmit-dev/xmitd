pub(super) fn hostname(site: u64, upload: u64, platform: &str) -> String {
    format!("{site}-{upload}.preview.{platform}")
}

pub(super) fn in_zone(host: &str, platform: &str) -> bool {
    host == format!("preview.{platform}") || host.ends_with(&format!(".preview.{platform}"))
}

pub(super) fn parse(host: &str, platform: &str) -> Option<(u64, u64)> {
    let (site, upload) = host
        .strip_suffix(&format!(".preview.{platform}"))?
        .split_once('-')?;
    preview_ids(site, upload)
}

pub(super) fn parse_legacy(host: &str, platform: &str) -> Option<(u64, u64)> {
    let (upload, site) = host
        .strip_suffix(&format!(".{platform}"))?
        .split_once('.')?;
    preview_ids(site, upload)
}

pub(super) fn is_retired(host: &str, platform: &str) -> bool {
    let host = host.trim_end_matches('.');
    parse_legacy(host.strip_prefix("www.").unwrap_or(host), platform).is_some()
}

fn canonical(raw: &str) -> Option<u64> {
    let id: u64 = raw.parse().ok()?;
    (id.to_string() == raw).then_some(id)
}

fn preview_ids(site: &str, upload: &str) -> Option<(u64, u64)> {
    let upload = canonical(upload)?;
    (upload != 0).then_some((canonical(site)?, upload))
}

#[cfg(test)]
mod tests {
    use super::{is_retired, parse};

    #[test]
    fn platform_preview_names() {
        assert_eq!(parse("0-17.preview.xmit.co", "xmit.co"), Some((0, 17)));
        assert_eq!(parse("00-17.preview.xmit.co", "xmit.co"), None);
        assert_eq!(parse("0-0.preview.xmit.co", "xmit.co"), None);
        assert!(is_retired("17.0.xmit.co", "xmit.co"));
    }
}
