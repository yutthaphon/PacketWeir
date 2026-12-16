use serde::{Deserialize, Serialize};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/yutthaphon/PacketWeir/releases/latest";
pub const DEFAULT_RELEASES_URL: &str = "https://github.com/yutthaphon/PacketWeir/releases";

#[derive(Debug, Clone, Serialize)]
pub struct AppAboutInfo {
    pub product_name: &'static str,
    pub version: &'static str,
    pub author: &'static str,
    pub copyright: &'static str,
    pub license: &'static str,
    pub license_text: &'static str,
    pub repository_url: &'static str,
    pub website_url: &'static str,
    pub releases_url: &'static str,
    pub issues_url: &'static str,
    pub author_url: &'static str,
    pub rust_edition: &'static str,
    pub tauri_version: &'static str,
    pub arch: &'static str,
}

pub fn build_about_info() -> AppAboutInfo {
    AppAboutInfo {
        product_name: "PacketWeir",
        version: env!("CARGO_PKG_VERSION"),
        author: "Yutthaphon Inchaiya",
        copyright: "Copyright (C) 2026 Yutthaphon Inchaiya",
        license: "GNU General Public License v3.0 (GPL-3.0-only)",
        license_text: include_str!("../../../LICENSE"),
        repository_url: "https://github.com/yutthaphon/PacketWeir",
        website_url: "https://yutthaphon.github.io/PacketWeir/",
        releases_url: DEFAULT_RELEASES_URL,
        issues_url: "https://github.com/yutthaphon/PacketWeir/issues",
        author_url: "https://github.com/yutthaphon",
        rust_edition: "Rust 2021",
        tauri_version: tauri::VERSION,
        arch: std::env::consts::ARCH,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_name: Option<String>,
    pub update_available: bool,
    pub release_url: String,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size_bytes: Option<u64>,
    pub portable_download_url: Option<String>,
    pub portable_asset_name: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub checked_at_unix: u64,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    name: Option<String>,
    html_url: String,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64, Option<String>)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
        Some((c, _)) => (c, None),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = match parts.next() {
        Some(p) if !p.is_empty() => p.parse().ok()?,
        _ => 0,
    };
    Some((major, minor, patch, pre))
}

pub fn is_newer_version(current: &str, latest_tag: &str) -> bool {
    let Some((cmaj, cmin, cpat, cpre)) = parse_semver(current) else {
        return false;
    };
    let Some((lmaj, lmin, lpat, lpre)) = parse_semver(latest_tag) else {
        return false;
    };
    if lpre.is_some() {
        return false;
    }
    match (lmaj, lmin, lpat).cmp(&(cmaj, cmin, cpat)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => cpre.is_some(),
    }
}

fn parse_release_payload(current_version: &str, body_bytes: &[u8]) -> Result<UpdateCheckResult, String> {
    let release: GitHubRelease = serde_json::from_slice(body_bytes)
        .map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    let clean_latest = release
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let update_available =
        !release.draft && !release.prerelease && is_newer_version(current_version, &release.tag_name);

    let setup_asset = release
        .assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.ends_with(".exe") && lower.contains("setup")
        })
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
        });

    let portable_asset = release
        .assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with(".zip"));

    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: Some(clean_latest),
        release_name: release.name.filter(|s| !s.trim().is_empty()),
        update_available,
        release_url: if release.html_url.starts_with("https://github.com/yutthaphon/PacketWeir/") {
            release.html_url
        } else {
            DEFAULT_RELEASES_URL.to_string()
        },
        download_url: setup_asset.map(|a| a.browser_download_url.clone()),
        asset_name: setup_asset.map(|a| a.name.clone()),
        asset_size_bytes: setup_asset.map(|a| a.size),
        portable_download_url: portable_asset.map(|a| a.browser_download_url.clone()),
        portable_asset_name: portable_asset.map(|a| a.name.clone()),
        release_notes: release.body.filter(|s| !s.trim().is_empty()),
        published_at: release.published_at,
        checked_at_unix: unix_now_secs(),
        error: None,
    })
}

pub async fn fetch_latest_github_release() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION");
    let checked_at = unix_now_secs();
    let client = match reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .user_agent(concat!("PacketWeir/", env!("CARGO_PKG_VERSION"), " (Windows; x86_64)"))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return UpdateCheckResult {
                current_version: current.to_string(),
                latest_version: None,
                release_name: None,
                update_available: false,
                release_url: DEFAULT_RELEASES_URL.to_string(),
                download_url: None,
                asset_name: None,
                asset_size_bytes: None,
                portable_download_url: None,
                portable_asset_name: None,
                release_notes: None,
                published_at: None,
                checked_at_unix: checked_at,
                error: Some(format!("HTTP client error: {e}")),
            };
        }
    };

    let resp = match client
        .get(GITHUB_RELEASES_API_URL)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return UpdateCheckResult {
                current_version: current.to_string(),
                latest_version: None,
                release_name: None,
                update_available: false,
                release_url: DEFAULT_RELEASES_URL.to_string(),
                download_url: None,
                asset_name: None,
                asset_size_bytes: None,
                portable_download_url: None,
                portable_asset_name: None,
                release_notes: None,
                published_at: None,
                checked_at_unix: checked_at,
                error: Some(format!("Network request failed: {e}")),
            };
        }
    };

    let status = resp.status().as_u16();
    if status == 404 {
        return UpdateCheckResult {
            current_version: current.to_string(),
            latest_version: Some(current.to_string()),
            release_name: None,
            update_available: false,
            release_url: DEFAULT_RELEASES_URL.to_string(),
            download_url: None,
            asset_name: None,
            asset_size_bytes: None,
            portable_download_url: None,
            portable_asset_name: None,
            release_notes: None,
            published_at: None,
            checked_at_unix: checked_at,
            error: None,
        };
    }
    if status == 403 || status == 429 {
        return UpdateCheckResult {
            current_version: current.to_string(),
            latest_version: None,
            release_name: None,
            update_available: false,
            release_url: DEFAULT_RELEASES_URL.to_string(),
            download_url: None,
            asset_name: None,
            asset_size_bytes: None,
            portable_download_url: None,
            portable_asset_name: None,
            release_notes: None,
            published_at: None,
            checked_at_unix: checked_at,
            error: Some("GitHub API rate limit reached — please try again later.".into()),
        };
    }
    if status != 200 {
        return UpdateCheckResult {
            current_version: current.to_string(),
            latest_version: None,
            release_name: None,
            update_available: false,
            release_url: DEFAULT_RELEASES_URL.to_string(),
            download_url: None,
            asset_name: None,
            asset_size_bytes: None,
            portable_download_url: None,
            portable_asset_name: None,
            release_notes: None,
            published_at: None,
            checked_at_unix: checked_at,
            error: Some(format!("GitHub returned HTTP {status}")),
        };
    }

    match resp.bytes().await {
        Ok(bytes) => match parse_release_payload(current, &bytes) {
            Ok(res) => res,
            Err(err) => UpdateCheckResult {
                current_version: current.to_string(),
                latest_version: None,
                release_name: None,
                update_available: false,
                release_url: DEFAULT_RELEASES_URL.to_string(),
                download_url: None,
                asset_name: None,
                asset_size_bytes: None,
                portable_download_url: None,
                portable_asset_name: None,
                release_notes: None,
                published_at: None,
                checked_at_unix: checked_at,
                error: Some(err),
            },
        },
        Err(e) => UpdateCheckResult {
            current_version: current.to_string(),
            latest_version: None,
            release_name: None,
            update_available: false,
            release_url: DEFAULT_RELEASES_URL.to_string(),
            download_url: None,
            asset_name: None,
            asset_size_bytes: None,
            portable_download_url: None,
            portable_asset_name: None,
            release_notes: None,
            published_at: None,
            checked_at_unix: checked_at,
            error: Some(format!("Failed to read response: {e}")),
        },
    }
}

pub fn open_allowed_external_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let has_forbidden = trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control());
    let allowed = !has_forbidden
        && (trimmed == "https://github.com/yutthaphon"
            || trimmed == "https://github.com/yutthaphon/PacketWeir"
            || trimmed.starts_with("https://github.com/yutthaphon/PacketWeir/")
            || trimmed == "https://yutthaphon.github.io/PacketWeir/"
            || trimmed.starts_with("https://yutthaphon.github.io/PacketWeir/?"));
    if !allowed {
        return Err("URL is not in the PacketWeir allowlist".into());
    }
    Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", trimmed])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Failed to open browser: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_v_prefix_prerelease_and_numeric_order() {
        assert!(is_newer_version("0.2.5", "v0.2.6"));
        assert!(is_newer_version("0.2.2", "v0.2.10"));
        assert!(!is_newer_version("0.2.6", "v0.2.6"));
        assert!(!is_newer_version("0.2.6", "v0.2.5"));
        assert!(!is_newer_version("0.2.6", "v0.3.0-beta.1"));
        assert!(!is_newer_version("0.2.6", "not-a-version"));
    }

    #[test]
    fn release_payload_extracts_setup_exe_and_portable_zip() {
        let payload = br#"{
            "tag_name": "v0.3.0",
            "name": "PacketWeir v0.3.0",
            "html_url": "https://github.com/yutthaphon/PacketWeir/releases/tag/v0.3.0",
            "body": "Notes",
            "published_at": "2026-12-20T00:00:00Z",
            "assets": [
                {"name": "PacketWeir-Setup-v0.3.0-x64.exe.sha256", "browser_download_url": "https://github.com/yutthaphon/PacketWeir/releases/download/v0.3.0/PacketWeir-Setup-v0.3.0-x64.exe.sha256", "size": 95},
                {"name": "PacketWeir-Setup-v0.3.0-x64.exe", "browser_download_url": "https://github.com/yutthaphon/PacketWeir/releases/download/v0.3.0/PacketWeir-Setup-v0.3.0-x64.exe", "size": 24800000},
                {"name": "PacketWeir-v0.3.0-win64.zip", "browser_download_url": "https://github.com/yutthaphon/PacketWeir/releases/download/v0.3.0/PacketWeir-v0.3.0-win64.zip", "size": 24100000}
            ]
        }"#;
        let res = parse_release_payload("0.2.6", payload).unwrap();
        assert!(res.update_available);
        assert_eq!(res.latest_version.as_deref(), Some("0.3.0"));
        assert_eq!(res.asset_name.as_deref(), Some("PacketWeir-Setup-v0.3.0-x64.exe"));
        assert_eq!(res.portable_asset_name.as_deref(), Some("PacketWeir-v0.3.0-win64.zip"));
    }
}
