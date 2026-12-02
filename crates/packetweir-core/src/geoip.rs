use maxminddb::geoip2;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct GeoLookupResult {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub asn_org: Option<String>,
}

/// Offline, memory-mapped GeoIP Country + ASN resolver (`maxminddb` `.mmdb`)
/// paired with instant built-in classification for LAN, Loopback, Multicast, and major Anycast CDNs.
pub struct GeoIpResolver {
    country_reader: Option<maxminddb::Reader<maxminddb::Mmap>>,
    asn_reader: Option<maxminddb::Reader<maxminddb::Mmap>>,
}

impl Default for GeoIpResolver {
    fn default() -> Self {
        Self::load_from_default_dirs()
    }
}

impl GeoIpResolver {
    pub fn load_from_default_dirs() -> Self {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd.join("data").join("geoip"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(p) = exe.parent() {
                dirs.push(p.join("data").join("geoip"));
                dirs.push(p.join("geoip"));
            }
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            dirs.push(Path::new(&pd).join("PacketWeir").join("geoip"));
        }

        let country_names = ["dbip-country-lite.mmdb", "GeoLite2-Country.mmdb", "country.mmdb"];
        let asn_names = ["dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb", "asn.mmdb"];

        let country_reader = find_and_mmap(&dirs, &country_names);
        let asn_reader = find_and_mmap(&dirs, &asn_names);

        if country_reader.is_some() {
            info!("Loaded offline GeoIP Country MMDB (mmap)");
        }
        if asn_reader.is_some() {
            info!("Loaded offline GeoIP ASN MMDB (mmap)");
        }
        Self {
            country_reader,
            asn_reader,
        }
    }

    pub fn country_loaded(&self) -> bool {
        self.country_reader.is_some()
    }

    pub fn asn_loaded(&self) -> bool {
        self.asn_reader.is_some()
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoLookupResult {
        if let Some(special) = classify_special_ip(ip) {
            return special;
        }

        let mut country_code = None;
        let mut country_name = None;
        let mut asn_org = None;

        if let Some(reader) = &self.country_reader {
            if let Ok(Some(c)) = reader.lookup::<geoip2::Country>(ip) {
                if let Some(country) = c.country {
                    country_code = country.iso_code.map(|s| s.to_ascii_uppercase());
                    country_name = country
                        .names
                        .and_then(|m| m.get("en").copied())
                        .map(|s| s.to_string());
                }
            }
        }

        if let Some(reader) = &self.asn_reader {
            if let Ok(Some(a)) = reader.lookup::<geoip2::Asn>(ip) {
                let num = a.autonomous_system_number;
                let org = a.autonomous_system_organization;
                asn_org = match (num, org) {
                    (Some(n), Some(o)) => Some(format!("AS{} {}", n, o)),
                    (None, Some(o)) => Some(o.to_string()),
                    (Some(n), None) => Some(format!("AS{}", n)),
                    _ => None,
                };
            }
        }

        if country_code.is_none() || asn_org.is_none() {
            let fallback = classify_well_known_anycast(ip);
            if country_code.is_none() {
                country_code = fallback.country_code;
                country_name = fallback.country_name;
            }
            if asn_org.is_none() {
                asn_org = fallback.asn_org;
            }
        }

        GeoLookupResult {
            country_code,
            country_name,
            asn_org,
        }
    }
}

fn find_and_mmap(dirs: &[PathBuf], names: &[&str]) -> Option<maxminddb::Reader<maxminddb::Mmap>> {
    for dir in dirs {
        for name in names {
            let candidate = dir.join(name);
            if candidate.exists() {
                match maxminddb::Reader::open_mmap(&candidate) {
                    Ok(reader) => return Some(reader),
                    Err(e) => warn!("Failed to mmap {}: {}", candidate.display(), e),
                }
            }
        }
    }
    None
}

fn classify_special_ip(ip: IpAddr) -> Option<GeoLookupResult> {
    if ip.is_loopback() {
        return Some(GeoLookupResult {
            country_code: Some("LO".to_string()),
            country_name: Some("Loopback".to_string()),
            asn_org: Some("Local Machine".to_string()),
        });
    }
    if ip.is_unspecified() {
        return Some(GeoLookupResult {
            country_code: Some("--".to_string()),
            country_name: Some("Any / Unspecified".to_string()),
            asn_org: None,
        });
    }
    if ip.is_multicast() {
        return Some(GeoLookupResult {
            country_code: Some("MC".to_string()),
            country_name: Some("Multicast".to_string()),
            asn_org: Some("Local Multicast".to_string()),
        });
    }
    let is_private = match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    };
    if is_private {
        return Some(GeoLookupResult {
            country_code: Some("LN".to_string()),
            country_name: Some("Local Network".to_string()),
            asn_org: Some("Private LAN".to_string()),
        });
    }
    None
}

fn classify_well_known_anycast(ip: IpAddr) -> GeoLookupResult {
    if let IpAddr::V4(v4) = ip {
        let o = v4.octets();
        if (o[0] == 1 && (o[1] == 1 || o[1] == 0))
            || (o[0] == 104 && (16..=31).contains(&o[1]))
            || (o[0] == 172 && (64..=71).contains(&o[1]))
            || (o[0] == 162 && o[1] == 159)
        {
            return GeoLookupResult {
                country_code: Some("US".to_string()),
                country_name: Some("United States (Anycast)".to_string()),
                asn_org: Some("AS13335 Cloudflare".to_string()),
            };
        }
        if (o[0] == 8 && o[1] == 8 && (o[2] == 8 || o[2] == 4))
            || (o[0] == 142 && o[1] == 250)
            || (o[0] == 172 && o[1] == 217)
            || (o[0] == 216 && o[1] == 58)
        {
            return GeoLookupResult {
                country_code: Some("US".to_string()),
                country_name: Some("United States".to_string()),
                asn_org: Some("AS15169 Google LLC".to_string()),
            };
        }
        if o[0] == 9 && o[1] == 9 && o[2] == 9 {
            return GeoLookupResult {
                country_code: Some("CH".to_string()),
                country_name: Some("Switzerland (Anycast)".to_string()),
                asn_org: Some("AS19281 Quad9".to_string()),
            };
        }
        if (o[0] == 13 && (64..=107).contains(&o[1]))
            || (o[0] == 20)
            || (o[0] == 40 && (64..=127).contains(&o[1]))
            || (o[0] == 52 && (96..=255).contains(&o[1]))
        {
            return GeoLookupResult {
                country_code: Some("US".to_string()),
                country_name: Some("United States".to_string()),
                asn_org: Some("AS8075 Microsoft Azure".to_string()),
            };
        }
        if (o[0] == 140 && o[1] == 82) || (o[0] == 185 && o[1] == 199 && (108..=111).contains(&o[2])) {
            return GeoLookupResult {
                country_code: Some("US".to_string()),
                country_name: Some("United States".to_string()),
                asn_org: Some("AS36459 GitHub".to_string()),
            };
        }
        if o[0] == 94 && o[1] == 140 && (o[2] == 14 || o[2] == 15) {
            return GeoLookupResult {
                country_code: Some("CY".to_string()),
                country_name: Some("Cyprus (Anycast)".to_string()),
                asn_org: Some("AS208294 AdGuard DNS".to_string()),
            };
        }
    }
    GeoLookupResult {
        country_code: None,
        country_name: None,
        asn_org: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_loopback_private_and_anycast_offline() {
        let resolver = GeoIpResolver::load_from_default_dirs();
        assert_eq!(
            resolver.lookup("127.0.0.1".parse().unwrap()).country_code.as_deref(),
            Some("LO")
        );
        assert_eq!(
            resolver.lookup("192.168.1.5".parse().unwrap()).country_code.as_deref(),
            Some("LN")
        );
        let cf = resolver.lookup("1.1.1.1".parse().unwrap());
        assert!(cf.asn_org.unwrap_or_default().contains("Cloudflare"));
    }
}
