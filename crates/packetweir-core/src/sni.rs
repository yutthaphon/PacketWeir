/// Zero-copy TLS ClientHello SNI and plain HTTP `Host:` extractor.
/// Allows PacketWeir to resolve remote IPs to true domain names without MITM decryption.

/// Extracts the Server Name Indication (SNI) hostname from a TLS `ClientHello` TCP payload.
pub fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header: ContentType(1)=0x16 (Handshake), Version(2), Length(2)
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    // Check TLS major version == 3 (SSL 3.0 / TLS 1.0..1.3)
    if payload[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = (5 + record_len).min(payload.len());
    let hs = &payload[5..record_end];

    // Handshake header: HandshakeType(1)=0x01 (ClientHello), Length(3)
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4; // skip type + 3-byte len
    pos += 2; // ClientVersion
    pos += 32; // Random

    // SessionID
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;

    // CipherSuites
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // CompressionMethods
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;

    // Extensions
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let sni_data = &hs[pos..pos + ext_len];
            if sni_data.len() >= 5 {
                let list_len = u16::from_be_bytes([sni_data[0], sni_data[1]]) as usize;
                let mut sp = 2;
                let list_end = (2 + list_len).min(sni_data.len());
                while sp + 3 <= list_end {
                    let name_type = sni_data[sp];
                    let name_len = u16::from_be_bytes([sni_data[sp + 1], sni_data[sp + 2]]) as usize;
                    sp += 3;
                    if sp + name_len > list_end {
                        break;
                    }
                    if name_type == 0x00 {
                        let raw = &sni_data[sp..sp + name_len];
                        if let Ok(host) = std::str::from_utf8(raw) {
                            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                            if !host.is_empty() && is_valid_hostname(&host) {
                                return Some(host);
                            }
                        }
                    }
                    sp += name_len;
                }
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts the `Host:` header value from an unencrypted HTTP/1.x request payload.
pub fn extract_http_host(payload: &[u8]) -> Option<String> {
    let methods: &[&[u8]] = &[b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT "];
    if !methods.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let inspect_len = payload.len().min(2048);
    let text = std::str::from_utf8(&payload[..inspect_len]).ok()?;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v
                    .trim()
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !host.is_empty() && is_valid_hostname(&host) {
                    return Some(host);
                }
            }
        }
    }
    None
}

fn is_valid_hostname(h: &str) -> bool {
    h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_client_hello(sni: &str) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        // SNI entry: type(0) + len(2) + name
        let mut sni_list = Vec::new();
        sni_list.push(0x00);
        sni_list.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(host_bytes);

        let mut sni_ext_body = Vec::new();
        sni_ext_body.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        sni_ext_body.extend_from_slice(&sni_list);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type SNI
        exts.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_body);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0); // SessionID len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites
        body.extend_from_slice(&[0x01, 0x00]); // Compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let l = body.len() as u32;
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn extracts_tls_sni_accurately() {
        let pkt = build_minimal_client_hello("api.github.com");
        assert_eq!(extract_tls_sni(&pkt).as_deref(), Some("api.github.com"));
    }

    #[test]
    fn extracts_http_host_header() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.co.th:8080\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(extract_http_host(req).as_deref(), Some("example.co.th"));
    }
}
