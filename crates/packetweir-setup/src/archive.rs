use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

pub const SFX_MAGIC: &[u8; 8] = b"PWSETUP1";

/// Inspects an executable file and splits it into `(clean_pe_stub, Option<compressed_payload>)`.
/// If the file does not end with `SFX_MAGIC`, returns `(entire_file, None)`.
pub fn inspect_self_exe(path: &Path) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let data = std::fs::read(path)
        .with_context(|| format!("Failed to read executable '{}'", path.display()))?;
    if data.len() >= 16 && &data[data.len() - 8..] == SFX_MAGIC {
        let len_bytes: [u8; 8] = data[data.len() - 16..data.len() - 8]
            .try_into()
            .expect("8-byte slice");
        let payload_len = u64::from_le_bytes(len_bytes) as usize;
        if payload_len + 16 <= data.len() {
            let split_at = data.len() - 16 - payload_len;
            let pe_stub = data[..split_at].to_vec();
            let payload = data[split_at..split_at + payload_len].to_vec();
            return Ok((pe_stub, Some(payload)));
        }
    }
    Ok((data, None))
}

fn collect_files_recursive(base: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("Failed to read directory '{}'", dir.display()))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_files_recursive(base, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .context("Failed to compute relative path")?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}

/// Packs all files under `staging_dir` into a self-extracting executable at `output_exe`
/// using the clean PE stub from `stub_exe`. Returns `(file_count, total_uncompressed_bytes)`.
pub fn pack_directory_to_sfx(
    stub_exe: &Path,
    staging_dir: &Path,
    output_exe: &Path,
) -> Result<(usize, u64)> {
    let (pe_stub, _) = inspect_self_exe(stub_exe)?;

    let mut files = Vec::new();
    collect_files_recursive(staging_dir, staging_dir, &mut files)?;
    if files.is_empty() {
        bail!("Staging directory '{}' contains no files", staging_dir.display());
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&(files.len() as u32).to_le_bytes())?;

    let mut total_uncompressed = 0u64;
    for (rel_path, full_path) in &files {
        let bytes = std::fs::read(full_path)
            .with_context(|| format!("Failed to read staged file '{}'", full_path.display()))?;
        let path_bytes = rel_path.as_bytes();
        if path_bytes.len() > u16::MAX as usize {
            bail!("Relative path too long: {}", rel_path);
        }
        encoder.write_all(&(path_bytes.len() as u16).to_le_bytes())?;
        encoder.write_all(path_bytes)?;
        encoder.write_all(&(bytes.len() as u64).to_le_bytes())?;
        encoder.write_all(&bytes)?;
        total_uncompressed += bytes.len() as u64;
    }

    let compressed = encoder.finish()?;

    if let Some(parent) = output_exe.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut out = std::fs::File::create(output_exe)
        .with_context(|| format!("Failed to create output '{}'", output_exe.display()))?;
    out.write_all(&pe_stub)?;
    out.write_all(&compressed)?;
    out.write_all(&(compressed.len() as u64).to_le_bytes())?;
    out.write_all(SFX_MAGIC)?;
    out.flush()?;

    Ok((files.len(), total_uncompressed))
}

fn read_u16_le<R: Read>(r: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32_le<R: Read>(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn sanitize_rel_path(rel: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            _ => bail!("Unsafe relative path in archive: '{}'", rel),
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("Empty relative path in archive");
    }
    Ok(clean)
}

/// Extracts all files from a zlib-compressed SFX payload into `target_dir`.
/// Returns total extracted bytes.
pub fn extract_payload(
    compressed: &[u8],
    target_dir: &Path,
    on_file: &mut dyn FnMut(&str, usize, usize),
) -> Result<u64> {
    let mut dec = ZlibDecoder::new(compressed);
    let file_count = read_u32_le(&mut dec)? as usize;
    let mut total_bytes = 0u64;

    for idx in 0..file_count {
        let path_len = read_u16_le(&mut dec)? as usize;
        let mut path_buf = vec![0u8; path_len];
        dec.read_exact(&mut path_buf)?;
        let rel_str = String::from_utf8(path_buf).context("Invalid UTF-8 path in SFX archive")?;
        let rel_path = sanitize_rel_path(&rel_str)?;

        let data_len = read_u64_le(&mut dec)?;
        on_file(&rel_str, idx + 1, file_count);

        let dest = target_dir.join(&rel_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = std::fs::File::create(&dest)
            .with_context(|| format!("Failed to write '{}'", dest.display()))?;
        let mut limited = (&mut dec).take(data_len);
        let copied = std::io::copy(&mut limited, &mut out)?;
        if copied != data_len {
            bail!(
                "Truncated archive entry '{}' (expected {} bytes, got {})",
                rel_str,
                data_len,
                copied
            );
        }
        total_bytes += copied;
    }

    Ok(total_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sfx_pack_and_extract_roundtrip() {
        let base = std::env::temp_dir().join(format!("pw_sfx_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let stub = base.join("stub.exe");
        let stage = base.join("stage");
        let packed = base.join("setup.exe");
        let extracted = base.join("out");

        std::fs::create_dir_all(stage.join("drivers")).unwrap();
        std::fs::write(&stub, b"MZ_FAKE_PE_STUB_HEADER_123456").unwrap();
        std::fs::write(stage.join("app.exe"), b"hello-packetweir-binary").unwrap();
        std::fs::write(stage.join("drivers/WinDivert64.sys"), vec![0xABu8; 4096]).unwrap();

        let (count, raw_bytes) = pack_directory_to_sfx(&stub, &stage, &packed).unwrap();
        assert_eq!(count, 2);
        assert_eq!(raw_bytes, 23 + 4096);

        let (pe_stub, payload_opt) = inspect_self_exe(&packed).unwrap();
        assert_eq!(pe_stub, b"MZ_FAKE_PE_STUB_HEADER_123456");
        let payload = payload_opt.expect("payload should be detected");

        let mut seen = Vec::new();
        let total = extract_payload(&payload, &extracted, &mut |name, _, _| {
            seen.push(name.to_string());
        })
        .unwrap();
        assert_eq!(total, raw_bytes);
        assert_eq!(seen.len(), 2);
        assert_eq!(
            std::fs::read(extracted.join("app.exe")).unwrap(),
            b"hello-packetweir-binary"
        );
        assert_eq!(
            std::fs::read(extracted.join("drivers/WinDivert64.sys")).unwrap(),
            vec![0xABu8; 4096]
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
