//! Thin archives, which hold the names of object files and not the files.

use std::path::Path;

use super::archive_member;

/// The thin archive `bytes` with the files that it names put in, as an
/// ordinary archive. `None` for any other file.
pub(crate) fn fill_thin_archive(archive: &Path, bytes: &[u8]) -> Option<Result<Vec<u8>, String>> {
    let members = bytes.strip_prefix(b"!<thin>\n")?;
    Some(fill(archive, members))
}

fn fill(archive: &Path, mut members: &[u8]) -> Result<Vec<u8>, String> {
    let mut full = b"!<arch>\n".to_vec();
    let mut long_names: &[u8] = &[];
    let broken = || {
        format!(
            "the thin archive {} has a member header that is not readable",
            archive.display()
        )
    };
    while !members.is_empty() {
        let (header, rest) = members.split_at_checked(60).ok_or_else(broken)?;
        let (fields, end) = header.split_at_checked(48).ok_or_else(broken)?;
        let size = String::from_utf8_lossy(end.get(..10).unwrap_or(&[]));
        let size: usize = size.trim().parse().map_err(|_| broken())?;
        let name = String::from_utf8_lossy(fields.get(..16).unwrap_or(&[]));
        let name = name.trim();
        let content = if matches!(name, "/" | "//" | "/SYM64/") {
            // Only the index and the table of names are in the archive.
            let (content, rest) = rest.split_at_checked(size).ok_or_else(broken)?;
            members = rest.get(size % 2..).unwrap_or(&[]);
            if name == "//" {
                long_names = content;
            }
            content.to_vec()
        } else {
            members = rest;
            let (name, _) = archive_member(name, long_names, &[]);
            let path = archive.parent().unwrap_or(Path::new("")).join(&name);
            std::fs::read(&path).map_err(|error| {
                format!(
                    "cannot read {}, which the thin archive {} names: {error}",
                    path.display(),
                    archive.display()
                )
            })?
        };
        full.extend_from_slice(fields);
        full.extend_from_slice(format!("{:<10}`\n", content.len()).as_bytes());
        full.extend_from_slice(&content);
        if content.len() % 2 == 1 {
            full.push(b'\n');
        }
    }
    Ok(full)
}
