//! Minimal, private readers for the two formats a safe modern loose-object
//! decision needs: the `ar` container of a Rust `.rlib` and the Mach-O symbol
//! table of an Apple loadable.
//!
//! These readers are intentionally strict. Anything they cannot fully
//! understand is an error, and the GC caller treats an error as
//! "not eligible", never as a partial match. No external tool is required at
//! runtime.

use std::io;

const AR_GLOBAL_HEADER: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: usize = 60;
const AR_FMAG: [u8; 2] = [0x60, 0x0a];

/// One resolved member of an `ar` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchiveMember {
    /// Member name as stored by the archive (no trailing `/`).
    pub(crate) name: Vec<u8>,
    /// Absolute byte offset of the member payload in the archive file.
    pub(crate) payload_offset: u64,
    /// Payload length in bytes (the BSD name prefix is excluded).
    pub(crate) payload_len: u64,
}

impl ArchiveMember {
    /// Basename of the member name (everything after the last `/`).
    pub(crate) fn basename(&self) -> &[u8] {
        match self.name.iter().rposition(|byte| *byte == b'/') {
            Some(index) => &self.name[index + 1..],
            None => &self.name,
        }
    }
}

/// Parse a complete `ar` archive held in memory.
///
/// Only regular archives are accepted; thin archives and any malformed header
/// are refused. GNU string-table names are resolved; BSD `#1/<len>` names are
/// resolved from the member payload prefix.
pub(crate) fn parse_archive(data: &[u8]) -> io::Result<Vec<ArchiveMember>> {
    if data.len() < AR_GLOBAL_HEADER.len() || &data[..8] != AR_GLOBAL_HEADER {
        return Err(invalid("not a regular ar archive"));
    }
    let mut off = AR_GLOBAL_HEADER.len();
    let mut raw = Vec::new();
    while off < data.len() {
        if off + AR_HEADER_LEN > data.len() {
            // ar pads an odd-sized final member with one newline byte.
            if data[off..].iter().all(|byte| *byte == b'\n') {
                break;
            }
            return Err(invalid("truncated ar member header"));
        }
        let header = &data[off..off + AR_HEADER_LEN];
        if header[58..60] != AR_FMAG {
            return Err(invalid("bad ar header terminator"));
        }
        let size_text = std::str::from_utf8(&header[48..58])
            .map_err(|_| invalid("non-UTF-8 ar size"))?
            .trim();
        let size: usize = size_text
            .parse()
            .map_err(|_| invalid("non-numeric ar member size"))?;
        let data_start = off + AR_HEADER_LEN;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| invalid("ar member size overflow"))?;
        if data_end > data.len() {
            return Err(invalid("truncated ar member payload"));
        }
        raw.push(RawMember {
            name_field: &header[..16],
            data: &data[data_start..data_end],
            payload_offset: data_start as u64,
        });
        off = data_end + (size & 1);
    }
    if off > data.len() {
        return Err(invalid("ar member padding past end of file"));
    }

    // GNU string table is the `//` member; it may appear after `/<offset>`
    // references, so resolve names in a second pass.
    let string_table = raw
        .iter()
        .find(|member| trim_name(member.name_field) == b"//")
        .map(|member| member.data);
    let mut members = Vec::new();
    for member in raw {
        let name_field = trim_name(member.name_field);
        if name_field == b"/" || name_field == b"//" {
            continue;
        }
        let (name, payload_offset, payload_len) = if let Some(rest) =
            name_field.strip_prefix(b"#1/")
        {
            let name_len: usize = std::str::from_utf8(rest)
                .map_err(|_| invalid("non-UTF-8 BSD ar name length"))?
                .trim()
                .parse()
                .map_err(|_| invalid("non-numeric BSD ar name length"))?;
            if name_len > member.data.len() {
                return Err(invalid("BSD ar name longer than member"));
            }
            let raw_name = &member.data[..name_len];
            let name_end = raw_name
                .iter()
                .position(|byte| *byte == 0 || *byte == b'\n' || *byte == b'\r')
                .unwrap_or(raw_name.len());
            let name = raw_name[..name_end].to_vec();
            (
                name,
                member.payload_offset + name_len as u64,
                member.data.len() as u64 - name_len as u64,
            )
        } else if let Some(rest) = name_field.strip_prefix(b"/")
            && !rest.is_empty()
            && rest.iter().all(u8::is_ascii_digit)
        {
            let table = string_table.ok_or_else(|| invalid("GNU ar name without string table"))?;
            let offset: usize = std::str::from_utf8(rest)
                .map_err(|_| invalid("non-UTF-8 GNU ar name offset"))?
                .parse()
                .map_err(|_| invalid("non-numeric GNU ar name offset"))?;
            let tail = table
                .get(offset..)
                .ok_or_else(|| invalid("GNU ar name offset out of range"))?;
            let end = tail
                .iter()
                .position(|byte| *byte == b'/' || *byte == 0)
                .unwrap_or(tail.len());
            (
                tail[..end].to_vec(),
                member.payload_offset,
                member.data.len() as u64,
            )
        } else {
            (
                name_field.to_vec(),
                member.payload_offset,
                member.data.len() as u64,
            )
        };
        if name.is_empty() {
            return Err(invalid("ar member has an empty name"));
        }
        members.push(ArchiveMember {
            name,
            payload_offset,
            payload_len,
        });
    }
    Ok(members)
}

struct RawMember<'a> {
    name_field: &'a [u8],
    data: &'a [u8],
    payload_offset: u64,
}

fn trim_name(field: &[u8]) -> &[u8] {
    let end = field
        .iter()
        .position(|byte| *byte == 0 || *byte == b'\n' || *byte == b'\r')
        .unwrap_or(field.len());
    let mut name = &field[..end];
    while name.last() == Some(&b' ') {
        name = &name[..name.len() - 1];
    }
    // A plain ar name is terminated by `/`; keep a leading `/` for the
    // symbol-table and GNU string-table markers.
    if name.len() > 1 && name.ends_with(b"/") {
        name = &name[..name.len() - 1];
    }
    name
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, payload: &[u8], use_bsd: bool) -> Vec<u8> {
        let mut header = [b' '; AR_HEADER_LEN];
        let field = if use_bsd {
            format!("#1/{}", name.len())
        } else {
            format!("{name}/")
        };
        header[..field.len()].copy_from_slice(field.as_bytes());
        let size = if use_bsd {
            payload.len() + name.len()
        } else {
            payload.len()
        };
        let size_text = format!("{size}");
        header[48..48 + size_text.len()].copy_from_slice(size_text.as_bytes());
        header[58..60].copy_from_slice(&AR_FMAG);
        let mut bytes = header.to_vec();
        if use_bsd {
            bytes.extend_from_slice(name.as_bytes());
        }
        bytes.extend_from_slice(payload);
        if size & 1 == 1 {
            bytes.push(b'\n');
        }
        bytes
    }

    fn archive(members: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = AR_GLOBAL_HEADER.to_vec();
        for member in members {
            bytes.extend_from_slice(member);
        }
        bytes
    }

    #[test]
    fn parses_bsd_long_names_and_payload_offsets() {
        let bytes = archive(&[
            member("__.SYMDEF", b"symbols", false),
            member("crate-0123456789abcdef.0.rcgu.o", b"OBJECT", true),
        ]);
        let members = parse_archive(&bytes).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].basename(), b"__.SYMDEF");
        assert_eq!(members[1].basename(), b"crate-0123456789abcdef.0.rcgu.o");
        assert_eq!(members[1].payload_len, 6);
        let start = members[1].payload_offset as usize;
        assert_eq!(&bytes[start..start + 6], b"OBJECT");
    }

    #[test]
    fn refuses_thin_and_truncated_archives() {
        assert!(parse_archive(b"!<thin>\n").is_err());
        assert!(parse_archive(b"!<arch>\nshort").is_err());
    }

    #[test]
    fn resolves_gnu_string_table_names() {
        let mut table = member("//", b"long-member-name.o/\n", false);
        // The string-table member's own name is `//`; rewrite its size field.
        let size_text = format!("{}", 19);
        table[48..48 + size_text.len()].copy_from_slice(size_text.as_bytes());
        let mut reference = member("/0", b"PAYLOAD", false);
        // `/0` is a GNU name reference, not a literal member name.
        reference[..3].copy_from_slice(b"/0 ");
        let bytes = archive(&[table, reference]);
        let members = parse_archive(&bytes).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].name, b"long-member-name.o");
        assert_eq!(members[0].payload_len, 7);
    }
}
