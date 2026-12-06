//! Minimal, private Mach-O reader used to prove a loose `.rcgu.o` is not
//! directly referenced by any managed loadable in the profile.
//!
//! Apple `.o` objects embedded in an `.rlib` are referenced by downstream
//! loadables as `<archive>(<member>)`. A bare absolute path in an N_OSO stab
//! entry (as emitted for bin/test/proc-macro/cdylib objects) means the
//! loadable resolves the object by path, so that object must never be pruned.
//! Anything unparseable or unexpected is an error, and the caller treats an
//! error as ineligible ("unknown"), never as "probably safe".

use std::fs;
use std::io;
use std::io::Read;
use std::path::Path;

const MH_MAGIC: u32 = 0xfeedface;
const MH_MAGIC_64: u32 = 0xfeedfacf;
const MH_CIGAM: u32 = 0xcefaedfe;
const MH_CIGAM_64: u32 = 0xcffaedfe;
const FAT_MAGIC: u32 = 0xcafebabe;
const FAT_MAGIC_64: u32 = 0xcafebabf;
const FAT_CIGAM: u32 = 0xbebafeca;
const FAT_CIGAM_64: u32 = 0xbfbafeca;
const LC_SYMTAB: u32 = 0x0000_0002;
const MH_OBJECT: u32 = 1;
const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;
const MH_DSYM: u32 = 10;
const N_STAB: u8 = 0xe0;
const N_OSO: u8 = 0x66;

/// Apple 64-bit CPU types this proof accepts.
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;

/// What one Mach-O file is, as far as GC eligibility cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MachoKind {
    /// Executable, dylib, bundle, or dSYM companion: a managed loadable.
    Loadable,
    /// Relocatable object: not itself a loadable.
    Object,
}

/// One classified N_OSO string from a loadable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OsoForm {
    /// A bare absolute path; potentially a direct object reference.
    AbsolutePath(Vec<u8>),
    /// An archive-member form `<archive>(<member>)`.
    ArchiveMember,
}

/// Fully parsed Mach-O evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MachoEvidence {
    pub(crate) kind: MachoKind,
    pub(crate) osos: Vec<OsoForm>,
    /// Every slice is a supported 64-bit Apple CPU type.
    pub(crate) apple64: bool,
}

/// Read a small prefix without following symlinks.
pub(crate) fn read_prefix(path: &Path, len: usize) -> io::Result<Vec<u8>> {
    let mut file = open_no_follow(path)?;
    let mut prefix = vec![0_u8; len];
    let mut read = 0;
    while read < len {
        let count = file.read(&mut prefix[read..])?;
        if count == 0 {
            break;
        }
        read += count;
    }
    prefix.truncate(read);
    Ok(prefix)
}

/// True when these bytes begin any Mach-O/fat file, including variants this
/// reader does not support. The caller must treat an unsupported variant as
/// unknown, never as "not Mach-O".
pub(crate) fn looks_like_macho(prefix: &[u8]) -> bool {
    let Some(bytes) = prefix.get(..4) else {
        return false;
    };
    let little = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let big = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(
        little,
        MH_MAGIC
            | MH_MAGIC_64
            | MH_CIGAM
            | MH_CIGAM_64
            | FAT_MAGIC
            | FAT_MAGIC_64
            | FAT_CIGAM
            | FAT_CIGAM_64
    ) || matches!(
        big,
        MH_MAGIC
            | MH_MAGIC_64
            | MH_CIGAM
            | MH_CIGAM_64
            | FAT_MAGIC
            | FAT_MAGIC_64
            | FAT_CIGAM
            | FAT_CIGAM_64
    )
}

/// Read and fully parse one Mach-O file without following symlinks.
pub(crate) fn read_macho(path: &Path) -> io::Result<MachoEvidence> {
    let mut file = open_no_follow(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    parse_macho(&data)
}

/// Classify a Mach-O file from its headers only.
///
/// Returns `Ok(None)` for a non-Mach-O file, `Ok(Some(kind))` for a supported
/// thin/fat Mach-O, and an error for a Mach-O variant this reader does not
/// understand. This lets the GC scan skip the tens of thousands of object
/// files without reading their symbol tables.
pub(crate) fn probe_macho(path: &Path) -> io::Result<Option<MachoKind>> {
    let header = read_prefix(path, 32)?;
    if header.len() < 4 || !looks_like_macho(&header) {
        return Ok(None);
    }
    if header.len() < 8 {
        return Err(invalid("Mach-O header is truncated"));
    }
    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    match magic {
        MH_MAGIC_64 => {
            if header.len() < 32 {
                return Err(invalid("thin Mach-O header is truncated"));
            }
            Ok(Some(thin_kind(&header)?))
        }
        MH_MAGIC => Err(invalid("32-bit Mach-O is not supported")),
        MH_CIGAM | MH_CIGAM_64 => Err(invalid("big-endian Mach-O is not supported")),
        _ => {
            let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
            match magic_be {
                FAT_MAGIC | FAT_MAGIC_64 => {
                    let data = read_all(path)?;
                    let slices = fat_slices(&data, magic_be == FAT_MAGIC_64)?;
                    let mut kind: Option<MachoKind> = None;
                    for (offset, size) in slices {
                        let end = offset
                            .checked_add(size)
                            .ok_or_else(|| invalid("fat slice size overflow"))?;
                        if end > data.len() as u64 {
                            return Err(invalid("fat slice is outside the file"));
                        }
                        let slice = &data[offset as usize..end as usize];
                        if slice.len() < 32 {
                            return Err(invalid("fat slice header is truncated"));
                        }
                        let slice_kind = thin_kind(slice)?;
                        match kind {
                            None => kind = Some(slice_kind),
                            Some(previous) if previous != slice_kind => {
                                return Err(invalid("fat slices mix object and loadable kinds"));
                            }
                            Some(_) => {}
                        }
                    }
                    Ok(Some(kind.ok_or_else(|| invalid("fat file has no slices"))?))
                }
                FAT_CIGAM | FAT_CIGAM_64 => {
                    Err(invalid("little-endian fat Mach-O is not supported"))
                }
                _ => Err(invalid("unrecognized Mach-O magic")),
            }
        }
    }
}

fn read_all(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = open_no_follow(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(data)
}

fn thin_kind(data: &[u8]) -> io::Result<MachoKind> {
    if data.len() < 32 {
        return Err(invalid("thin Mach-O header is truncated"));
    }
    let filetype = read_u32_le(data, 12)?;
    match filetype {
        MH_OBJECT => Ok(MachoKind::Object),
        MH_EXECUTE | MH_DYLIB | MH_BUNDLE | MH_DSYM => Ok(MachoKind::Loadable),
        _ => Err(invalid("Mach-O filetype is not object or loadable")),
    }
}

/// Parse a complete Mach-O file held in memory.
pub(crate) fn parse_macho(data: &[u8]) -> io::Result<MachoEvidence> {
    if data.len() < 8 {
        return Err(invalid("file too small for Mach-O"));
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    match magic {
        MH_MAGIC_64 => read_thin(data),
        MH_MAGIC => Err(invalid("32-bit Mach-O is not supported")),
        MH_CIGAM | MH_CIGAM_64 => Err(invalid("big-endian Mach-O is not supported")),
        _ => {
            let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            match magic_be {
                FAT_MAGIC | FAT_MAGIC_64 => read_fat(data, magic_be == FAT_MAGIC_64),
                FAT_CIGAM | FAT_CIGAM_64 => {
                    Err(invalid("little-endian fat Mach-O is not supported"))
                }
                _ => Err(invalid("unrecognized Mach-O magic")),
            }
        }
    }
}

fn read_thin(data: &[u8]) -> io::Result<MachoEvidence> {
    if data.len() < 32 {
        return Err(invalid("thin Mach-O header is truncated"));
    }
    let cputype = read_u32_le(data, 4)?;
    let filetype = read_u32_le(data, 12)?;
    let ncmds = read_u32_le(data, 16)?;
    if ncmds > 10_000 {
        return Err(invalid("Mach-O command count is implausible"));
    }
    let kind = match filetype {
        MH_OBJECT => MachoKind::Object,
        MH_EXECUTE | MH_DYLIB | MH_BUNDLE | MH_DSYM => MachoKind::Loadable,
        _ => return Err(invalid("Mach-O filetype is not object or loadable")),
    };
    let apple64 = matches!(
        cputype,
        CPU_TYPE_X86_64 | CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32
    );
    let osos = if kind == MachoKind::Loadable {
        read_loadable_symbols(data, 32, ncmds)?
    } else {
        Vec::new()
    };
    Ok(MachoEvidence {
        kind,
        osos,
        apple64,
    })
}

fn read_fat(data: &[u8], is64: bool) -> io::Result<MachoEvidence> {
    let slices = fat_slices(data, is64)?;
    let mut kind: Option<MachoKind> = None;
    let mut osos = Vec::new();
    let mut apple64 = true;
    for (offset, size) in slices {
        let end = offset
            .checked_add(size)
            .ok_or_else(|| invalid("fat slice size overflow"))?;
        if end > data.len() as u64 {
            return Err(invalid("fat slice is outside the file"));
        }
        let evidence = read_thin(&data[offset as usize..end as usize])?;
        match kind {
            None => kind = Some(evidence.kind),
            Some(previous) if previous != evidence.kind => {
                return Err(invalid("fat slices mix object and loadable kinds"));
            }
            Some(_) => {}
        }
        apple64 &= evidence.apple64;
        osos.extend(evidence.osos);
    }
    Ok(MachoEvidence {
        kind: kind.ok_or_else(|| invalid("fat file has no slices"))?,
        osos,
        apple64,
    })
}

fn fat_slices(data: &[u8], is64: bool) -> io::Result<Vec<(u64, u64)>> {
    let count = read_u32_be(data, 4)?;
    if count == 0 || count > 100 {
        return Err(invalid("fat architecture count is implausible"));
    }
    let descriptor_len = if is64 { 32usize } else { 20usize };
    let mut at = 8usize;
    let mut slices = Vec::new();
    for _ in 0..count {
        if at + descriptor_len > data.len() {
            return Err(invalid("fat slice descriptor is truncated"));
        }
        let (offset, size) = if is64 {
            (read_u64_be(data, at + 8)?, read_u64_be(data, at + 16)?)
        } else {
            (
                u64::from(read_u32_be(data, at + 8)?),
                u64::from(read_u32_be(data, at + 12)?),
            )
        };
        at += descriptor_len;
        slices.push((offset, size));
    }
    Ok(slices)
}

fn read_loadable_symbols(data: &[u8], header_len: usize, ncmds: u32) -> io::Result<Vec<OsoForm>> {
    let mut off = header_len;
    let mut symtab: Option<(u64, u64, u64, u64)> = None;
    for _ in 0..ncmds {
        let cmd = read_u32_le(data, off)?;
        let cmdsize = read_u32_le(data, off + 4)?;
        if cmdsize < 8 {
            return Err(invalid("load command smaller than its header"));
        }
        if cmd == LC_SYMTAB {
            if off + 24 > data.len() {
                return Err(invalid("truncated LC_SYMTAB"));
            }
            symtab = Some((
                u64::from(read_u32_le(data, off + 8)?),
                u64::from(read_u32_le(data, off + 12)?),
                u64::from(read_u32_le(data, off + 16)?),
                u64::from(read_u32_le(data, off + 20)?),
            ));
        }
        off = off
            .checked_add(cmdsize as usize)
            .ok_or_else(|| invalid("load command size overflow"))?;
        if off > data.len() {
            return Err(invalid("load command extends past end of file"));
        }
    }
    let Some((symoff, nsyms, stroff, strsize)) = symtab else {
        return Ok(Vec::new());
    };
    if nsyms > 10_000_000 {
        return Err(invalid("Mach-O symbol count is implausible"));
    }
    let sym_end = symoff
        .checked_add(nsyms.saturating_mul(16))
        .ok_or_else(|| invalid("Mach-O symbol table overflow"))?;
    let str_end = stroff
        .checked_add(strsize)
        .ok_or_else(|| invalid("Mach-O string table overflow"))?;
    if sym_end > data.len() as u64 || str_end > data.len() as u64 {
        return Err(invalid("Mach-O symbol table bounds are out of range"));
    }
    let mut osos = Vec::new();
    for index in 0..nsyms {
        let entry = symoff + index * 16;
        let name_type = data[(entry + 4) as usize];
        if name_type & N_STAB == 0 || name_type != N_OSO {
            continue;
        }
        let strx = u64::from(read_u32_le(data, entry as usize)?);
        if strx >= strsize {
            return Err(invalid("Mach-O string index out of range"));
        }
        let start = stroff + strx;
        let end = data[start as usize..str_end as usize]
            .iter()
            .position(|byte| *byte == 0)
            .map(|position| start + position as u64)
            .ok_or_else(|| invalid("Mach-O string is not NUL-terminated"))?;
        osos.push(
            classify_oso(&data[start as usize..end as usize])
                .ok_or_else(|| invalid("Mach-O N_OSO string could not be classified"))?,
        );
    }
    Ok(osos)
}

/// Classify one N_OSO string.
///
/// Only an absolute bare path is a direct object reference. An absolute
/// `archive(member)` form resolves through the archive. Everything else is
/// unknown and makes the loadable ineligible.
fn classify_oso(raw: &[u8]) -> Option<OsoForm> {
    if raw.is_empty() || raw[0] != b'/' {
        return None;
    }
    if raw.ends_with(b")") {
        let last_slash = raw.iter().rposition(|byte| *byte == b'/').unwrap_or(0);
        if raw[last_slash..].contains(&b'(') {
            return Some(OsoForm::ArchiveMember);
        }
    }
    Some(OsoForm::AbsolutePath(raw.to_vec()))
}

fn read_u32_le(data: &[u8], at: usize) -> io::Result<u32> {
    let bytes = data
        .get(at..at + 4)
        .ok_or_else(|| invalid("read past end of file"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u32_be(data: &[u8], at: usize) -> io::Result<u32> {
    let bytes = data
        .get(at..at + 4)
        .ok_or_else(|| invalid("read past end of fat header"))?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_be(data: &[u8], at: usize) -> io::Result<u64> {
    let bytes = data
        .get(at..at + 8)
        .ok_or_else(|| invalid("read past end of fat header"))?;
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn open_no_follow(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(path)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_absolute_bare_paths_as_direct() {
        assert_eq!(
            classify_oso(b"/a/b/foo.rcgu.o"),
            Some(OsoForm::AbsolutePath(b"/a/b/foo.rcgu.o".to_vec()))
        );
        assert_eq!(
            classify_oso(b"/a/b/libfoo.rlib(foo.rcgu.o)"),
            Some(OsoForm::ArchiveMember)
        );
        assert_eq!(classify_oso(b"relative/foo.o"), None);
        assert_eq!(classify_oso(b""), None);
        assert_eq!(
            classify_oso(b"/a(b)/foo.o"),
            Some(OsoForm::AbsolutePath(b"/a(b)/foo.o".to_vec()))
        );
    }

    #[test]
    fn rejects_big_endian_and_short_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("short");
        std::fs::write(&path, b"\xfe\xed\xfa\xce").unwrap();
        assert!(read_macho(&path).is_err());
    }

    #[test]
    fn prefix_detection_matches_supported_and_unsupported_magics() {
        assert!(looks_like_macho(&0xfeedfacfu32.to_le_bytes()));
        assert!(looks_like_macho(&0xcafebabeu32.to_be_bytes()));
        assert!(looks_like_macho(&0xfeedfaceu32.to_be_bytes()));
        assert!(!looks_like_macho(b"!<arch>\n"));
        assert!(!looks_like_macho(b"\x7fELF"));
    }
}
