//! Test-compiled Linux worker that performs a real `FIDEDUPERANGE`.
//!
//! The Linux backend shares extents in place and has no staging directory, so
//! there is no temporary path to wait for. A previous interruption test waited
//! for one anyway and then reported unchanged bytes as success, which is what a
//! no-op also satisfies. This worker instead performs the native ioctl, records
//! a checkpoint with the confirmed shared byte count, and waits for an external
//! observer. The integration test then kills the worker and independently
//! verifies the destination bytes, metadata and inode.
//!
//! This module is compiled only into the integration-test binary on Linux. It
//! does not expose a production environment hook or run any product code path.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const CHECKPOINT_SCHEMA: &str = "ferun.test-fidedupe-checkpoint/v1";

pub const ENV_SOURCE: &str = "FERUN_TEST_FIDEDUPE_SOURCE";
pub const ENV_DESTINATION: &str = "FERUN_TEST_FIDEDUPE_DESTINATION";
pub const ENV_CHECKPOINT: &str = "FERUN_TEST_FIDEDUPE_CHECKPOINT";
pub const ENV_RELEASE: &str = "FERUN_TEST_FIDEDUPE_RELEASE";
pub const ENV_WORKER: &str = "FERUN_TEST_FIDEDUPE_WORKER";

const FIDEDUPERANGE: libc::Ioctl = libc::_IOWR::<DedupeRangeHeader>(0x94, 54);
const FILE_DEDUPE_RANGE_SAME: i32 = 0;
const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

#[repr(C)]
struct DedupeRangeHeader {
    src_offset: u64,
    src_length: u64,
    dest_count: u16,
    reserved1: u16,
    reserved2: u32,
}

#[repr(C)]
struct DedupeRangeInfo {
    dest_fd: i64,
    dest_offset: u64,
    bytes_deduped: u64,
    status: i32,
    reserved: u32,
}

#[repr(C)]
struct DedupeRequest {
    header: DedupeRangeHeader,
    info: DedupeRangeInfo,
}

/// A raw `FIDEDUPERANGE` over the whole file in 16 MiB chunks, mirroring the
/// product's request bound. The test only uses fixture artifacts; a non-final
/// 16 MiB request is filesystem-block aligned on XFS/btrfs.
fn dedupe_whole_file(source: &Path, destination: &Path) -> io::Result<u64> {
    const MAX_DEDUPE_LEN: u64 = 16 * 1024 * 1024;
    let source_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(source)?;
    let destination_file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination)?;
    let len = source_file.metadata()?.len();
    let mut offset = 0_u64;
    let mut total = 0_u64;
    while offset < len {
        let length = (len - offset).min(MAX_DEDUPE_LEN);
        let mut request = DedupeRequest {
            header: DedupeRangeHeader {
                src_offset: offset,
                src_length: length,
                dest_count: 1,
                reserved1: 0,
                reserved2: 0,
            },
            info: DedupeRangeInfo {
                dest_fd: i64::from(destination_file.as_raw_fd()),
                dest_offset: offset,
                bytes_deduped: 0,
                status: 0,
                reserved: 0,
            },
        };
        if unsafe { libc::ioctl(source_file.as_raw_fd(), FIDEDUPERANGE, &mut request) } == -1 {
            return Err(io::Error::last_os_error());
        }
        match request.info.status {
            FILE_DEDUPE_RANGE_SAME => {
                if request.info.bytes_deduped == 0 {
                    return Err(io::Error::other(
                        "FIDEDUPERANGE reported success but shared zero bytes",
                    ));
                }
                if request.info.bytes_deduped != length {
                    return Err(io::Error::other(format!(
                        "FIDEDUPERANGE shared only {} of {length} bytes at offset {offset}; \
                         this test requires whole-range sharing",
                        request.info.bytes_deduped
                    )));
                }
                total = total.saturating_add(request.info.bytes_deduped);
                offset = offset.saturating_add(request.info.bytes_deduped);
            }
            FILE_DEDUPE_RANGE_DIFFERS => {
                return Err(io::Error::other(
                    "FIDEDUPERANGE reported differing bytes; no sharing happened",
                ));
            }
            other => {
                return Err(io::Error::from_raw_os_error(
                    other.checked_neg().unwrap_or(libc::EIO),
                ));
            }
        }
    }
    Ok(total)
}

fn write_checkpoint(path: &Path, source: &Path, destination: &Path, bytes: u64) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = File::create(&tmp)?;
    writeln!(
        file,
        "{{\"schema\":\"{CHECKPOINT_SCHEMA}\",\"state\":\"dedupe-done\",\
         \"source\":{:?},\"destination\":{:?},\"bytes\":{bytes}}}",
        source.display().to_string(),
        destination.display().to_string()
    )?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

/// Run one real in-place dedupe, checkpoint it, then wait for release or a
/// bounded timeout. The external test kills this process while it waits.
pub fn run() -> Result<(), String> {
    let source =
        PathBuf::from(std::env::var_os(ENV_SOURCE).ok_or("missing worker source path env")?);
    let destination = PathBuf::from(
        std::env::var_os(ENV_DESTINATION).ok_or("missing worker destination path env")?,
    );
    let checkpoint = PathBuf::from(
        std::env::var_os(ENV_CHECKPOINT).ok_or("missing worker checkpoint path env")?,
    );
    let release =
        PathBuf::from(std::env::var_os(ENV_RELEASE).ok_or("missing worker release path env")?);

    let before =
        fs::metadata(&destination).map_err(|error| format!("stat destination before: {error}"))?;
    let bytes = dedupe_whole_file(&source, &destination)
        .map_err(|error| format!("native FIDEDUPERANGE failed before any checkpoint: {error}"))?;
    if bytes == 0 {
        return Err("FIDEDUPERANGE returned success but shared zero bytes".to_owned());
    }
    let after =
        fs::metadata(&destination).map_err(|error| format!("stat destination after: {error}"))?;
    if before.ino() != after.ino() || before.len() != after.len() {
        return Err(format!(
            "in-place dedupe changed destination inode/length: {}/{} -> {}/{}",
            before.ino(),
            before.len(),
            after.ino(),
            after.len()
        ));
    }
    write_checkpoint(&checkpoint, &source, &destination, bytes)
        .map_err(|error| format!("write checkpoint: {error}"))?;
    eprintln!(
        "worker: native FIDEDUPERANGE shared {bytes} bytes; checkpoint at {}",
        checkpoint.display()
    );

    // Real checkpoint window: stay alive until the external observer kills us.
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if release.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}
