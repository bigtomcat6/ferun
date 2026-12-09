/*
 * Passive same-uid process snapshot helper for the Ferun maintenance-wait
 * measurement.
 *
 * This dylib is loaded by probe.py through ctypes. It never opens, creates,
 * truncates, locks, or signals any process or file. It only asks libproc for:
 *
 *   - the direct children of a same-uid parent (proc_listchildpids),
 *   - each child's open vnode paths (PROC_PIDLISTFDS plus
 *     PROC_PIDFDVNODEPATHINFO), and
 *   - each child's argv (KERN_PROCARGS2) to classify `gc` / `dedupe`.
 *
 * Cargo lock paths are filtered here so the Python layer cannot accidentally
 * accept an unrelated open file. Errors are returned as -1 with errno set;
 * the caller decides whether the error means "process disappeared" or a
 * persistent permission/system failure.
 */

#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#define FERUN_MW_PHASE_UNKNOWN 0
#define FERUN_MW_PHASE_GC 1
#define FERUN_MW_PHASE_DEDUPE 2

#define FERUN_MW_MAX_FD_CAPACITY 65536
#define FERUN_MW_MIN_ARGS_BYTES (64 * 1024)
#define FERUN_MW_MAX_ARGS_BYTES (16 * 1024 * 1024)

struct ferun_mw_identity {
    uint32_t uid;
    uint32_t status;
    uint32_t ppid;
    uint32_t reserved;
    uint64_t start_sec;
    uint64_t start_usec;
};

/*
 * Return the current uid, process status, and start time for one pid.
 *
 * Zombies are reported normally (status SZOMB) so the caller can exclude
 * them from a "running children" snapshot. A disappeared pid returns -1 with
 * errno ESRCH.
 */
int ferun_mw_identity(int32_t pid, struct ferun_mw_identity *identity)
{
    struct proc_bsdinfo info;
    int written;

    if (pid <= 0 || identity == NULL) {
        errno = EINVAL;
        return -1;
    }
    memset(&info, 0, sizeof(info));
    errno = 0;
    written = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info));
    if (written != (int)sizeof(info)) {
        int error = errno;

        /* proc_pidinfo reports failure as 0 plus errno, not -1. */
        errno = (written == 0 && error != 0) ? error : EIO;
        return -1;
    }
    identity->uid = info.pbi_uid;
    identity->status = info.pbi_status;
    identity->ppid = info.pbi_ppid;
    identity->reserved = 0;
    identity->start_sec = info.pbi_start_tvsec;
    identity->start_usec = info.pbi_start_tvusec;
    return 0;
}

/*
 * List direct children of parent_pid into pids/capacity.
 *
 * Returns the number of pids written. A full result means the caller should
 * retry with a larger buffer. proc_listchildpids historically returns a pid
 * count while proc_listpids returns bytes; accept both encodings so a libproc
 * change cannot silently truncate the child list.
 */
int ferun_mw_list_children(int32_t parent_pid, int32_t *pids, int capacity)
{
    int count;

    if (parent_pid <= 0 || pids == NULL || capacity <= 0) {
        errno = EINVAL;
        return -1;
    }
    errno = 0;
    count = proc_listchildpids(parent_pid, pids,
                               capacity * (int)sizeof(int32_t));
    if (count < 0) {
        return -1;
    }
    if (count > capacity) {
        count /= (int)sizeof(int32_t);
    }
    if (count > capacity) {
        count = capacity;
    }
    return count;
}

static int ferun_mw_cargo_lock_name(const char *path)
{
    const char *name;

    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    name = strrchr(path, '/');
    name = (name == NULL) ? path : name + 1;
    return strcmp(name, ".cargo-lock") == 0 ||
           strcmp(name, ".cargo-build-lock") == 0 ||
           strcmp(name, ".cargo-artifact-lock") == 0;
}

/*
 * Collect the distinct open Cargo lock paths for one live child.
 *
 * Only the three Cargo lock basenames are written to out; every other open
 * vnode is ignored. The output layout is capacity strings of `stride` bytes.
 *
 * A file descriptor closed during the scan (EBADF/ENOENT/EINVAL) is normal
 * process churn and is skipped. Any other error, including EPERM/EACCES, is
 * returned immediately because a partial list would misrepresent the child's
 * open locks. A process that exited during the scan returns -1 with errno
 * ESRCH or ENOENT.
 */
int ferun_mw_open_cargo_locks(int32_t pid, char *out, int stride, int capacity)
{
    struct proc_fdinfo *fds;
    int fd_capacity;
    int fd_count;
    int lock_count;
    int i;

    if (pid <= 0 || out == NULL || stride < MAXPATHLEN || capacity < 0 ||
        capacity > 64) {
        errno = EINVAL;
        return -1;
    }

    fd_capacity = 64;
    for (;;) {
        int bytes;

        fds = malloc((size_t)fd_capacity * sizeof(*fds));
        if (fds == NULL) {
            errno = ENOMEM;
            return -1;
        }
        errno = 0;
        bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds,
                             fd_capacity * (int)sizeof(*fds));
        if (bytes <= 0) {
            int error = errno;

            free(fds);
            /*
             * proc_pidinfo reports failure as 0 plus errno. A live process
             * that has closed every descriptor also returns 0, but with errno
             * still zero. Do not turn a denied/error reply into an empty list.
             */
            if (bytes == 0 && error == 0) {
                return 0;
            }
            errno = (error == 0) ? EIO : error;
            return -1;
        }
        fd_count = bytes / (int)sizeof(*fds);
        if (fd_count < fd_capacity) {
            break;
        }
        free(fds);
        if (fd_capacity >= FERUN_MW_MAX_FD_CAPACITY) {
            errno = EOVERFLOW;
            return -1;
        }
        fd_capacity *= 2;
    }

    lock_count = 0;
    for (i = 0; i < fd_count; i++) {
        struct vnode_fdinfowithpath info;
        char path[MAXPATHLEN];
        size_t path_length;
        int written;
        int duplicate;
        int j;

        if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) {
            continue;
        }
        memset(&info, 0, sizeof(info));
        errno = 0;
        written = proc_pidfdinfo(pid, fds[i].proc_fd,
                                 PROC_PIDFDVNODEPATHINFO, &info,
                                 (int)sizeof(info));
        if (written <= 0) {
            int error = (errno == 0) ? EIO : errno;

            if (error == EBADF || error == ENOENT || error == EINVAL) {
                /* fd closed/replaced while the snapshot was in flight */
                continue;
            }
            free(fds);
            errno = error;
            return -1;
        }
        if (written < (int)sizeof(info)) {
            free(fds);
            errno = EIO;
            return -1;
        }
        path_length = strnlen(info.pvip.vip_path, sizeof(path));
        if (path_length >= sizeof(path)) {
            continue;
        }
        memcpy(path, info.pvip.vip_path, path_length);
        path[path_length] = '\0';
        if (!ferun_mw_cargo_lock_name(path)) {
            continue;
        }
        duplicate = 0;
        for (j = 0; j < lock_count; j++) {
            if (strcmp(out + (size_t)j * (size_t)stride, path) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate) {
            continue;
        }
        if (lock_count >= capacity) {
            free(fds);
            errno = EOVERFLOW;
            return -1;
        }
        strlcpy(out + (size_t)lock_count * (size_t)stride, path,
                (size_t)stride);
        lock_count++;
    }

    free(fds);
    return lock_count;
}

/*
 * Parse exactly argv[1] from a KERN_PROCARGS2 reply and classify the child.
 *
 * Ferun's launchd job spawns `ferun gc ...` and `ferun dedupe ...` directly, so
 * only the actual command argument is authoritative. Scanning later arguments
 * (or environment strings) can misclassify paths and leaks unrelated data into
 * parsing. Only replies whose size was confirmed by the reader reach here.
 */
static int ferun_mw_parse_phase(const char *buffer, size_t size)
{
    int32_t argc;
    size_t offset;
    size_t remaining;
    size_t length;
    const char *argument;

    if (buffer == NULL || size < sizeof(argc)) {
        return FERUN_MW_PHASE_UNKNOWN;
    }
    memcpy(&argc, buffer, sizeof(argc));
    if (argc < 2) {
        return FERUN_MW_PHASE_UNKNOWN;
    }

    /* 4-byte argc, executable path, then NUL padding before argv. */
    offset = sizeof(argc);
    while (offset < size && buffer[offset] != '\0') {
        offset++;
    }
    if (offset >= size) {
        return FERUN_MW_PHASE_UNKNOWN;
    }
    while (offset < size && buffer[offset] == '\0') {
        offset++;
    }

    /* argv[0] */
    remaining = size - offset;
    length = strnlen(buffer + offset, remaining);
    if (length == remaining) {
        return FERUN_MW_PHASE_UNKNOWN;
    }
    offset += length + 1;
    if (offset >= size) {
        return FERUN_MW_PHASE_UNKNOWN;
    }

    /* argv[1] only */
    argument = buffer + offset;
    remaining = size - offset;
    length = strnlen(argument, remaining);
    if (length == remaining) {
        return FERUN_MW_PHASE_UNKNOWN;
    }
    if (strcmp(argument, "gc") == 0) {
        return FERUN_MW_PHASE_GC;
    }
    if (strcmp(argument, "dedupe") == 0) {
        return FERUN_MW_PHASE_DEDUPE;
    }
    return FERUN_MW_PHASE_UNKNOWN;
}

/*
 * Query the system KERN_ARGMAX for the initial KERN_PROCARGS2 capacity.
 */
static int ferun_mw_argmax(size_t *value)
{
    int mib[2];
    int argmax;
    size_t size;

    if (value == NULL) {
        errno = EINVAL;
        return -1;
    }
    mib[0] = CTL_KERN;
    mib[1] = KERN_ARGMAX;
    argmax = 0;
    size = sizeof(argmax);
    errno = 0;
    if (sysctl(mib, 2, &argmax, &size, NULL, 0) != 0) {
        return -1;
    }
    if (size != sizeof(argmax) || argmax <= 0) {
        errno = EIO;
        return -1;
    }
    if ((uint64_t)argmax > (uint64_t)FERUN_MW_MAX_ARGS_BYTES) {
        errno = EOVERFLOW;
        return -1;
    }
    *value = (size_t)argmax;
    return 0;
}

/*
 * Read the bounded KERN_PROCARGS2 reply for one pid.
 *
 * macOS can return success with a full buffer after dropping the start of the
 * reply. Confirm a full reply with a size-only query, or retry within bounds.
 * The caller wipes the raw reply after parsing argv.
 */
static int ferun_mw_read_args(int32_t pid, char **out_buffer, size_t *out_size)
{
    int mib[3];
    size_t argmax;
    size_t capacity;
    int have_argmax;

    if (pid <= 0 || out_buffer == NULL || out_size == NULL) {
        errno = EINVAL;
        return -1;
    }
    mib[0] = CTL_KERN;
    mib[1] = KERN_PROCARGS2;
    mib[2] = (int)pid;

    argmax = 0;
    have_argmax = ferun_mw_argmax(&argmax) == 0 && argmax > 0;
    capacity = have_argmax ? argmax : FERUN_MW_MIN_ARGS_BYTES;

    for (;;) {
        char *buffer;
        size_t size;
        int result;

        buffer = malloc(capacity);
        if (buffer == NULL) {
            errno = ENOMEM;
            return -1;
        }
        size = capacity;
        errno = 0;
        result = sysctl(mib, 3, buffer, &size, NULL, 0);
        if (result == 0) {
            size_t required = 0;

            /*
             * Counting argv tokens alone cannot detect truncation: the
             * remaining environment strings can look like argv.
             */
            if (size < capacity ||
                (have_argmax && size == capacity &&
                 sysctl(mib, 3, NULL, &required, NULL, 0) == 0 &&
                 required == size)) {
                *out_buffer = buffer;
                *out_size = size;
                return 0;
            }
            memset_s(buffer, capacity, 0, capacity);
        } else {
            int error = (errno == 0) ? EIO : errno;

            if (have_argmax && capacity > argmax &&
                (error == EINVAL || error == ENOMEM)) {
                /* The larger request did not resolve the full reply. */
                error = EOVERFLOW;
            }
            if (error != ENOMEM || have_argmax) {
                free(buffer);
                errno = error;
                return -1;
            }
        }
        free(buffer);
        /* XNU reserves a leading int for argc before applying ARG_MAX. */
        if (have_argmax && capacity == argmax &&
            capacity <= FERUN_MW_MAX_ARGS_BYTES - sizeof(int)) {
            capacity += sizeof(int);
            continue;
        }
        if (have_argmax || capacity >= FERUN_MW_MAX_ARGS_BYTES) {
            errno = EOVERFLOW;
            return -1;
        }
        capacity *= 2;
        if (capacity > FERUN_MW_MAX_ARGS_BYTES) {
            capacity = FERUN_MW_MAX_ARGS_BYTES;
        }
    }
}

/*
 * Return FERUN_MW_PHASE_{UNKNOWN,GC,DEDUPE} for one child, or -1 with errno.
 *
 * The caller caches this result only while the exact process instance stays
 * live; argv cannot change for a live process.
 */
int ferun_mw_phase(int32_t pid)
{
    char *buffer;
    size_t size;
    int phase;

    if (pid <= 0) {
        errno = EINVAL;
        return -1;
    }
    buffer = NULL;
    size = 0;
    if (ferun_mw_read_args(pid, &buffer, &size) != 0) {
        return -1;
    }
    phase = ferun_mw_parse_phase(buffer, size);
    /* Do not leave environment strings in process memory. */
    if (size > 0) {
        memset_s(buffer, size, 0, size);
    }
    free(buffer);
    return phase;
}
