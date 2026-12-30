#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void mark_path(const char *path) {
    if (path) {
        int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
        if (fd >= 0) close(fd);
    }
}

static void mark_entered(const char *name) {
    mark_path(getenv(name));
}

static void gate_terminal(const char *path) {
    const char *release = getenv("SECRETSD_TEST_STAT_RELEASE");
    const char *enable = getenv("SECRETSD_TEST_STAT_ENABLE");
    if (!release || !enable || !path || access(enable, F_OK)) return;
    const char *once = getenv("SECRETSD_TEST_STAT_ONCE_PATH");
    const char *observed = getenv("SECRETSD_TEST_STAT_MISSING");
    const char *resample = getenv("SECRETSD_TEST_STAT_RESAMPLE");
    if (once && observed && resample && !strcmp(path, once) && !access(observed, F_OK)) {
        while (access(resample, F_OK)) usleep(2000);
        return;
    }
    const char *after = getenv("SECRETSD_TEST_STAT_AFTER");
    if (after && access(after, F_OK)) return;
    const char *name = strrchr(path, '/');
    const char prefix[] = "/blocked-tty-fixture";
    const char *exact = getenv("SECRETSD_TEST_STAT_PATH");
    if (exact && !strcmp(path, exact)) {
        mark_entered("SECRETSD_TEST_STAT_ENTERED");
        while (access(release, F_OK)) usleep(2000);
        return;
    }
    if (!name || strncmp(name, prefix, sizeof(prefix) - 1)) return;
    const char *suffix = name + sizeof(prefix) - 1;
    const char *entered = getenv("SECRETSD_TEST_STAT_ENTERED");
    char marker[4096], unblock[4096];
    if (!entered ||
        snprintf(marker, sizeof(marker), "%s%s", entered, suffix) >= (int)sizeof(marker) ||
        snprintf(unblock, sizeof(unblock), "%s%s", release, suffix) >= (int)sizeof(unblock)) return;
    mark_entered("SECRETSD_TEST_STAT_ENTERED");
    if (getenv("SECRETSD_TEST_STAT_RECORD_WORKERS")) {
        char worker[4096];
        int size = snprintf(worker, sizeof(worker), "%s-worker-%ld", marker, (long)gettid());
        if (size >= 0 && size < (int)sizeof(worker)) mark_path(worker);
    }
    mark_path(marker);
    while (access(release, F_OK) && access(unblock, F_OK)) usleep(2000);
}

static void record_terminal_sample(const char *path) {
    const char *watch = getenv("SECRETSD_TEST_STAT_SAMPLE_PATH");
    const char *samples = getenv("SECRETSD_TEST_STAT_SAMPLES");
    const char *enable = getenv("SECRETSD_TEST_STAT_ENABLE");
    if (!watch || !samples || !enable || !path || strcmp(watch, path) || access(enable, F_OK)) return;
    int fd = open(samples, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) {
        write(fd, ".", 1);
        close(fd);
    }
}

static void note_missing_terminal(const char *path) {
    const char *watched = getenv("SECRETSD_TEST_STAT_MISSING_PATH");
    if (watched && path && !strcmp(path, watched)) mark_entered("SECRETSD_TEST_STAT_MISSING");
}

static int record_missing_terminal(const char *path, int result) {
    int saved = errno;
    if (result < 0 && saved == ENOENT) note_missing_terminal(path);
    errno = saved;
    return result;
}

// The daemon pins a terminal with an O_PATH open of the path a request
// submitted, then reads the pin with statx(fd, "", AT_EMPTY_PATH). The gates
// above match that read by the submitted path. A thread that opens pins
// resolves requests, and its own reads of a fresh pin are never gated.
#define PIN_SLOTS 65536
static char *pin_paths[PIN_SLOTS];
static _Thread_local int opens_pins;

static void remember_pin(int fd, const char *path, int flags) {
    if (fd < 0 || fd >= PIN_SLOTS || !path || !(flags & O_PATH)) return;
    opens_pins = 1;
    free(__atomic_exchange_n(&pin_paths[fd], strdup(path), __ATOMIC_ACQ_REL));
}

static void forget_pin(int fd) {
    if (fd >= 0 && fd < PIN_SLOTS) free(__atomic_exchange_n(&pin_paths[fd], NULL, __ATOMIC_ACQ_REL));
}

static const char *pinned_path(int fd, const char *path, int flags) {
    if (!path || *path || !(flags & AT_EMPTY_PATH)) return NULL;
    if (opens_pins || fd < 0 || fd >= PIN_SLOTS) return NULL;
    return __atomic_load_n(&pin_paths[fd], __ATOMIC_ACQUIRE);
}

int statx(int dirfd, const char *path, int flags, unsigned mask, struct statx *buffer) {
    int (*real_statx)(int, const char *, int, unsigned, struct statx *) =
        dlsym(RTLD_NEXT, "statx");
    const char *pinned = pinned_path(dirfd, path, flags);
    const char *subject = pinned ? pinned : path;
    gate_terminal(subject);
    record_terminal_sample(subject);
    int result = real_statx(dirfd, path, flags, mask, buffer);
    int saved = errno;
    // devpts unlinks a closed terminal's node: a pin's "missing" is nlink 0.
    if (pinned && result == 0 && buffer->stx_nlink == 0) note_missing_terminal(pinned);
    errno = saved;
    return record_missing_terminal(subject, result);
}

int stat64(const char *path, struct stat64 *buffer) {
    int (*real_stat)(const char *, struct stat64 *) = dlsym(RTLD_NEXT, "stat64");
    gate_terminal(path);
    record_terminal_sample(path);
    return record_missing_terminal(path, real_stat(path, buffer));
}

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
    int fd = real_open(path, flags, mode);
    int saved = errno;
    remember_pin(fd, path, flags);
    errno = saved;
    return fd;
}

int close(int fd) {
    int (*real_close)(int) = dlsym(RTLD_NEXT, "close");
    forget_pin(fd);
    return real_close(fd);
}

static int watched_fdinfo(int fd, const char *pid_path) {
    FILE *pid_file = fopen(pid_path, "r");
    if (!pid_file) return 0;
    int target;
    int parsed = fscanf(pid_file, "%d", &target);
    fclose(pid_file);
    if (parsed != 1) return 0;

    char info[512];
    ssize_t length = pread(fd, info, sizeof(info) - 1, 0);
    if (length <= 0) return 0;
    info[length] = '\0';
    const char *field = strstr(info, "\nPid:");
    int pid;
    return field && sscanf(field + 5, "%d", &pid) == 1 && pid == target;
}

static _Thread_local int proc_request;
static _Thread_local unsigned proc_reads;

int open64(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open64");
    int fd = real_open(path, flags, mode);
    int saved = errno;
    remember_pin(fd, path, flags);
    const char *stat = getenv("SECRETSD_TEST_PROC_STAT_PATH");
    if (proc_request && stat && !strcmp(path, stat)) {
        mark_entered("SECRETSD_TEST_PROC_ENTERED");
        const char *release = getenv("SECRETSD_TEST_PROC_RELEASE");
        while (release && access(release, F_OK)) usleep(2000);
    }
    const char *watch = getenv("SECRETSD_TEST_FDINFO_PID");
    const char prefix[] = "/proc/self/fdinfo/";
    const char *read_number = getenv("SECRETSD_TEST_CLAIM_FDINFO_READ");
    if (fd >= 0 && watch && !strncmp(path, prefix, sizeof(prefix) - 1)
            && (!read_number || proc_request) && watched_fdinfo(fd, watch)
            && (!read_number || ++proc_reads == strtoul(read_number, NULL, 10))) {
        mark_entered("SECRETSD_TEST_FDINFO_ENTERED");
        const char *release = getenv("SECRETSD_TEST_FDINFO_RELEASE");
        if (release) {
            while (access(release, F_OK)) usleep(2000);
            errno = saved;
            return fd;
        }
        close(fd);
        const char *replacement = getenv("SECRETSD_TEST_FDINFO_REPLACEMENT");
        if (replacement) return real_open(replacement, O_RDONLY | O_CLOEXEC);
        errno = EIO;
        return -1;
    }
    errno = saved;
    return fd;
}

static void gate_io(const char *enabled, const char *entered, const char *release);
static int named_client(int fd, const char *variable);
static int watched_client(int fd);

int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags) {
    const char *trigger = getenv("SECRETSD_TEST_FAIL_ACCEPT");
    if (trigger && !access(trigger, F_OK)) {
        mark_entered("SECRETSD_TEST_ACCEPT_ENTERED");
        errno = EMFILE;
        return -1;
    }
    int (*real_accept)(int, struct sockaddr *, socklen_t *, int) =
        dlsym(RTLD_NEXT, "accept4");
    int client = real_accept(fd, addr, len, flags);
    if (client >= 0 && watched_client(client)) {
        gate_io("SECRETSD_TEST_ADMISSION_ENABLE", "SECRETSD_TEST_WATCHED_ACCEPTED",
                "SECRETSD_TEST_WATCHED_ACCEPT_RELEASE");
    }
    if (client >= 0 && named_client(client, "SECRETSD_TEST_CONTROL_CLIENT")) {
        gate_io("SECRETSD_TEST_ADMISSION_ENABLE", "SECRETSD_TEST_CONTROL_ACCEPTED",
                "SECRETSD_TEST_CONTROL_RELEASE");
    }
    return client;
}

static void gate_io(const char *enabled, const char *entered, const char *release) {
    const char *enable_path = getenv(enabled);
    const char *release_path = getenv(release);
    if (!enable_path || !release_path || access(enable_path, F_OK)) return;
    mark_entered(entered);
    while (access(release_path, F_OK)) usleep(2000);
}

static int named_client(int fd, const char *variable) {
    const char *path = getenv(variable);
    if (!path) return 0;
    struct sockaddr_un peer = {0};
    socklen_t size = sizeof(peer);
    return !getpeername(fd, (struct sockaddr *)&peer, &size)
        && peer.sun_family == AF_UNIX && !strcmp(peer.sun_path, path);
}

static int watched_client(int fd) {
    return named_client(fd, "SECRETSD_TEST_ADMISSION_CLIENT");
}

ssize_t recv(int fd, void *bytes, size_t length, int flags) {
    ssize_t (*real_recv)(int, void *, size_t, int) = dlsym(RTLD_NEXT, "recv");
    if (flags & MSG_PEEK) return real_recv(fd, bytes, length, flags);
    const int watched = watched_client(fd);
    if (watched) {
        gate_io("SECRETSD_TEST_ADMISSION_ENABLE", "SECRETSD_TEST_ADMISSION_ENTERED",
                "SECRETSD_TEST_ADMISSION_RELEASE");
    }
    ssize_t result = real_recv(fd, bytes, length, flags);
    int saved = errno;
    if (result > 0 && (getenv("SECRETSD_TEST_PROC_STAT_PATH") || getenv("SECRETSD_TEST_CLAIM_FDINFO_READ"))) {
        proc_request = memmem(bytes, result, "REGISTER\t", 9) != NULL
                    || memmem(bytes, result, "UNREGISTER\t", 11) != NULL
                    || memmem(bytes, result, "AUTHORIZE\t", 10) != NULL;
        proc_reads = 0;
    }
    if (watched && result > 0) {
        if (memchr(bytes, '\n', (size_t)result)) {
            gate_io("SECRETSD_TEST_ADMISSION_ENABLE", "SECRETSD_TEST_FRAME_ENTERED",
                    "SECRETSD_TEST_FRAME_RELEASE");
        } else {
            gate_io("SECRETSD_TEST_ADMISSION_ENABLE", "SECRETSD_TEST_FRAGMENT_ENTERED",
                    "SECRETSD_TEST_FRAGMENT_RELEASE");
        }
    }
    if (result > 0 && named_client(fd, "SECRETSD_TEST_REPLACEMENT_CLIENT")) {
        if (memchr(bytes, '\n', (size_t)result))
            mark_entered("SECRETSD_TEST_REPLACEMENT_FRAME");
        else
            mark_entered("SECRETSD_TEST_REPLACEMENT_FRAGMENT");
    }
    errno = saved;
    return result;
}

ssize_t write(int fd, const void *bytes, size_t length) {
    ssize_t (*real_write)(int, const void *, size_t) = dlsym(RTLD_NEXT, "write");
    const char grant[] = "grant inserted";
    if (fd == STDERR_FILENO && memmem(bytes, length, grant, sizeof(grant) - 1)) {
        gate_io("SECRETSD_TEST_AUDIT_ENABLE", "SECRETSD_TEST_AUDIT_ENTERED",
                "SECRETSD_TEST_AUDIT_RELEASE");
    }
    return real_write(fd, bytes, length);
}

ssize_t sendmsg(int fd, const struct msghdr *message, int flags) {
    ssize_t (*real_sendmsg)(int, const struct msghdr *, int) = dlsym(RTLD_NEXT, "sendmsg");
    char header[] = "OK\tlen=";
    ssize_t sent = real_sendmsg(fd, message, flags);
    if (sent > 0 && message->msg_iovlen == 2 &&
        message->msg_iov[0].iov_len >= sizeof(header) - 1 &&
        !memcmp(message->msg_iov[0].iov_base, header, sizeof(header) - 1)) {
        gate_io("SECRETSD_TEST_REPLY_ENABLE", "SECRETSD_TEST_REPLY_ENTERED",
                "SECRETSD_TEST_REPLY_RELEASE");
    }
    return sent;
}

static void gate_spawn(pid_t pid) {
    const char *marker = getenv("SECRETSD_TEST_SPAWN_ENTERED");
    const char *enable = getenv("SECRETSD_TEST_SPAWN_ENABLE");
    const char *release = getenv("SECRETSD_TEST_SPAWN_RELEASE");
    if (pid <= 0 || !marker || !enable || !release || access(enable, F_OK)) return;
    char temp[4096];
    if (snprintf(temp, sizeof(temp), "%s.tmp", marker) >= (int)sizeof(temp)) return;
    int fd = open(temp, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) return;
    dprintf(fd, "%d\n", pid);
    close(fd);
    if (rename(temp, marker)) return;
    while (access(release, F_OK)) usleep(2000);
}

int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                const posix_spawnattr_t *attrs, char *const argv[], char *const envp[]) {
    int (*real_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                      const posix_spawnattr_t *, char *const [], char *const []) =
        dlsym(RTLD_NEXT, "posix_spawn");
    int result = real_spawn(pid, path, actions, attrs, argv, envp);
    const char *command = getenv("SECRETSD_TEST_SPAWN_COMMAND");
    if (!result && command && !strcmp(path, command)) gate_spawn(*pid);
    return result;
}

int posix_spawnp(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                 const posix_spawnattr_t *attrs, char *const argv[], char *const envp[]) {
    int (*real_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                      const posix_spawnattr_t *, char *const [], char *const []) =
        dlsym(RTLD_NEXT, "posix_spawnp");
    int result = real_spawn(pid, path, actions, attrs, argv, envp);
    const char *command = getenv("SECRETSD_TEST_SPAWN_COMMAND");
    if (!result && command && !strcmp(path, command)) gate_spawn(*pid);
    return result;
}

pid_t fork(void) {
    pid_t (*real_fork)(void) = dlsym(RTLD_NEXT, "fork");
    pid_t pid = real_fork();
    char exe[4096];
    ssize_t length;
    if (pid > 0 && (length = readlink("/proc/self/exe", exe, sizeof(exe) - 1)) > 0) {
        exe[length] = '\0';
        const char *name = strrchr(exe, '/');
        if (name && !strcmp(name, "/secrets")) gate_spawn(pid);
    }
    return pid;
}

// Holds the daemon's maintenance thread between two passes while the hold
// marker exists, so no request or terminal check reaches its deadline. The
// entered marker is written on every poll, so a test that removes it and holds
// again always sees a fresh one.
static void hold_maintenance(void) {
    const char *hold = getenv("SECRETSD_TEST_MAINTENANCE_HOLD");
    char name[16] = {0};
    if (!hold || access(hold, F_OK) || prctl(PR_GET_NAME, name) ||
        strcmp(name, "secretsd-maint")) return;
    const struct timespec tick = {0, 2000000};
    while (!access(hold, F_OK)) {
        mark_entered("SECRETSD_TEST_MAINTENANCE_HELD");
        syscall(SYS_nanosleep, &tick, NULL);
    }
}

int nanosleep(const struct timespec *request, struct timespec *remaining) {
    hold_maintenance();
    return (int)syscall(SYS_nanosleep, request, remaining);
}
