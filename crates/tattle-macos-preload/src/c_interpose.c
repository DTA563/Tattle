#if defined(__APPLE__) && defined(__MACH__)

#include <fcntl.h>
#include <netdb.h>
#include <spawn.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* Rust hook entry points implemented in src/lib.rs. */
extern void tattle_mark_ready(void);
extern int tattle_hook_open(const char *path, int oflag, mode_t mode);
extern int tattle_hook_openat(int fd, const char *path, int oflag, mode_t mode);
extern int tattle_hook_unlink(const char *path);
extern int tattle_hook_connect(int socket, const struct sockaddr *address, socklen_t address_len);
extern int tattle_hook_getaddrinfo(
    const char *hostname,
    const char *servname,
    const struct addrinfo *hints,
    struct addrinfo **res
);
extern char *tattle_hook_getenv(const char *name);
extern int tattle_hook_posix_spawn(
    pid_t *pid,
    const char *path,
    const posix_spawn_file_actions_t *file_actions,
    const posix_spawnattr_t *attrp,
    char *const argv[],
    char *const envp[]
);
extern int tattle_hook_posix_spawnp(
    pid_t *pid,
    const char *file,
    const posix_spawn_file_actions_t *file_actions,
    const posix_spawnattr_t *attrp,
    char *const argv[],
    char *const envp[]
);
extern int tattle_hook_execve(const char *path, char *const argv[], char *const envp[]);

/*
 * Apple Silicon (aarch64-apple-darwin) variadic ABI wrappers.
 *
 * On ARM64 macOS, variadic arguments are passed on the stack, so Rust cannot
 * safely intercept `open` or `openat` directly as non-variadic `extern "C"`.
 * Extract `mode_t` (promoted to `int`) via `va_arg` only when `O_CREAT` is set.
 */
static int tattle_c_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if ((oflag & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return tattle_hook_open(path, oflag, mode);
}

static int tattle_c_openat(int fd, const char *path, int oflag, ...) {
    mode_t mode = 0;
    if ((oflag & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return tattle_hook_openat(fd, path, oflag, mode);
}

/*
 * Trampolines calling the real libc symbols.
 * Inside an image defining __DATA,__interpose, direct calls resolve to the
 * underlying libc implementations without needing dlsym().
 */
int tattle_real_open(const char *path, int oflag, mode_t mode) {
    if ((oflag & O_CREAT) != 0) {
        return open(path, oflag, mode);
    }
    return open(path, oflag);
}

int tattle_real_openat(int fd, const char *path, int oflag, mode_t mode) {
    if ((oflag & O_CREAT) != 0) {
        return openat(fd, path, oflag, mode);
    }
    return openat(fd, path, oflag);
}

int tattle_real_unlink(const char *path) {
    return unlink(path);
}

int tattle_real_connect(int socket, const struct sockaddr *address, socklen_t address_len) {
    return connect(socket, address, address_len);
}

int tattle_real_getaddrinfo(
    const char *hostname,
    const char *servname,
    const struct addrinfo *hints,
    struct addrinfo **res
) {
    return getaddrinfo(hostname, servname, hints, res);
}

char *tattle_real_getenv(const char *name) {
    return getenv(name);
}

int tattle_real_posix_spawn(
    pid_t *pid,
    const char *path,
    const posix_spawn_file_actions_t *file_actions,
    const posix_spawnattr_t *attrp,
    char *const argv[],
    char *const envp[]
) {
    return posix_spawn(pid, path, file_actions, attrp, argv, envp);
}

int tattle_real_posix_spawnp(
    pid_t *pid,
    const char *file,
    const posix_spawn_file_actions_t *file_actions,
    const posix_spawnattr_t *attrp,
    char *const argv[],
    char *const envp[]
) {
    return posix_spawnp(pid, file, file_actions, attrp, argv, envp);
}

int tattle_real_execve(const char *path, char *const argv[], char *const envp[]) {
    return execve(path, argv, envp);
}

/*
 * Standard Mach-O __DATA,__interpose table matching Apple's DYLD_INTERPOSE macro.
 * Kept non-const so dyld can apply rebase/bind fixups cleanly.
 */
#define TATTLE_INTERPOSE(repl, orig)                                               \
    __attribute__((used)) static struct {                                          \
        const void *replacement;                                                   \
        const void *replacee;                                                      \
    } tattle_interpose_##orig __attribute__((section("__DATA,__interpose"))) = {   \
        (const void *)(unsigned long)&(repl),                                      \
        (const void *)(unsigned long)&(orig)                                       \
    }

TATTLE_INTERPOSE(tattle_c_open, open);
TATTLE_INTERPOSE(tattle_c_openat, openat);
TATTLE_INTERPOSE(tattle_hook_unlink, unlink);
TATTLE_INTERPOSE(tattle_hook_connect, connect);
TATTLE_INTERPOSE(tattle_hook_getaddrinfo, getaddrinfo);
TATTLE_INTERPOSE(tattle_hook_getenv, getenv);
TATTLE_INTERPOSE(tattle_hook_posix_spawn, posix_spawn);
TATTLE_INTERPOSE(tattle_hook_posix_spawnp, posix_spawnp);
TATTLE_INTERPOSE(tattle_hook_execve, execve);

/*
 * Mark the preload library ready only after dyld finishes initializing
 * libSystem (libmalloc, libpthread, TLS). Earlier calls (e.g. libmalloc_init
 * invoking getenv("Malloc*")) pass straight through without TLS or allocation.
 */
__attribute__((constructor))
static void tattle_ctor(void) {
    tattle_mark_ready();
}

#endif /* defined(__APPLE__) && defined(__MACH__) */
