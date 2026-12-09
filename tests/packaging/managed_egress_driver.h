/* Run the production parser and nft writer without file capabilities or nft. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#define stat test_stat
#define statfs test_statfs
#define open test_open
#define close test_close
#define fstat test_fstat
#define fstatfs test_fstatfs
#define ioctl test_ioctl
#define fdopen test_fdopen
#define syscall test_syscall
#define prctl test_prctl
#define memfd_create test_memfd_create
#define lseek test_lseek
#define dup2 test_dup2
#define execve test_execve
#define _LINUX_CAPABILITY_VERSION_3 0u
#define CAP_NET_ADMIN 12u
#define SYS_capset 0
#define PR_CAP_AMBIENT 0
#define PR_CAP_AMBIENT_RAISE 0
#define MFD_CLOEXEC 0u
#define STDIN_FILENO 0
#undef O_RDONLY
#undef O_CLOEXEC
#undef O_NOFOLLOW
#undef O_NONBLOCK
#define O_RDONLY 0
#define O_CLOEXEC 1
#define O_NOFOLLOW 2
#define O_NONBLOCK 4
#define NSFS_MAGIC 0x6e736673
#define NS_GET_NSTYPE 0xb703
#define CLONE_NEWNET 0x40000000
#define CLONE_NEWNS 0x00020000
#define S_ISREG(mode) ((mode) == 1)

struct __user_cap_header_struct { unsigned int version; int pid; };
struct __user_cap_data_struct { unsigned int permitted, effective, inheritable; };
struct stat { unsigned long st_dev, st_ino; int st_mode; };
struct statfs { long f_type; };
static FILE *test_rules;

static inline int test_condition(const char *condition)
{
    const char *configured = getenv("AGP_TEST_NETNS_FAILURE");
    return configured && !strcmp(configured, condition);
}

static inline unsigned long test_number(const char *field, unsigned long fallback)
{
    const char *configured = getenv(field);
    return configured ? strtoul(configured, NULL, 10) : fallback;
}

static inline int open(const char *path, int flags)
{
    if (flags == (O_RDONLY | O_CLOEXEC | O_NONBLOCK)
            && !strcmp(path, "/proc/self/ns/net") && !test_condition("active-open"))
        return 4;
    if (flags == (O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)
            && !strcmp(path, "/opt/antigravity-proxy/namespace-authority/host-net")) {
        if (test_condition("host-missing") || test_condition("host-denied")
                || test_condition("host-symlink")) {
            errno = test_condition("host-missing") ? ENOENT
                  : test_condition("host-denied") ? EACCES : ELOOP;
            return -1;
        }
        return 5;
    }
    return -1;
}

static inline int fstat(int fd, struct stat *value)
{
    if (fd == 4 && test_condition("active-stat"))
        return -1;
    if (fd == 5 && test_condition("host-stat"))
        return -1;
    value->st_dev = fd == 4 ? test_number("AGP_TEST_ACTIVE_DEV", 1)
                           : test_number("AGP_TEST_HOST_DEV", 1);
    value->st_ino = fd == 4 ? test_number("AGP_TEST_ACTIVE_INO", 1)
                           : test_number("AGP_TEST_HOST_INO", 2);
    value->st_mode = fd != 5 || !test_condition("host-non-regular");
    return fd == 4 || fd == 5 ? 0 : -1;
}

static inline int fstatfs(int fd, struct statfs *value)
{
    if ((fd == 4 && test_condition("active-statfs"))
            || (fd == 5 && test_condition("host-statfs")))
        return -1;
    value->f_type = (fd == 4 && test_condition("active-non-nsfs"))
                 || (fd == 5 && test_condition("host-non-nsfs")) ? 0 : NSFS_MAGIC;
    return fd == 4 || fd == 5 ? 0 : -1;
}

static inline int ioctl(int fd, unsigned long request, ...)
{
    if (request != NS_GET_NSTYPE || (fd != 4 && fd != 5)
            || (fd == 4 && test_condition("active-ioctl"))
            || (fd == 5 && test_condition("host-ioctl")))
        return -1;
    if ((fd == 4 && test_condition("active-wrong-type"))
            || (fd == 5 && test_condition("host-wrong-type")))
        return CLONE_NEWNS;
    return CLONE_NEWNET;
}

static inline int close(int fd)
{
    return fd == 4 || fd == 5 ? 0 : -1;
}

static long syscall(int nr, ...)
{
    return nr;
}

static int prctl(int option, ...)
{
    return option;
}

static int memfd_create(const char *name, unsigned int flags)
{
#ifdef _WIN32
    char directory[MAX_PATH];
    char temporary[MAX_PATH];
    DWORD size = GetModuleFileNameA(NULL, directory, sizeof(directory));
    if (!size || size >= sizeof(directory))
        return -1;
    char *separator = strrchr(directory, '\\');
    if (!separator)
        return -1;
    *separator = '\0';
    if (!GetTempFileNameA(directory, "agp", 0, temporary))
        return -1;
    int fd = _open(temporary, _O_RDWR | _O_BINARY | _O_TEMPORARY);
    test_rules = fd < 0 ? NULL : _fdopen(fd, "w+b");
#else
    test_rules = tmpfile();
#endif
    return test_rules && !strcmp(name, "managed-egress") && !flags ? 3 : -1;
}

static FILE *fdopen(int fd, const char *mode)
{
    return fd == 3 && !strcmp(mode, "w") ? test_rules : NULL;
}

static long lseek(int fd, long offset, int whence)
{
    return fd == 3 ? fseek(test_rules, offset, whence) : -1;
}

static int dup2(int fd, int new_fd)
{
    return fd == 3 && new_fd == 0 ? 0 : -1;
}

static int execve(const char *path, char *const command[], char *const environment[])
{
    if (strcmp(path, "/usr/sbin/nft") || environment[0] || !command[1])
        return -1;
    if (!strcmp(command[1], "-j") && command[2] && !strcmp(command[2], "list")
            && command[3] && !strcmp(command[3], "tables") && !command[4]) {
        puts(test_condition("guard-present")
             ? "{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"antigravity_proxy\"}}]}"
             : "{\"nftables\":[]}");
        exit(EXIT_SUCCESS);
    }
    if (!strcmp(command[1], "delete") && command[2] && !strcmp(command[2], "table")
            && command[3] && !strcmp(command[3], "inet")
            && command[4] && !strcmp(command[4], "antigravity_proxy") && !command[5]) {
        puts("removed");
        exit(EXIT_SUCCESS);
    }
    if (strcmp(command[1], "-f") || !command[2] || strcmp(command[2], "-") || command[3])
        return -1;
    for (int byte; (byte = fgetc(test_rules)) != EOF; )
        if (putchar(byte) == EOF)
            exit(EXIT_FAILURE);
    exit(ferror(test_rules) ? EXIT_FAILURE : EXIT_SUCCESS);
}
