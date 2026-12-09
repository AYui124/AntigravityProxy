/* Run the production parser and nft writer without file capabilities or nft. */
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

struct __user_cap_header_struct { unsigned int version; int pid; };
struct __user_cap_data_struct { unsigned int permitted, effective, inheritable; };
struct stat { unsigned long st_ino; };
static FILE *test_rules;

static int stat(const char *path, struct stat *value)
{
    value->st_ino = 1;
    return strcmp(path, "/proc/self/ns/net");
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
    if (strcmp(path, "/usr/sbin/nft") || environment[0] || !command[1]
            || strcmp(command[1], "-f") || !command[2] || strcmp(command[2], "-")
            || command[3])
        return -1;
    for (int byte; (byte = fgetc(test_rules)) != EOF; )
        if (putchar(byte) == EOF)
            exit(EXIT_FAILURE);
    exit(ferror(test_rules) ? EXIT_FAILURE : EXIT_SUCCESS);
}
