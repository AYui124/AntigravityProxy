#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

/* The Linux uapi capability helper is limited to one table in a private netns. */
#define HOST_NETNS "/opt/antigravity-proxy/namespace-authority/host-net"
#define MAX_PINS 64
#define MAX_MANAGEMENT 160
#define TABLE "antigravity_proxy"
#define NFT "/usr/sbin/nft"

static const char *const management_networks[] = {
    /* Generated from the same TUN-safe subnets as the sing-box compiler. */
#include "managed-egress-networks.h"
};

_Static_assert(sizeof(management_networks) / sizeof(*management_networks) <= MAX_MANAGEMENT,
               "management network limit exceeded");

static int open_network_namespace(const char *path, int flags, struct stat *identity)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | flags);
    if (fd < 0)
        return -1;

    struct statfs fs;
    if (fstat(fd, identity) == 0 && S_ISREG(identity->st_mode)
            && fstatfs(fd, &fs) == 0 && fs.f_type == NSFS_MAGIC
            && ioctl(fd, NS_GET_NSTYPE, 0) == CLONE_NEWNET)
        return fd;

    close(fd);
    return -1;
}

static int private_network_namespace(void)
{
    struct stat active, host;
    int current = open_network_namespace("/proc/self/ns/net", 0, &active);
    if (current < 0)
        return 0;

    /* Only the launcher can place the bind mount at this image-owned path. */
    int reference = open_network_namespace(HOST_NETNS, O_NOFOLLOW, &host);
    int distinct = reference >= 0
        && (active.st_dev != host.st_dev || active.st_ino != host.st_ino);
    if (reference >= 0)
        close(reference);
    close(current);
    return distinct;
}

static int nft_capability(void)
{
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {0};
    const unsigned int net_admin = 1U << CAP_NET_ADMIN;

    caps[0].permitted = net_admin;
    caps[0].effective = net_admin;
    caps[0].inheritable = net_admin;

    return syscall(SYS_capset, &header, caps) == 0
        && prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN, 0, 0) == 0;
}

static const char *approved_management_network(const char *input)
{
    for (size_t i = 0; i < sizeof(management_networks) / sizeof(*management_networks); ++i)
        if (strcmp(input, management_networks[i]) == 0)
            return management_networks[i];
    return NULL;
}

static int write_rules(FILE *rules, unsigned long port, int pin_count, char **pins,
                       int network_count, char **networks)
{
    /* Only TUN traffic may reach port 53. This must precede direct exceptions. */
    if (fprintf(rules,
        "create table inet " TABLE "\n"
        "add chain inet " TABLE " output { type filter hook output priority 10; policy drop; }\n"
        "add rule inet " TABLE " output oifname \"agp-tun\" accept\n"
        "add rule inet " TABLE " output meta l4proto { tcp, udp } th dport 53 drop\n"
        "add rule inet " TABLE " output ip daddr 127.0.0.11 drop\n") < 0)
        return 0;

    for (int i = 0; i < pin_count; ++i) {
        unsigned char address[sizeof(struct in6_addr)];
        char text[INET6_ADDRSTRLEN];
        int family = inet_pton(AF_INET, pins[i], address) == 1 ? AF_INET : AF_INET6;
        if (inet_pton(family, pins[i], address) != 1
                || !inet_ntop(family, address, text, sizeof(text)))
            return 0;
        if (fprintf(rules, "add rule inet " TABLE " output %s daddr %s tcp dport %lu accept\n",
                    family == AF_INET ? "ip" : "ip6", text, port) < 0)
            return 0;
    }

    for (int i = 0; i < network_count; ++i) {
        const char *network = approved_management_network(networks[i]);
        if (!network || fprintf(rules, "add rule inet " TABLE " output %s daddr %s accept\n",
                                strchr(network, ':') ? "ip6" : "ip", network) < 0)
            return 0;
    }

    /* Replies to inbound management connections still leave the container. */
    return fputs(
        "add rule inet " TABLE " output ct direction reply ct state established accept\n"
        "add rule inet " TABLE " output oifname \"lo\" accept\n"
        "add rule inet " TABLE " output ip6 hoplimit 255 ip6 daddr fe80::/10 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n"
        "add rule inet " TABLE " output ip6 hoplimit 255 ip6 daddr ff02::/16 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n",
        rules) >= 0;
}

int main(int argc, char **argv)
{
    char *const environment[] = {NULL};
    if (argc < 2 || !private_network_namespace())
        return EXIT_FAILURE;
    if (argc == 2 && strcmp(argv[1], "verify-namespace") == 0)
        return EXIT_SUCCESS;
    if (!nft_capability())
        return EXIT_FAILURE;

    if (argc == 2 && strcmp(argv[1], "inspect") == 0) {
        char *const command[] = {NFT, "-j", "list", "tables", NULL};
        execve(NFT, command, environment);
        return EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "remove") == 0) {
        char *const command[] = {NFT, "delete", "table", "inet", TABLE, NULL};
        execve(NFT, command, environment);
        return EXIT_FAILURE;
    }
    if (argc < 6 || argc > MAX_PINS + MAX_MANAGEMENT + 4 || strcmp(argv[1], "install") != 0)
        return EXIT_FAILURE;

    int divider = 3;
    while (divider < argc && strcmp(argv[divider], "--management") != 0)
        ++divider;
    int pin_count = divider - 3;
    int network_count = argc - divider - 1;
    if (pin_count < 1 || pin_count > MAX_PINS || network_count < 1
            || network_count > MAX_MANAGEMENT)
        return EXIT_FAILURE;

    errno = 0;
    char *end;
    unsigned long port = strtoul(argv[2], &end, 10);
    if (errno || *end || strspn(argv[2], "0123456789") != strlen(argv[2])
            || port < 1 || port > 65535)
        return EXIT_FAILURE;

    int fd = memfd_create("managed-egress", MFD_CLOEXEC);
    FILE *rules = fd < 0 ? NULL : fdopen(fd, "w");
    if (!rules || !write_rules(rules, port, pin_count, argv + 3,
                               network_count, argv + divider + 1)
            || fflush(rules) || lseek(fd, 0, SEEK_SET) < 0 || dup2(fd, STDIN_FILENO) < 0)
        return EXIT_FAILURE;

    char *const command[] = {NFT, "-f", "-", NULL};
    execve(NFT, command, environment);
    return EXIT_FAILURE;
}
