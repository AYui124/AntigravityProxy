#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The Linux uapi capability helper is limited to one table in a private netns. */
#define INITIAL_NETNS_INODE 0xf0000000UL
#define MAX_PINS 64
#define TABLE "antigravity_proxy"
#define NFT "/usr/sbin/nft"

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

static int write_rules(FILE *rules, unsigned long port, int count, char **pins)
{
    if (fprintf(rules,
        "create table inet " TABLE "\n"
        "add chain inet " TABLE " output { type filter hook output priority 10; policy drop; }\n"
        "add rule inet " TABLE " output oifname \"agp-tun\" accept\n") < 0)
        return 0;

    for (int i = 0; i < count; ++i) {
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

    /* DNS can't use a loopback resolver or an already-open direct socket.
       Replies to inbound management connections still leave the container. */
    return fputs(
        "add rule inet " TABLE " output meta l4proto { tcp, udp } th dport 53 drop\n"
        "add rule inet " TABLE " output ip daddr 127.0.0.11 drop\n"
        "add rule inet " TABLE " output ct direction reply ct state established accept\n"
        "add rule inet " TABLE " output oifname \"lo\" accept\n"
        "add rule inet " TABLE " output ip6 hoplimit 255 ip6 daddr fe80::/10 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n"
        "add rule inet " TABLE " output ip6 hoplimit 255 ip6 daddr ff02::/16 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n",
        rules) >= 0;
}

int main(int argc, char **argv)
{
    struct stat netns;
    char *const environment[] = {NULL};
    if (argc < 2 || stat("/proc/self/ns/net", &netns) != 0
            || netns.st_ino == INITIAL_NETNS_INODE || !nft_capability())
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
    if (argc < 4 || argc > MAX_PINS + 3 || strcmp(argv[1], "install") != 0)
        return EXIT_FAILURE;

    errno = 0;
    char *end;
    unsigned long port = strtoul(argv[2], &end, 10);
    if (errno || *end || port < 1 || port > 65535)
        return EXIT_FAILURE;

    int fd = memfd_create("managed-egress", MFD_CLOEXEC);
    FILE *rules = fd < 0 ? NULL : fdopen(fd, "w");
    if (!rules || !write_rules(rules, port, argc - 3, argv + 3)
            || fflush(rules) || lseek(fd, 0, SEEK_SET) < 0 || dup2(fd, STDIN_FILENO) < 0)
        return EXIT_FAILURE;

    char *const command[] = {NFT, "-f", "-", NULL};
    execve(NFT, command, environment);
    return EXIT_FAILURE;
}
