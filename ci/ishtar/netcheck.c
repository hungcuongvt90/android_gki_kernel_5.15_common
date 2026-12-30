#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *parameter = "/proc/sys/net/ipv4/conf/all/ishtar_tether_ttl";
static int native_kernel, serial, tc_active;
static void check(int value, const char *text) { if (!value) { fprintf(stderr, "FAIL %s: %s\n", text, strerror(errno)); exit(1); } }
static void command(const char *text) { check(system(text) == 0, text); }
static void write_file(const char *name, const char *value) {
    int fd = open(name, O_WRONLY); check(fd >= 0, name);
    check(write(fd, value, strlen(value)) == (ssize_t)strlen(value), name); close(fd);
}
static void policy(const char *text) {
    if (native_kernel) return;
    write_file(parameter, text); char value[384] = {0};
    int fd = open(parameter, O_RDONLY); check(fd >= 0, "policy read");
    check(read(fd, value, sizeof(value) - 1) > 0, "policy read data"); close(fd);
    value[strcspn(value, "\n")] = 0; check(!strcmp(value, text), "atomic policy readback");
}
static void mac(const char *name, unsigned char *address) {
    struct ifreq request = {0}; strncpy(request.ifr_name, name, IFNAMSIZ - 1);
    int fd = socket(AF_INET, SOCK_DGRAM, 0); check(fd >= 0, "MAC socket");
    check(ioctl(fd, SIOCGIFHWADDR, &request) == 0, "MAC ioctl");
    memcpy(address, request.ifr_hwaddr.sa_data, 6); close(fd);
}
struct netlink_request;
static struct rtattr *attr(struct netlink_request *, int, const void *, int);
static void netlink(struct netlink_request *);
static void neighbor(const char *address, const char *interface, const char *peer) {
    unsigned char bytes[6], ip[16]; mac(peer, bytes);
    int family = strchr(address, ':') ? AF_INET6 : AF_INET;
    check(inet_pton(family, address, ip) == 1, "neighbor address");
    struct { struct nlmsghdr header; struct ndmsg neighbor; char attrs[128]; } q = {
        .header = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)), .nlmsg_type = RTM_NEWNEIGH,
                   .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE},
        .neighbor = {.ndm_family = family, .ndm_ifindex = if_nametoindex(interface),
                     .ndm_state = NUD_PERMANENT, .ndm_type = RTN_UNICAST}};
    attr((void *)&q, NDA_DST, ip, family == AF_INET6 ? 16 : 4);
    attr((void *)&q, NDA_LLADDR, bytes, 6); netlink((void *)&q);
}
static unsigned short checksum(const void *data, int size) {
    const unsigned char *bytes = data; unsigned long sum = 0;
    for (int i = 0; i < size; i += 2) sum += bytes[i] * 256 + (i + 1 < size ? bytes[i + 1] : 0);
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    return (unsigned short)~sum;
}
static void put16(unsigned char *where, unsigned short value) { where[0] = value >> 8; where[1] = value; }
static void payload(unsigned char *where) { memcpy(where, "ISHTAR-NET-CHECK", 16); where[15] = serial; }
static int packet_socket(const char *interface) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); check(fd >= 0, "packet socket");
    struct sockaddr_ll address = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = if_nametoindex(interface)};
    check(address.sll_ifindex && bind(fd, (void *)&address, sizeof(address)) == 0, "packet bind");
    return fd;
}
static void inject(const char *peer, const char *incoming, int ipv6, int reverse, int ttl) {
    unsigned char frame[96] = {0}, *ip = frame + 14; mac(incoming, frame); mac(peer, frame + 6);
    put16(frame + 12, ipv6 ? ETH_P_IPV6 : ETH_P_IP);
    if (ipv6) {
        ip[0] = 0x60; put16(ip + 4, 24); ip[6] = 17; ip[7] = ttl;
        check(inet_pton(AF_INET6, reverse ? "fd00:2::2" : "fd00:1::2", ip + 8) == 1, "v6 source");
        check(inet_pton(AF_INET6, reverse ? "fd00:1::2" : "fd00:2::2", ip + 24) == 1, "v6 destination");
    } else {
        ip[0] = 0x45; put16(ip + 2, 44); ip[8] = ttl; ip[9] = 17;
        check(inet_pton(AF_INET, reverse ? "10.10.2.2" : "10.10.1.2", ip + 12) == 1, "v4 source");
        check(inet_pton(AF_INET, reverse ? "10.10.1.2" : "10.10.2.2", ip + 16) == 1, "v4 destination");
        put16(ip + 10, checksum(ip, 20));
    }
    unsigned char *udp = ip + (ipv6 ? 40 : 20);
    put16(udp, 12345); put16(udp + 2, 54321); put16(udp + 4, 24); payload(udp + 8);
    if (ipv6) {
        unsigned char pseudo[64] = {0}; memcpy(pseudo, ip + 8, 32); pseudo[35] = 24; pseudo[39] = 17;
        memcpy(pseudo + 40, udp, 24); put16(udp + 6, checksum(pseudo, sizeof(pseudo)));
    }
    int fd = packet_socket(peer); check(send(fd, frame, sizeof(frame), 0) == sizeof(frame), "inject Ethernet frame"); close(fd);
}
static void originate(int ipv6, int ttl) {
    int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0); check(fd >= 0, "local socket");
    check(setsockopt(fd, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, ipv6 ? IPV6_UNICAST_HOPS : IP_TTL, &ttl, sizeof(ttl)) == 0, "local hop setting");
    unsigned char data[16]; payload(data);
    if (ipv6) {
        struct sockaddr_in6 to = {.sin6_family = AF_INET6, .sin6_port = htons(54321)}; inet_pton(AF_INET6, "fd00:2::2", &to.sin6_addr);
        check(sendto(fd, data, sizeof(data), 0, (void *)&to, sizeof(to)) == sizeof(data), "local v6 send");
    } else {
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(54321)}; inet_pton(AF_INET, "10.10.2.2", &to.sin_addr);
        check(sendto(fd, data, sizeof(data), 0, (void *)&to, sizeof(to)) == sizeof(data), "local v4 send");
    }
    close(fd);
}
static void packet_test(const char *label, int ipv6, int reverse, int local, int input, int expected) {
    ++serial; int fd = packet_socket(reverse ? "veth0" : "veth1");
    if (local) originate(ipv6, input); else inject(reverse ? "veth1" : "veth0", reverse ? "t_up" : "t_down", ipv6, reverse, input);
    int got = 0; unsigned char bytes[2048];
    for (int attempt = 0; attempt < 12; ++attempt) {
        struct pollfd pending = {.fd = fd, .events = POLLIN};
        if (poll(&pending, 1, 150) <= 0) continue;
        int size = recv(fd, bytes, sizeof(bytes), 0), offset = 14 + (ipv6 ? 40 : 20) + 8;
        if (size < offset + 16 || memcmp(bytes + offset, "ISHTAR-NET-CHECK", 15) || bytes[offset + 15] != serial) continue;
        got = 1; int actual = bytes[ipv6 ? 21 : 22];
        if (actual != expected) {
            fprintf(stderr, "FAIL %s IPv%d input=%d expected=%d observed=%d\n",
                    label, ipv6 ? 6 : 4, input, expected, actual);
            exit(1);
        }
        if (tc_active) check(!memcmp(bytes + 6, "\x02ISH", 4), "TC redirect marker missing");
        if (!ipv6) check(checksum(bytes + 14, 20) == 0, "forwarded IPv4 checksum");
        break;
    }
    close(fd); check(got == (expected >= 0), label);
    printf("PASS %s IPv%d input=%d output=%d\n", label, ipv6 ? 6 : 4, input, expected); fflush(stdout);
}
struct netlink_request { struct nlmsghdr header; struct tcmsg tc; char attrs[1024]; };
static struct rtattr *attr(struct netlink_request *request, int type, const void *data, int size) {
    struct rtattr *item = (void *)request + NLMSG_ALIGN(request->header.nlmsg_len);
    item->rta_type = type; item->rta_len = RTA_LENGTH(size);
    if (size) memcpy(RTA_DATA(item), data, size);
    request->header.nlmsg_len = NLMSG_ALIGN(request->header.nlmsg_len) + RTA_ALIGN(item->rta_len);
    return item;
}
static void netlink(struct netlink_request *request) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); check(fd >= 0, "route netlink socket");
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    check(sendto(fd, request, request->header.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) >= 0, "route netlink send");
    char reply[8192]; check(recv(fd, reply, sizeof(reply), 0) > 0, "route netlink reply");
    struct nlmsghdr *header = (void *)reply; check(header->nlmsg_type == NLMSG_ERROR, "route ACK type");
    struct nlmsgerr *error = NLMSG_DATA(header); errno = -error->error; check(!error->error, "route netlink ACK"); close(fd);
}
static void attach_bpf(const char *section, const char *device, int direction, const char *target) {
    unsigned int source_index = if_nametoindex(device), target_index = if_nametoindex(target);
    check(source_index && target_index, "BPF interface indices");
    FILE *stream = fopen("/forward.bpf.o", "rb"); check(stream != NULL, "BPF object");
    check(fseek(stream, 0, SEEK_END) == 0, "BPF object seek");
    long end = ftell(stream);
    check(end >= (long)sizeof(Elf64_Ehdr), "BPF object size");
    check(fseek(stream, 0, SEEK_SET) == 0, "BPF object rewind");
    size_t length = (size_t)end;
    char *elf = malloc(length);
    check(elf && fread(elf, 1, length, stream) == length, "BPF object read");
    fclose(stream);
    Elf64_Ehdr *header = (void *)elf; Elf64_Shdr *sections = (void *)(elf + header->e_shoff);
    char *strings = elf + sections[header->e_shstrndx].sh_offset; struct bpf_insn *instructions = NULL; int count = 0, patched = 0;
    for (int i = 0; i < header->e_shnum; ++i) if (!strcmp(strings + sections[i].sh_name, section)) {
        instructions = (void *)(elf + sections[i].sh_offset); count = sections[i].sh_size / sizeof(*instructions);
    }
    check(instructions && count, "BPF classifier section");
    for (int i = 0; i < count; ++i) if (instructions[i].imm == 0x7abc0001) { instructions[i].imm = target_index; ++patched; }
    check(patched == 1, "BPF redirect ifindex"); char log[65536] = {0};
    union bpf_attr load = {.prog_type = BPF_PROG_TYPE_SCHED_CLS, .insn_cnt = count,
                          .insns = (uintptr_t)instructions, .license = (uintptr_t)"GPL",
                          .log_buf = (uintptr_t)log, .log_size = sizeof(log), .log_level = 1};
    int fd = syscall(__NR_bpf, BPF_PROG_LOAD, &load, sizeof(load));
    if (fd < 0) fprintf(stderr, "%s\n", log);
    check(fd >= 0, section);
    struct netlink_request q = {.header = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)), .nlmsg_type = RTM_NEWQDISC,
        .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL},
        .tc = {.tcm_family = AF_UNSPEC, .tcm_ifindex = source_index, .tcm_handle = 0xffff0000, .tcm_parent = TC_H_CLSACT}};
    attr(&q, TCA_KIND, "clsact", 7); netlink(&q);
    struct netlink_request f = {.header = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)), .nlmsg_type = RTM_NEWTFILTER,
        .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL},
        .tc = {.tcm_family = AF_UNSPEC, .tcm_ifindex = source_index,
               .tcm_parent = TC_H_MAKE(TC_H_CLSACT, direction), .tcm_info = (1 << 16) | htons(ETH_P_ALL)}};
    attr(&f, TCA_KIND, "bpf", 4); struct rtattr *options = attr(&f, TCA_OPTIONS, NULL, 0);
    unsigned flags = TCA_BPF_FLAG_ACT_DIRECT; attr(&f, TCA_BPF_FD, &fd, sizeof(fd));
    attr(&f, TCA_BPF_NAME, "ishtar_test", 12); attr(&f, TCA_BPF_FLAGS, &flags, sizeof(flags));
    options->rta_len = (char *)&f + f.header.nlmsg_len - (char *)options; netlink(&f); close(fd); free(elf);
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0); native_kernel = access(parameter, F_OK) != 0;
    command("ip link add name t_down type veth"); command("ip link add name t_up type veth");
    command("ip link set dev t_down up"); command("ip link set dev t_up up");
    command("ip link set dev veth0 up"); command("ip link set dev veth1 up");
    write_file("/proc/sys/net/ipv4/ip_forward", "1"); write_file("/proc/sys/net/ipv6/conf/all/forwarding", "1");
    write_file("/proc/sys/net/ipv6/conf/t_down/accept_dad", "0"); write_file("/proc/sys/net/ipv6/conf/t_up/accept_dad", "0");
    command("ip addr add 10.10.1.1/24 dev t_down"); command("ip addr add 10.10.2.1/24 dev t_up");
    command("ip addr add fd00:1::1/64 dev t_down"); command("ip addr add fd00:2::1/64 dev t_up");
    neighbor("10.10.1.2", "t_down", "veth0"); neighbor("10.10.2.2", "t_up", "veth1");
    neighbor("fd00:1::2", "t_down", "veth0"); neighbor("fd00:2::2", "t_up", "veth1");
    for (int ipv6 = 0; ipv6 < 2; ++ipv6) {
        policy(";"); packet_test("normal inactive", ipv6, 0, 0, 64, 63);
        char selection[80]; snprintf(selection, sizeof(selection), "%u;%u", if_nametoindex("t_down"), if_nametoindex("t_up"));
        policy(selection); packet_test("normal selected", ipv6, 0, 0, 64, native_kernel ? 63 : 64);
        packet_test("normal lower boundary", ipv6, 0, 0, 2, native_kernel ? 1 : 2);
        packet_test("normal return", ipv6, 1, 0, 64, 63);
        packet_test("local origin", ipv6, 0, 1, 64, 64);
        packet_test("expired packet", ipv6, 0, 0, 1, -1);
        packet_test("maximum hop", ipv6, 0, 0, 255, native_kernel ? 254 : 255);
    }
    attach_bpf("inject_rx", "veth0", TC_H_MIN_EGRESS, "t_down");
    attach_bpf("classifier", "t_down", TC_H_MIN_INGRESS, "t_up");
    tc_active = 1;
    for (int ipv6 = 0; ipv6 < 2; ++ipv6) {
        policy(";"); packet_test("BPF inactive", ipv6, 0, 0, 64, 63);
        char selection[80]; snprintf(selection, sizeof(selection), "%u;%u", if_nametoindex("t_down"), if_nametoindex("t_up")); policy(selection);
        packet_test("BPF selected", ipv6, 0, 0, 64, native_kernel ? 63 : 64);
        packet_test("BPF lower boundary", ipv6, 0, 0, 2, native_kernel ? 1 : 2);
        packet_test("BPF maximum", ipv6, 0, 0, 255, native_kernel ? 254 : 255);
        packet_test("BPF expired", ipv6, 0, 0, 1, -1);
    }
    if (!native_kernel) {
        const char *bad[] = {"1,1;2", "0;2", "1;2;3", "1,;2", "-1;2", "2147483648;2"};
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            int fd = open(parameter, O_WRONLY); check(fd >= 0, "invalid policy open");
            errno = 0; check(write(fd, bad[i], strlen(bad[i])) == -1 && errno == EINVAL, "invalid policy rejected"); close(fd);
        }
        packet_test("invalid updates preserve selection", 0, 0, 0, 64, 64);
        char wrong[80]; snprintf(wrong, sizeof(wrong), "%u;%u", if_nametoindex("veth0"), if_nametoindex("t_up"));
        policy(wrong); packet_test("unselected downstream", 0, 0, 0, 64, 63);
        snprintf(wrong, sizeof(wrong), "%u;%u", if_nametoindex("t_down"), if_nametoindex("veth1"));
        policy(wrong); packet_test("unselected upstream", 0, 0, 0, 64, 63);
        snprintf(wrong, sizeof(wrong), "%u;%u", if_nametoindex("t_down"), if_nametoindex("t_up")); policy(wrong);
        command("ip link set dev t_up down"); command("ip link set dev t_up up");
        packet_test("device down invalidates selection", 0, 0, 0, 64, 63);
    }
    policy(";"); puts("PASS COMPLETE EMULATED KERNEL BOOT AND FORWARDING"); return 0;
}
