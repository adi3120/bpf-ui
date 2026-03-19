/*
 * ipv4_icmp_bpf_filter.c — ICMP Packet Monitor using Classic BPF
 *
 * Attaches a BPF filter that accepts ONLY:
 *   ✓ IPv4 packets       (EtherType 0x0800)
 *   ✓ ICMP protocol      (IP Protocol 1)
 *   ✓ Dest IP 10.197.226.10
 *
 * Everything else is dropped inside the kernel by BPF.
 *
 * Compile:  gcc -Wall -O2 -o pktmon pktmon.c
 * Run:      sudo ./pktmon              (all interfaces)
 *           sudo ./pktmon eth0         (specific interface)
 *
 * Test:     ping 10.197.226.10         (from another machine)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>

#include <sys/socket.h>
#include <arpa/inet.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <net/if.h>

static volatile int running = 1;

static void stop(int sig) { (void)sig; running = 0; }

/* ICMP type names */
static const char *icmp_type_name(unsigned char type)
{
    switch (type) {
        case 0:  return "Echo Reply";
        case 3:  return "Dest Unreachable";
        case 5:  return "Redirect";
        case 8:  return "Echo Request";
        case 11: return "Time Exceeded";
        case 13: return "Timestamp";
        case 14: return "Timestamp Reply";
        default: return "Other";
    }
}

int main(int argc, char *argv[])
{
    const char *ifname = (argc > 1) ? argv[1] : NULL;

    /* ── 1. Create raw packet socket ──
     *
     * AF_PACKET  → Layer 2 raw frames
     * SOCK_RAW   → include ethernet header
     * ETH_P_ALL  → subscribe to all protocols (BPF will filter)
     */
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        fprintf(stderr, "Run with: sudo ./pktmon\n");
        return 1;
    }

    /* ── 2. Bind to interface (optional) ── */
    if (ifname) {
        struct sockaddr_ll sll = {0};
        sll.sll_family   = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex  = if_nametoindex(ifname);
        if (sll.sll_ifindex == 0 ||
            bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
            perror("bind");
            close(sock);
            return 1;
        }
    }

    /* ── 3. Define BPF filter ──
     *
     * 8-instruction program with 3 checkpoints:
     *
     *   [0] ldh [12]                    — load EtherType (2 bytes at offset 12)
     *   [1] jeq #0x0800, +0, +5         — IPv4? else jump to [7] DROP
     *   [2] ldb [23]                    — load IP Protocol (1 byte at offset 23)
     *   [3] jeq #1, +0, +3              — ICMP (proto=1)? else jump to [7] DROP
     *   [4] ld  [30]                    — load Dest IP (4 bytes at offset 30)
     *   [5] jeq #0x0AC5E20A, +0, +1     — 10.197.226.10? else jump to [7] DROP
     *   [6] ret #65535                   — ACCEPT
     *   [7] ret #0                       — DROP
     *
     * Packet layout reference:
     *
     *   Offset  0-5:   Dst MAC
     *   Offset  6-11:  Src MAC
     *   Offset 12-13:  EtherType         ← checkpoint 1
     *   Offset 14:     IP header starts
     *   Offset 23:     IP Protocol        ← checkpoint 2
     *   Offset 26-29:  Source IP
     *   Offset 30-33:  Destination IP     ← checkpoint 3
     *   Offset 34:     ICMP header starts
     *
     * Target IP breakdown:
     *
     *   10.197.226.10
     *   0x0A . 0xC5 . 0xE2 . 0x0A
     *   = 0x0AC5E20A (network byte order, big-endian)
     *
     * What gets ACCEPTED:
     *   ✓ ICMP Echo Request  to 10.197.226.10 (ping)
     *   ✓ ICMP Echo Reply    to 10.197.226.10
     *   ✓ ICMP Unreachable   to 10.197.226.10
     *   ✓ Any ICMP packet    to 10.197.226.10
     *
     * What gets DROPPED (never reaches recv):
     *   ✗ ANY TCP/UDP/other protocol (even to 10.197.226.10)
     *   ✗ ICMP to any OTHER IP address
     *   ✗ ARP, IPv6, VLAN, LLDP
     *   ✗ Everything else
     */
    struct sock_filter code[] = {
        /* Checkpoint 1: Is it IPv4? */
        BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 12),              /* [0] load EtherType          */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 5),    /* [1] IPv4? else → [7] DROP   */

        /* Checkpoint 2: Is it ICMP? */
        BPF_STMT(BPF_LD  | BPF_B | BPF_ABS, 23),              /* [2] load IP Protocol        */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 3),         /* [3] ICMP? else → [7] DROP   */

        /* Checkpoint 3: Is dest IP 10.197.226.10? */
        BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, 30),              /* [4] load Dest IP (4 bytes)  */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0AC5E20A, 0, 1),/* [5] 10.197.226.10? else DROP*/

        /* Verdicts */
        BPF_STMT(BPF_RET | BPF_K, 0xFFFF),                     /* [6] ACCEPT                  */
        BPF_STMT(BPF_RET | BPF_K, 0),                          /* [7] DROP                    */
    };

    /* ── 4. Attach BPF filter to socket ── */
    struct sock_fprog bpf = {
        .len    = sizeof(code) / sizeof(code[0]),   /* 8 instructions */
        .filter = code,
    };

    if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER,
                   &bpf, sizeof(bpf)) < 0) {
        perror("setsockopt(SO_ATTACH_FILTER)");
        close(sock);
        return 1;
    }

    /* ── 5. Signal handling ── */
    struct sigaction sa = {0};
    sa.sa_handler = stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  BPF Packet Monitor — ICMP to 10.197.226.10 only   ║\n");
    printf("║  Interface: %-38s║\n", ifname ? ifname : "all");
    printf("║  BPF: IPv4 → ICMP → dst 10.197.226.10 (8 instrs)  ║\n");
    printf("║  Drops: TCP, UDP, other IPs, ARP, IPv6, everything ║\n");
    printf("║  Ctrl+C to stop                                    ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n\n");

    /* ── 6. Receive loop ──
     *
     * recv() ONLY returns ICMP packets destined for 10.197.226.10.
     * BPF dropped everything else inside the kernel.
     */
    unsigned char buf[65535];
    unsigned long count = 0;

    while (running) {
        int n = recv(sock, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("recv");
            break;
        }
        if (n < (int)(ETH_HLEN + sizeof(struct iphdr) + 8))
            continue;   /* min ICMP: 8 bytes (type + code + checksum + id + seq) */

        count++;

        const struct ethhdr *eth = (const struct ethhdr *)buf;
        const struct iphdr  *ip  = (const struct iphdr *)(buf + ETH_HLEN);
        int ip_hlen = ip->ihl * 4;

        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &ip->saddr, src_ip, sizeof(src_ip));
        inet_ntop(AF_INET, &ip->daddr, dst_ip, sizeof(dst_ip));

        /* ICMP header: type(1) + code(1) + checksum(2) + id(2) + seq(2) */
        unsigned char icmp_type = 0, icmp_code = 0;
        unsigned short icmp_id = 0, icmp_seq = 0;

        if (n >= (int)(ETH_HLEN + ip_hlen + 8)) {
            const unsigned char *icmp = buf + ETH_HLEN + ip_hlen;
            icmp_type = icmp[0];
            icmp_code = icmp[1];
            icmp_id   = (icmp[4] << 8) | icmp[5];
            icmp_seq  = (icmp[6] << 8) | icmp[7];
        }

        printf("Packet %-6lu  ICMP  %d bytes  [%s]\n",
               count, n, icmp_type_name(icmp_type));
        printf("  src ip:   %-15s    dst ip:   %s\n",
               src_ip, dst_ip);
        printf("  type:     %-3u  code: %-3u     id: %u  seq: %u\n",
               icmp_type, icmp_code, icmp_id, icmp_seq);
        printf("  ttl:      %-3u                 pkt id: 0x%04x\n",
               ip->ttl, ntohs(ip->id));
        printf("  src mac:  %02x:%02x:%02x:%02x:%02x:%02x    "
               "dst mac:  %02x:%02x:%02x:%02x:%02x:%02x\n\n",
               eth->h_source[0], eth->h_source[1], eth->h_source[2],
               eth->h_source[3], eth->h_source[4], eth->h_source[5],
               eth->h_dest[0], eth->h_dest[1], eth->h_dest[2],
               eth->h_dest[3], eth->h_dest[4], eth->h_dest[5]);
    }

    /* ── 7. Cleanup ── */
    int optval = 0;
    setsockopt(sock, SOL_SOCKET, SO_DETACH_FILTER, &optval, sizeof(optval));
    close(sock);
    printf("Captured %lu ICMP packets to 10.197.226.10.\n", count);
    return 0;
}
