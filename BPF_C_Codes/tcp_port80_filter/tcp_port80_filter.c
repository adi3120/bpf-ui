/*
 * bpf_filter.c — Classic BPF Packet Filter for TCP Port 80 (HTTP)
 *
 * This program creates a raw packet socket, attaches a BPF filter that
 * only accepts IPv4/TCP packets destined for port 80, and prints a
 * summary of every matching packet it receives.
 *
 * Compile:  gcc -Wall -O2 -o bpf_filter bpf_filter.c
 * Run:      sudo ./bpf_filter           (uses default interface)
 *           sudo ./bpf_filter eth0      (specify interface)
 *
 * Requires root or CAP_NET_RAW capability.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>

#include <sys/socket.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>

#include <linux/if_ether.h>   /* ETH_P_ALL, ETH_HLEN, struct ethhdr    */
#include <linux/ip.h>         /* struct iphdr                           */
#include <linux/tcp.h>        /* struct tcphdr                          */
#include <linux/filter.h>     /* struct sock_filter, struct sock_fprog  */
#include <linux/if_packet.h>  /* struct sockaddr_ll                     */
#include <net/if.h>           /* struct ifreq, IF_NAMESIZE              */

/* ─────────────────────────────────────────────────────────────────────
 * Global state
 * ───────────────────────────────────────────────────────────────────── */

static volatile int running = 1;
static unsigned long pkt_count = 0;

static void handle_signal(int sig)
{
    (void)sig;
    running = 0;
}

/* ─────────────────────────────────────────────────────────────────────
 * Pretty-print helpers
 * ───────────────────────────────────────────────────────────────────── */

static void print_mac(const unsigned char *mac)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void print_packet_summary(const unsigned char *buf, int len)
{
    /* We know the packet passed BPF, so it is guaranteed to be:
     *   - IPv4  (EtherType 0x0800)
     *   - TCP   (IP Protocol 6)
     *   - Destination port 80
     * But we still validate lengths defensively.
     */

    if (len < (int)(ETH_HLEN + sizeof(struct iphdr) + sizeof(struct tcphdr))) {
        printf("  [!] Packet too short (%d bytes), skipping\n", len);
        return;
    }

    const struct ethhdr *eth = (const struct ethhdr *)buf;
    const struct iphdr  *ip  = (const struct iphdr *)(buf + ETH_HLEN);

    /* IP header length in bytes (ihl is in 32-bit words) */
    int ip_hlen = ip->ihl * 4;
    if (ip_hlen < 20 || len < (int)(ETH_HLEN + ip_hlen + sizeof(struct tcphdr))) {
        printf("  [!] Malformed IP header (ihl=%d), skipping\n", ip->ihl);
        return;
    }

    const struct tcphdr *tcp = (const struct tcphdr *)(buf + ETH_HLEN + ip_hlen);

    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &ip->daddr, dst_ip, sizeof(dst_ip));

    /* Timestamp */
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    pkt_count++;

    printf("┌─ Packet #%lu ─────────────────────────────────────────\n", pkt_count);
    printf("│  Time:    %s\n", ts);
    printf("│  Length:  %d bytes\n", len);
    printf("│  Eth:     ", 0);
    print_mac(eth->h_source);
    printf(" → ");
    print_mac(eth->h_dest);
    printf("\n");
    printf("│  IPv4:    %s → %s  (TTL=%d, ID=0x%04x)\n",
           src_ip, dst_ip, ip->ttl, ntohs(ip->id));
    printf("│  TCP:     port %d → port %d\n",
           ntohs(tcp->source), ntohs(tcp->dest));
    printf("│  Flags:   %s%s%s%s%s%s\n",
           tcp->syn ? "[SYN] " : "",
           tcp->ack ? "[ACK] " : "",
           tcp->fin ? "[FIN] " : "",
           tcp->rst ? "[RST] " : "",
           tcp->psh ? "[PSH] " : "",
           tcp->urg ? "[URG] " : "");
    printf("│  Seq:     %u    Ack: %u\n",
           ntohl(tcp->seq), ntohl(tcp->ack_seq));
    printf("│  Window:  %u\n", ntohs(tcp->window));
    printf("└──────────────────────────────────────────────────────\n\n");
}

/* ─────────────────────────────────────────────────────────────────────
 * Main
 * ───────────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[])
{
    const char *ifname = (argc > 1) ? argv[1] : NULL;

    /* ── 1. Create raw packet socket ─────────────────────────────────
     *
     * AF_PACKET  = operate at Layer 2 (raw ethernet frames)
     * SOCK_RAW   = include ethernet header in received data
     * ETH_P_ALL  = receive all protocols (before filtering)
     *
     * At this point, the kernel delivers EVERY frame to this socket.
     * Without BPF, we would drown in irrelevant traffic.
     */
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket(AF_PACKET)");
        fprintf(stderr, "  → Are you running as root or with CAP_NET_RAW?\n");
        return EXIT_FAILURE;
    }

    printf("═══════════════════════════════════════════════════════\n");
    printf("  BPF Packet Filter — TCP Port 80 (HTTP)\n");
    printf("═══════════════════════════════════════════════════════\n\n");

    /* ── 2. Optionally bind to a specific interface ──────────────────
     *
     * Without binding, the socket receives from all interfaces.
     * Binding narrows it to one NIC, which is usually what you want.
     */
    if (ifname) {
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family   = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex  = if_nametoindex(ifname);

        if (sll.sll_ifindex == 0) {
            fprintf(stderr, "  [!] Interface '%s' not found\n", ifname);
            close(sock);
            return EXIT_FAILURE;
        }

        if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
            perror("bind");
            close(sock);
            return EXIT_FAILURE;
        }

        printf("  [+] Bound to interface: %s (index %d)\n", ifname, sll.sll_ifindex);
    } else {
        printf("  [*] Listening on ALL interfaces (no bind)\n");
    }

    /* ── 3. Define the BPF filter program ────────────────────────────
     *
     * This is the classic sock_filter array — a tiny bytecode program
     * that the kernel executes against every incoming packet.
     *
     * Decision tree:
     *
     *   [0] Load EtherType (offset 12, 2 bytes)
     *   [1] Is it 0x0800 (IPv4)?
     *        ├─ YES → continue
     *        └─ NO  → jump to [7] DROP
     *   [2] Load IP Protocol (offset 23, 1 byte)
     *   [3] Is it 6 (TCP)?
     *        ├─ YES → continue
     *        └─ NO  → jump to [7] DROP
     *   [4] Load TCP Dest Port (offset 36, 2 bytes)
     *   [5] Is it 80 (HTTP)?
     *        ├─ YES → [6] ACCEPT
     *        └─ NO  → [7] DROP
     *   [6] Return 65535 → ACCEPT (pass full packet)
     *   [7] Return 0      → DROP   (discard silently)
     *
     * NOTE: This assumes a standard 20-byte IP header (no options).
     *       For production use, you'd use BPF_MSH to load the actual
     *       IP header length (ip->ihl * 4) dynamically.
     *
     * Packet layout reference:
     *
     *   Offset  0-5:   Ethernet destination MAC
     *   Offset  6-11:  Ethernet source MAC
     *   Offset 12-13:  EtherType
     *   Offset 14:     IP header starts (version + IHL)
     *   Offset 23:     IP Protocol
     *   Offset 26-29:  Source IP
     *   Offset 30-33:  Destination IP
     *   Offset 34-35:  TCP source port
     *   Offset 36-37:  TCP destination port
     */
    struct sock_filter code[] = {
        /* [0] Load halfword at offset 12 → EtherType */
        BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 12),

        /* [1] If EtherType == 0x0800 (IPv4), continue; else jump +5 to DROP */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 5),

        /* [2] Load byte at offset 23 → IP Protocol */
        BPF_STMT(BPF_LD  | BPF_B | BPF_ABS, 23),

        /* [3] If Protocol == 6 (TCP), continue; else jump +3 to DROP */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 0, 3),

        /* [4] Load halfword at offset 36 → TCP Destination Port */
        BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 36),

        /* [5] If Dest Port == 80 (HTTP), continue; else jump +1 to DROP */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 80, 0, 1),

        /* [6] ACCEPT — return 65535 (pass up to 65535 bytes to userspace) */
        BPF_STMT(BPF_RET | BPF_K, 0xFFFF),

        /* [7] DROP — return 0 (discard packet, socket never sees it) */
        BPF_STMT(BPF_RET | BPF_K, 0),
    };

    /* ── 4. Wrap the program in sock_fprog ───────────────────────────
     *
     * sock_fprog holds the instruction count and a pointer to the array.
     * This is what setsockopt expects.
     */
    struct sock_fprog bpf = {
        .len    = sizeof(code) / sizeof(code[0]),   /* 8 instructions */
        .filter = code,
    };

    printf("  [+] BPF program: %d instructions\n", bpf.len);

    /* ── 5. Attach the filter to the socket ──────────────────────────
     *
     * This is the critical moment. setsockopt(SO_ATTACH_FILTER):
     *
     *   1. Copies the BPF bytecode from userspace → kernel memory
     *   2. Validates the program (sk_chk_filter):
     *      - All jumps land on valid instructions
     *      - Program always terminates (no infinite loops)
     *      - Memory accesses are within bounds
     *      - Opcodes are valid
     *   3. Stores the filter in sk->sk_filter
     *
     * From this instant, every packet for this socket must pass
     * through the BPF program. There is no unfiltered path anymore.
     *
     * If verification fails, setsockopt returns -1 with errno=EINVAL.
     */
    if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER,
                   &bpf, sizeof(bpf)) < 0) {
        perror("setsockopt(SO_ATTACH_FILTER)");
        fprintf(stderr, "  → BPF program failed kernel verification\n");
        close(sock);
        return EXIT_FAILURE;
    }

    printf("  [+] BPF filter attached successfully\n");
    printf("  [+] Filter: IPv4 / TCP / Dest Port 80 only\n");
    printf("  [*] Waiting for HTTP packets... (Ctrl+C to stop)\n\n");

    /* ── 6. Set up signal handling for clean shutdown ──────────────── */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* ── 7. Receive loop ─────────────────────────────────────────────
     *
     * recv() blocks until a BPF-accepted packet arrives in the
     * socket's receive queue (sk_receive_queue).
     *
     * Internally, for every packet that arrives at the NIC:
     *
     *   NIC IRQ → DMA → netif_receive_skb() → protocol delivery
     *     → sk_filter(sk, skb):
     *         BPF returns > 0  →  skb cloned, trimmed, queued
     *                             recv() wakes up, copies to buf[]
     *         BPF returns 0    →  kfree_skb(), packet is gone
     *                             recv() keeps sleeping, unaware
     *
     * The application ONLY sees packets that BPF accepted.
     * Dropped packets never cross the kernel-userspace boundary.
     * This is why BPF is so efficient for high-traffic filtering.
     */
    unsigned char buf[65535];

    while (running) {
        int n = recv(sock, buf, sizeof(buf), 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;       /* interrupted by signal, check running */
            perror("recv");
            break;
        }

        if (n == 0)
            continue;

        /* This packet PASSED the BPF filter — it's IPv4/TCP/port 80.
         * Parse and display it.
         */
        print_packet_summary(buf, n);
    }

    /* ── 8. Cleanup ──────────────────────────────────────────────────
     *
     * Detach the filter and close the socket.
     * SO_DETACH_FILTER removes the BPF program from the socket.
     * close() frees the socket and all associated kernel resources.
     */
    int optval = 0;
    setsockopt(sock, SOL_SOCKET, SO_DETACH_FILTER, &optval, sizeof(optval));
    close(sock);

    printf("\n═══════════════════════════════════════════════════════\n");
    printf("  Captured %lu HTTP packets. Goodbye.\n", pkt_count);
    printf("═══════════════════════════════════════════════════════\n");

    return EXIT_SUCCESS;
}
