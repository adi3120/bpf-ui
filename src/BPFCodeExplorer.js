import { useState, useEffect, useRef, useCallback } from "react";

// ═══════════════════════════════════════════════════════════════════
// DATA: Every section of the C program, deeply annotated
// ═══════════════════════════════════════════════════════════════════

const SECTIONS = [
  {
    id: "includes",
    num: "§0",
    title: "Headers & Includes",
    subtitle: "Setting up the toolbox",
    icon: "📦",
    accent: "#64748b",
    code: `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>

#include <sys/socket.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <net/if.h>`,
    highlights: [
      { lines: [0, 6], color: "#64748b", label: "Standard C" },
      { lines: [8, 10], color: "#38bdf8", label: "Socket APIs" },
      { lines: [12, 17], color: "#f59e0b", label: "Linux Kernel Headers" },
    ],
    explanation: `Every kernel-interacting C program needs specific headers. The critical ones here are the Linux kernel headers — they define the exact data structures and constants that the kernel uses internally.`,
    deepDive: [
      { title: "linux/if_ether.h", desc: "Defines ETH_P_ALL (receive all protocols), ETH_HLEN (14-byte ethernet header length), and struct ethhdr (the ethernet frame header: 6 bytes dest MAC + 6 bytes src MAC + 2 bytes EtherType)." },
      { title: "linux/ip.h", desc: "Defines struct iphdr — the IPv4 header. Fields include version, ihl (header length in 32-bit words), protocol, saddr, daddr. The kernel uses this exact struct when parsing IP packets." },
      { title: "linux/tcp.h", desc: "Defines struct tcphdr — the TCP header. Includes source/dest ports, seq/ack numbers, and individual flag bits (syn, ack, fin, rst, psh, urg) as bitfields." },
      { title: "linux/filter.h", desc: "The BPF-specific header. Defines struct sock_filter (single BPF instruction: opcode + jt + jf + k), struct sock_fprog (filter program wrapper), and the BPF_STMT/BPF_JUMP macros." },
      { title: "linux/if_packet.h", desc: "Defines AF_PACKET socket specifics: struct sockaddr_ll (link-layer socket address with interface index, protocol, hardware address)." },
    ],
    diagram: "headers",
  },
  {
    id: "globals",
    num: "§1",
    title: "Global State & Signal Handler",
    subtitle: "Process lifecycle control",
    icon: "🔄",
    accent: "#a78bfa",
    code: `static volatile int running = 1;
static unsigned long pkt_count = 0;

static void handle_signal(int sig)
{
    (void)sig;
    running = 0;
}`,
    highlights: [
      { lines: [0], color: "#ef4444", label: "volatile flag" },
      { lines: [1], color: "#22c55e", label: "packet counter" },
      { lines: [3, 7], color: "#a78bfa", label: "signal handler" },
    ],
    explanation: `The volatile keyword is critical here — it tells the compiler "this variable can change at any time from outside the normal program flow." Without it, the compiler might optimize the while(running) loop into while(1) since it can't see running being modified inside the loop body.`,
    deepDive: [
      { title: "Why volatile?", desc: "Signal handlers execute asynchronously — they interrupt normal execution when SIGINT (Ctrl+C) or SIGTERM arrives. The compiler doesn't know this will modify 'running', so without volatile it may cache the value in a register and never re-read it from memory. volatile forces every access to go through memory." },
      { title: "Signal safety", desc: "The handler only sets a flag — it doesn't call printf, malloc, or any non-async-signal-safe function. Calling such functions from a signal handler is undefined behavior because the main program might be in the middle of the same function." },
      { title: "(void)sig", desc: "Suppresses the 'unused parameter' compiler warning. The handler must accept int sig per the sigaction API, but we don't need to check which signal — we treat SIGINT and SIGTERM identically." },
    ],
    diagram: "signals",
  },
  {
    id: "socket",
    num: "§2",
    title: "Raw Packet Socket Creation",
    subtitle: "AF_PACKET + SOCK_RAW + ETH_P_ALL",
    icon: "🔌",
    accent: "#6366f1",
    code: `int sock = socket(AF_PACKET, SOCK_RAW,
                  htons(ETH_P_ALL));
if (sock < 0) {
    perror("socket(AF_PACKET)");
    return EXIT_FAILURE;
}`,
    highlights: [
      { lines: [0, 1], color: "#6366f1", label: "socket() syscall" },
      { lines: [2, 5], color: "#ef4444", label: "error handling" },
    ],
    explanation: `This single syscall creates a raw packet socket that taps into Layer 2 of the network stack. Each argument has a precise meaning that determines what the kernel delivers to this socket.`,
    deepDive: [
      { title: "AF_PACKET", desc: "The address family for raw packet access. Unlike AF_INET (IPv4) or AF_INET6 (IPv6) which give you parsed, protocol-specific data, AF_PACKET gives raw ethernet frames. The kernel calls packet_create() in net/packet/af_packet.c to set this up." },
      { title: "SOCK_RAW vs SOCK_DGRAM", desc: "SOCK_RAW includes the full ethernet header (14 bytes: dst MAC + src MAC + EtherType). SOCK_DGRAM strips it. We need SOCK_RAW because our BPF filter reads offset 12 (EtherType), which is inside the ethernet header." },
      { title: "htons(ETH_P_ALL)", desc: "ETH_P_ALL = 0x0003, meaning 'deliver frames for ALL protocols.' htons() converts from host byte order to network byte order (big-endian). Without this, on a little-endian x86 machine, 0x0003 would become 0x0300 on the wire — completely wrong." },
      { title: "Why root?", desc: "AF_PACKET requires CAP_NET_RAW capability, which typically means root. Raw sockets can see all traffic including other processes' data — it's a security-sensitive operation. The kernel checks this in packet_create()." },
      { title: "File descriptor", desc: "socket() returns a file descriptor (integer). Internally the kernel creates struct socket → struct sock → adds it to the packet protocol family. The fd is just userspace's handle to this kernel object." },
    ],
    diagram: "socket",
  },
  {
    id: "bind",
    num: "§3",
    title: "Interface Binding",
    subtitle: "Narrowing to one NIC",
    icon: "🎯",
    accent: "#0ea5e9",
    code: `struct sockaddr_ll sll;
memset(&sll, 0, sizeof(sll));
sll.sll_family   = AF_PACKET;
sll.sll_protocol = htons(ETH_P_ALL);
sll.sll_ifindex  = if_nametoindex(ifname);

if (bind(sock, (struct sockaddr *)&sll,
         sizeof(sll)) < 0) {
    perror("bind");
    close(sock);
    return EXIT_FAILURE;
}`,
    highlights: [
      { lines: [0, 4], color: "#0ea5e9", label: "sockaddr_ll setup" },
      { lines: [6, 7], color: "#f59e0b", label: "bind() syscall" },
    ],
    explanation: `Without binding, the socket receives packets from ALL network interfaces — eth0, wlan0, lo, docker0, everything. Binding restricts it to a single interface, which is almost always what you want for focused packet capture.`,
    deepDive: [
      { title: "struct sockaddr_ll", desc: "The link-layer socket address. sll_family identifies the address family (AF_PACKET). sll_protocol specifies which protocols to receive. sll_ifindex is the numeric interface index — the kernel's internal identifier for each NIC." },
      { title: "if_nametoindex()", desc: "Translates a human-readable name like 'eth0' to the kernel's integer index. Internally reads /sys/class/net/<name>/ifindex. Returns 0 if the interface doesn't exist." },
      { title: "bind() internals", desc: "For AF_PACKET sockets, bind() calls packet_bind() in the kernel. This registers the socket to receive packets only from the specified interface by storing the ifindex in the socket's internal state. The kernel checks this during packet delivery." },
      { title: "memset to zero", desc: "Critical safety step. sockaddr_ll has padding fields and reserved members. Uninitialized memory could contain garbage that confuses the kernel. memset(&sll, 0, ...) ensures clean state." },
    ],
    diagram: "bind",
  },
  {
    id: "bpf-filter",
    num: "§4",
    title: "BPF Filter Program",
    subtitle: "8 instructions, 3 checkpoints",
    icon: "⚡",
    accent: "#f59e0b",
    code: `struct sock_filter code[] = {
    /* [0] */ BPF_STMT(BPF_LD|BPF_H|BPF_ABS, 12),
    /* [1] */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,
                       0x0800, 0, 5),
    /* [2] */ BPF_STMT(BPF_LD|BPF_B|BPF_ABS, 23),
    /* [3] */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,
                       6, 0, 3),
    /* [4] */ BPF_STMT(BPF_LD|BPF_H|BPF_ABS, 36),
    /* [5] */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,
                       80, 0, 1),
    /* [6] */ BPF_STMT(BPF_RET|BPF_K, 0xFFFF),
    /* [7] */ BPF_STMT(BPF_RET|BPF_K, 0),
};`,
    highlights: [
      { lines: [1, 3], color: "#38bdf8", label: "Check: IPv4?" },
      { lines: [4, 6], color: "#22c55e", label: "Check: TCP?" },
      { lines: [7, 9], color: "#f59e0b", label: "Check: Port 80?" },
      { lines: [10], color: "#22c55e", label: "ACCEPT" },
      { lines: [11], color: "#ef4444", label: "DROP" },
    ],
    explanation: `Each sock_filter struct is 8 bytes: a 16-bit opcode encoding the operation, an 8-bit jt (jump-if-true offset), an 8-bit jf (jump-if-false offset), and a 32-bit constant k. The macros BPF_STMT and BPF_JUMP just fill these fields.`,
    deepDive: [
      { title: "BPF_STMT macro", desc: "Expands to { (unsigned short)(code), 0, 0, (unsigned int)(k) }. Used for non-branching instructions (loads, returns). jt and jf are 0 because there's no conditional branch." },
      { title: "BPF_JUMP macro", desc: "Expands to { (unsigned short)(code), jt, jf, (unsigned int)(k) }. The jt/jf values are RELATIVE jumps — number of instructions to skip forward. jt=0 means 'fall through to next instruction.'" },
      { title: "BPF_LD|BPF_H|BPF_ABS", desc: "LD = load into accumulator. H = halfword (2 bytes). ABS = absolute offset from packet start. Combined: 'load 2 bytes from packet[k] into register A.' BPF_B would load 1 byte, BPF_W would load 4 bytes." },
      { title: "Offset 12 = EtherType", desc: "Ethernet frame: 6 bytes dst MAC + 6 bytes src MAC = 12 bytes. The next 2 bytes are the EtherType field. 0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6." },
      { title: "Offset 23 = IP Protocol", desc: "IP header starts at byte 14. The Protocol field is at byte 9 of the IP header. 14 + 9 = 23. Protocol 6 = TCP, 17 = UDP, 1 = ICMP." },
      { title: "Offset 36 = TCP Dest Port", desc: "14 (eth) + 20 (IP header, no options) = 34 where TCP starts. TCP dest port is at bytes 2-3 of TCP header. 34 + 2 = 36. This assumes no IP options — a known limitation." },
      { title: "Return values", desc: "BPF_RET returns a byte count. 0xFFFF (65535) = accept up to 65535 bytes. 0 = accept 0 bytes = effectively drop. The return value is NOT boolean — it's a snaplen that controls how much of the packet reaches userspace." },
    ],
    diagram: "bpf-tree",
  },
  {
    id: "fprog",
    num: "§5",
    title: "Filter Program Wrapper",
    subtitle: "sock_fprog — the kernel's expected format",
    icon: "📋",
    accent: "#ec4899",
    code: `struct sock_fprog bpf = {
    .len    = sizeof(code) / sizeof(code[0]),
    .filter = code,
};`,
    highlights: [
      { lines: [0, 3], color: "#ec4899", label: "sock_fprog struct" },
    ],
    explanation: `sock_fprog is the container the kernel expects when you attach a BPF filter. It's intentionally simple — just an instruction count and a pointer to the instruction array.`,
    deepDive: [
      { title: "struct sock_fprog", desc: "Defined in linux/filter.h: { unsigned short len; struct sock_filter *filter; }. 'len' is the number of instructions (not bytes). The kernel uses this to know how much memory to allocate when copying the program." },
      { title: "sizeof(code)/sizeof(code[0])", desc: "Classic C idiom to compute array length. sizeof(code) = total bytes of the array. sizeof(code[0]) = bytes per element (8 for sock_filter). Result: 8 instructions." },
      { title: "Designated initializers", desc: "The .len = and .filter = syntax is C99 designated initializers. Clearer than positional initialization and immune to struct member reordering." },
      { title: "Why separate from sock_filter[]?", desc: "The kernel API needs to know BOTH the instructions AND how many there are. A raw array in C doesn't carry its own length. sock_fprog bundles them together for the setsockopt() call." },
    ],
    diagram: "fprog",
  },
  {
    id: "attach",
    num: "§6",
    title: "Filter Attachment",
    subtitle: "setsockopt(SO_ATTACH_FILTER) — the critical moment",
    icon: "🔗",
    accent: "#ef4444",
    code: `if (setsockopt(sock, SOL_SOCKET,
               SO_ATTACH_FILTER,
               &bpf, sizeof(bpf)) < 0) {
    perror("setsockopt(SO_ATTACH_FILTER)");
    close(sock);
    return EXIT_FAILURE;
}`,
    highlights: [
      { lines: [0, 2], color: "#ef4444", label: "setsockopt syscall" },
    ],
    explanation: `This is the single most important line in the entire program. It transfers the BPF program from userspace into the kernel, validates it, and activates it on the socket. After this call succeeds, every packet must pass BPF before reaching the socket.`,
    deepDive: [
      { title: "Syscall path", desc: "setsockopt() → sys_setsockopt() → sock_setsockopt() → detects SO_ATTACH_FILTER → sk_attach_filter(). This is the kernel entry point for BPF attachment." },
      { title: "Step 1: Copy from userspace", desc: "The kernel calls copy_from_user() to copy the sock_fprog struct, then copy_from_user() again to copy the actual sock_filter instructions. Data in userspace memory is NOT directly accessible to the kernel — it must be explicitly copied across the boundary." },
      { title: "Step 2: Verification (sk_chk_filter)", desc: "The verifier walks every instruction checking: (1) all opcodes are valid BPF operations, (2) all jump targets land on valid instruction indices, (3) the last instruction is a return, (4) no backward jumps (guarantees termination), (5) no loads from out-of-bound offsets. If ANY check fails → returns -EINVAL." },
      { title: "Step 3: Activation", desc: "The verified filter is stored in sk->sk_filter. The old filter (if any) is freed via sk_filter_release(). From this instant, packet_rcv() calls sk_filter() before queueing any packet. The transition is atomic — no packets slip through unfiltered." },
      { title: "Security model", desc: "The verifier is the security boundary. It guarantees the BPF program cannot: crash the kernel, access arbitrary memory, loop forever, or escape its sandbox. This is why untrusted users can attach BPF filters — the verifier makes it safe." },
    ],
    diagram: "attach",
  },
  {
    id: "sigaction",
    num: "§7",
    title: "Signal Setup",
    subtitle: "Graceful shutdown with sigaction",
    icon: "🛑",
    accent: "#f97316",
    code: `struct sigaction sa;
memset(&sa, 0, sizeof(sa));
sa.sa_handler = handle_signal;
sigaction(SIGINT,  &sa, NULL);
sigaction(SIGTERM, &sa, NULL);`,
    highlights: [
      { lines: [0, 2], color: "#f97316", label: "sigaction setup" },
      { lines: [3, 4], color: "#a78bfa", label: "register handlers" },
    ],
    explanation: `sigaction() is the modern, reliable way to handle Unix signals. It replaces the older signal() function which had portability issues and race conditions.`,
    deepDive: [
      { title: "SIGINT (2)", desc: "Sent when you press Ctrl+C in the terminal. Default action: terminate process. Our handler sets running=0 instead, allowing the main loop to exit cleanly and run cleanup code." },
      { title: "SIGTERM (15)", desc: "Sent by 'kill <pid>' or system shutdown. Same handler — graceful exit. This ensures SO_DETACH_FILTER runs even when killed by another process." },
      { title: "Why sigaction over signal()?", desc: "signal() has undefined behavior on some systems: the handler might be reset to SIG_DFL after firing once (System V semantics). sigaction() has consistent, POSIX-defined behavior across all Linux systems." },
      { title: "memset(&sa, 0, ...)", desc: "Zeros out sa_mask (no signals blocked during handler), sa_flags (no special flags like SA_RESTART), and sa_restorer. Clean initialization prevents inheriting garbage that could cause subtle bugs." },
    ],
    diagram: "signals2",
  },
  {
    id: "recv-loop",
    num: "§8",
    title: "Receive Loop",
    subtitle: "Where filtered packets arrive",
    icon: "🔄",
    accent: "#22c55e",
    code: `unsigned char buf[65535];

while (running) {
    int n = recv(sock, buf, sizeof(buf), 0);

    if (n < 0) {
        if (errno == EINTR)
            continue;
        perror("recv");
        break;
    }
    if (n == 0) continue;

    print_packet_summary(buf, n);
}`,
    highlights: [
      { lines: [0], color: "#64748b", label: "65KB buffer" },
      { lines: [2, 3], color: "#22c55e", label: "blocking recv()" },
      { lines: [5, 8], color: "#ef4444", label: "signal handling" },
      { lines: [13], color: "#38bdf8", label: "process packet" },
    ],
    explanation: `This is the heart of the program — an infinite loop that blocks on recv() waiting for BPF-accepted packets. Every packet that reaches this loop has already passed through the BPF filter inside the kernel.`,
    deepDive: [
      { title: "buf[65535]", desc: "Matches the BPF return value of 0xFFFF. If BPF accepts a packet with 'ret #65535', the kernel will pass up to 65535 bytes. Our buffer must be at least this large to avoid truncation. Stack-allocated for speed." },
      { title: "recv() internals", desc: "recv() → sys_recvfrom() → sock_recvmsg() → packet_recvmsg(). The kernel checks sk_receive_queue: if empty, the process sleeps in a wait queue. When a BPF-accepted packet is queued, sk_data_ready() wakes the process. copy_to_user() transfers packet bytes from kernel skb to userspace buf." },
      { title: "EINTR handling", desc: "When a signal arrives during recv(), the syscall is interrupted and returns -1 with errno=EINTR. This is NOT an error — it means our signal handler ran (setting running=0). The continue lets us re-check the while(running) condition and exit cleanly." },
      { title: "Blocking vs non-blocking", desc: "The fourth argument (flags=0) means blocking mode. recv() will sleep indefinitely until a packet arrives. For non-blocking, you'd use MSG_DONTWAIT or set O_NONBLOCK on the socket with fcntl()." },
      { title: "What recv() never sees", desc: "Every dropped packet (ARP, UDP, TCP on wrong ports) was kfree_skb()'d inside the kernel. No wakeup, no copy, no EINTR — those packets are completely invisible. recv() only yields TCP/port-80 packets." },
    ],
    diagram: "recv",
  },
  {
    id: "parser",
    num: "§9",
    title: "Packet Parser",
    subtitle: "Dissecting the ethernet frame",
    icon: "🔬",
    accent: "#14b8a6",
    code: `const struct ethhdr *eth =
    (const struct ethhdr *)buf;

const struct iphdr *ip =
    (const struct iphdr *)(buf + ETH_HLEN);

int ip_hlen = ip->ihl * 4;

const struct tcphdr *tcp =
    (const struct tcphdr *)
    (buf + ETH_HLEN + ip_hlen);

char src_ip[INET_ADDRSTRLEN];
inet_ntop(AF_INET, &ip->saddr,
          src_ip, sizeof(src_ip));

printf("TCP: port %d → port %d\\n",
       ntohs(tcp->source),
       ntohs(tcp->dest));`,
    highlights: [
      { lines: [0, 1], color: "#14b8a6", label: "Ethernet header" },
      { lines: [3, 4], color: "#38bdf8", label: "IP header" },
      { lines: [6], color: "#f59e0b", label: "IHL calculation" },
      { lines: [8, 10], color: "#22c55e", label: "TCP header" },
    ],
    explanation: `The raw packet bytes in buf[] are overlaid with kernel-defined structs using pointer casting. This is zero-copy parsing — we're interpreting the same memory through different lenses without moving any data.`,
    deepDive: [
      { title: "Pointer casting", desc: "buf is unsigned char*. Casting to (struct ethhdr*) tells the compiler to interpret those bytes as an ethernet header. No data is copied — we're just reading the same memory with a structured layout. This is how the kernel itself parses packets." },
      { title: "ETH_HLEN = 14", desc: "Defined in linux/if_ether.h. Every ethernet frame has a 14-byte header: 6 bytes destination MAC + 6 bytes source MAC + 2 bytes EtherType. The IP header starts at buf + 14." },
      { title: "ip->ihl * 4", desc: "The IHL (Internet Header Length) field stores the IP header length in 32-bit words. Minimum is 5 (= 20 bytes, no options). If IP options are present, ihl > 5. Multiplying by 4 converts words to bytes. This is the CORRECT way to find where TCP starts — unlike our BPF filter which hardcodes offset 36." },
      { title: "ntohs()", desc: "Network-to-host-short: converts 16-bit values from network byte order (big-endian) to host byte order. Port numbers in the TCP header are stored big-endian. On x86 (little-endian), ntohs swaps the bytes. On big-endian systems, it's a no-op." },
      { title: "inet_ntop()", desc: "Converts a 32-bit binary IPv4 address (ip->saddr) into a human-readable string like '192.168.1.10'. The 'ntop' stands for 'network to presentation.' Uses the provided buffer to avoid static memory issues." },
    ],
    diagram: "parser",
  },
  {
    id: "cleanup",
    num: "§10",
    title: "Cleanup & Shutdown",
    subtitle: "Detach filter, close socket",
    icon: "🧹",
    accent: "#8b5cf6",
    code: `int optval = 0;
setsockopt(sock, SOL_SOCKET,
           SO_DETACH_FILTER,
           &optval, sizeof(optval));
close(sock);

printf("Captured %lu packets.\\n",
       pkt_count);
return EXIT_SUCCESS;`,
    highlights: [
      { lines: [0, 3], color: "#8b5cf6", label: "detach filter" },
      { lines: [4], color: "#ef4444", label: "close socket" },
    ],
    explanation: `Clean shutdown in reverse order: remove the BPF filter first, then close the socket. While close() would eventually free everything, explicit cleanup is good practice and makes the code's intent clear.`,
    deepDive: [
      { title: "SO_DETACH_FILTER", desc: "Removes the BPF program from sk->sk_filter and frees the kernel memory holding the bytecode. After this, the socket reverts to unfiltered mode — but since we're closing it immediately, this mainly serves as documentation of intent." },
      { title: "close() internals", desc: "close() → sys_close() → sock_release() → packet_release(). Frees the struct sock, drains and frees all skbs in the receive queue, removes the socket from the packet protocol family, and releases the file descriptor. All kernel resources are reclaimed." },
      { title: "What if we crash?", desc: "If the process is killed (SIGKILL) or crashes, the kernel automatically cleans up: close() is called implicitly on all open file descriptors during process exit. The BPF filter and socket are freed. No leaked kernel resources." },
      { title: "EXIT_SUCCESS", desc: "Returns 0 to the shell, signaling successful execution. EXIT_FAILURE paths (socket creation failed, bind failed, filter rejected) return 1. Shell scripts can check $? to detect failures." },
    ],
    diagram: "cleanup",
  },
];

// ═══════════════════════════════════════════════════════════════════
// DIAGRAM COMPONENTS
// ═══════════════════════════════════════════════════════════════════

function HeadersDiagram() {
  const groups = [
    { label: "Standard C", items: ["stdio", "stdlib", "string", "unistd", "errno", "signal", "time"], color: "#64748b" },
    { label: "Socket API", items: ["sys/socket", "arpa/inet"], color: "#38bdf8" },
    { label: "Linux Kernel", items: ["if_ether.h", "ip.h", "tcp.h", "filter.h", "if_packet.h"], color: "#f59e0b" },
  ];
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      {groups.map(g => (
        <div key={g.label}>
          <div style={{ fontSize: 9, color: g.color, fontWeight: 600, letterSpacing: "0.1em", textTransform: "uppercase", marginBottom: 4 }}>{g.label}</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
            {g.items.map(it => (
              <span key={it} style={{ fontSize: 10, padding: "2px 8px", borderRadius: 4, background: g.color + "15", border: `1px solid ${g.color}30`, color: g.color }}>{it}</span>
            ))}
          </div>
        </div>
      ))}
      <div style={{ fontSize: 10, color: "#4b5563", marginTop: 4, fontStyle: "italic" }}>
        The kernel headers define the exact binary layouts the kernel uses — struct ethhdr, iphdr, tcphdr, sock_filter are shared between userspace and kernel.
      </div>
    </div>
  );
}

function SocketDiagram() {
  const layers = [
    { label: "socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))", color: "#6366f1", w: "100%" },
    { label: "AF_PACKET → Layer 2 raw frames", color: "#38bdf8", w: "85%" },
    { label: "SOCK_RAW → include ethernet header", color: "#22c55e", w: "70%" },
    { label: "ETH_P_ALL → all protocols", color: "#f59e0b", w: "55%" },
  ];
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6, alignItems: "center" }}>
      {layers.map((l, i) => (
        <div key={i} style={{
          width: l.w, padding: "7px 12px", borderRadius: 6, textAlign: "center",
          background: l.color + "12", border: `1px solid ${l.color}35`, color: l.color, fontSize: 10, fontWeight: 500,
        }}>{l.label}</div>
      ))}
      <div style={{ marginTop: 6, fontSize: 10, color: "#4b5563", textAlign: "center" }}>
        ↓ Kernel creates: struct socket → struct sock → sk_receive_queue (empty)
      </div>
    </div>
  );
}

function BindDiagram() {
  const nics = ["eth0", "wlan0", "lo", "docker0"];
  return (
    <div>
      <div style={{ fontSize: 10, color: "#64748b", marginBottom: 8 }}>Network Interfaces:</div>
      <div style={{ display: "flex", gap: 8, marginBottom: 10, flexWrap: "wrap" }}>
        {nics.map((n, i) => (
          <div key={n} style={{
            padding: "6px 12px", borderRadius: 6, fontSize: 11, fontWeight: 500,
            background: i === 0 ? "rgba(14,165,233,0.15)" : "#0d1117",
            border: `1px solid ${i === 0 ? "#0ea5e9" : "#1e293b"}`,
            color: i === 0 ? "#0ea5e9" : "#334155",
          }}>
            {n} {i === 0 && "← bound"}
          </div>
        ))}
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <span style={{ fontSize: 10, color: "#64748b" }}>Before bind:</span>
        <span style={{ fontSize: 10, color: "#ef4444" }}>ALL interfaces → socket</span>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 4, flexWrap: "wrap" }}>
        <span style={{ fontSize: 10, color: "#64748b" }}>After bind:</span>
        <span style={{ fontSize: 10, color: "#22c55e" }}>eth0 only → socket</span>
      </div>
    </div>
  );
}

function BPFTreeDiagram() {
  const nodes = [
    { id: 0, label: "EtherType\n== 0x0800?", y: 0, type: "check" },
    { id: 1, label: "Protocol\n== 6 (TCP)?", y: 1, type: "check" },
    { id: 2, label: "Dest Port\n== 80?", y: 2, type: "check" },
    { id: 3, label: "ACCEPT\nret 65535", y: 3, type: "accept" },
    { id: 4, label: "DROP\nret 0", y: 1.5, type: "drop" },
  ];
  return (
    <div style={{ position: "relative", height: 190 }}>
      {/* Decision tree rendered with simple divs */}
      <div style={{ display: "flex", flexDirection: "column", gap: 6, width: "60%" }}>
        {[0, 1, 2].map(i => (
          <div key={i} style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div style={{
              padding: "5px 10px", borderRadius: 4, fontSize: 10, fontWeight: 500,
              background: "rgba(245,158,11,0.1)", border: "1px solid #f59e0b40",
              color: "#fbbf24", whiteSpace: "pre", textAlign: "center", minWidth: 100,
            }}>{nodes[i].label}</div>
            <span style={{ color: "#22c55e", fontSize: 9 }}>YES ↓</span>
            <span style={{ color: "#ef4444", fontSize: 9 }}>NO →</span>
            <span style={{ fontSize: 10, padding: "2px 8px", borderRadius: 4, background: "#ef444415", color: "#ef4444", border: "1px solid #ef444430" }}>DROP</span>
          </div>
        ))}
        <div style={{
          padding: "5px 10px", borderRadius: 4, fontSize: 10, fontWeight: 600,
          background: "rgba(34,197,94,0.1)", border: "1px solid #22c55e40",
          color: "#22c55e", textAlign: "center", width: 100,
        }}>✅ ACCEPT</div>
      </div>
    </div>
  );
}

function AttachDiagram() {
  const steps = [
    { num: "1", label: "copy_from_user()", desc: "BPF bytecode → kernel memory", color: "#38bdf8" },
    { num: "2", label: "sk_chk_filter()", desc: "Verify all instructions safe", color: "#f59e0b" },
    { num: "3", label: "sk→sk_filter =", desc: "Attach to socket, now active", color: "#22c55e" },
  ];
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
        <span style={{ padding: "3px 10px", borderRadius: 4, background: "#6366f115", border: "1px solid #6366f130", color: "#818cf8", fontSize: 10 }}>Userspace (bpf struct)</span>
        <span style={{ color: "#334155", fontSize: 12 }}>──→</span>
        <span style={{ padding: "3px 10px", borderRadius: 4, background: "#ef444415", border: "1px solid #ef444430", color: "#ef4444", fontSize: 10, fontWeight: 600 }}>setsockopt()</span>
        <span style={{ color: "#334155", fontSize: 12 }}>──→</span>
        <span style={{ padding: "3px 10px", borderRadius: 4, background: "#22c55e15", border: "1px solid #22c55e30", color: "#22c55e", fontSize: 10 }}>Kernel (sk_filter)</span>
      </div>
      {steps.map(s => (
        <div key={s.num} style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <div style={{ width: 20, height: 20, borderRadius: "50%", background: s.color + "20", border: `1px solid ${s.color}50`, color: s.color, fontSize: 10, fontWeight: 700, display: "flex", alignItems: "center", justifyContent: "center" }}>{s.num}</div>
          <div style={{ fontSize: 11, color: s.color, fontWeight: 600, minWidth: 130 }}>{s.label}</div>
          <div style={{ fontSize: 10, color: "#64748b" }}>{s.desc}</div>
        </div>
      ))}
    </div>
  );
}

function RecvDiagram() {
  const pkts = [
    { type: "ARP", result: "DROP", color: "#ef4444" },
    { type: "UDP/53", result: "DROP", color: "#ef4444" },
    { type: "TCP/80", result: "ACCEPT", color: "#22c55e" },
    { type: "TCP/443", result: "DROP", color: "#ef4444" },
    { type: "TCP/80", result: "ACCEPT", color: "#22c55e" },
  ];
  return (
    <div>
      <div style={{ fontSize: 10, color: "#64748b", marginBottom: 6 }}>Incoming packets → BPF filter → recv():</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
        {pkts.map((p, i) => (
          <div key={i} style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span style={{ fontSize: 10, color: "#64748b", width: 60 }}>{p.type}</span>
            <span style={{ color: "#334155" }}>→</span>
            <span style={{ fontSize: 10, color: "#fbbf24", width: 30 }}>BPF</span>
            <span style={{ color: "#334155" }}>→</span>
            <span style={{
              fontSize: 10, fontWeight: 600, padding: "1px 8px", borderRadius: 3,
              background: p.color + "15", color: p.color, border: `1px solid ${p.color}30`,
            }}>{p.result}</span>
            {p.result === "ACCEPT" && <>
              <span style={{ color: "#334155" }}>→</span>
              <span style={{ fontSize: 10, color: "#22c55e" }}>recv() returns</span>
            </>}
            {p.result === "DROP" && <span style={{ fontSize: 9, color: "#4b5563", fontStyle: "italic" }}>kfree_skb() — gone</span>}
          </div>
        ))}
      </div>
    </div>
  );
}

function PacketParserDiagram() {
  const fields = [
    { label: "Dst MAC (6B)", offset: "0", color: "#64748b", struct: "ethhdr" },
    { label: "Src MAC (6B)", offset: "6", color: "#64748b", struct: "ethhdr" },
    { label: "EtherType (2B)", offset: "12", color: "#14b8a6", struct: "ethhdr" },
    { label: "Ver|IHL|TOS|Len", offset: "14", color: "#38bdf8", struct: "iphdr" },
    { label: "ID|Flags|Frag", offset: "18", color: "#38bdf8", struct: "iphdr" },
    { label: "TTL|Proto|Csum", offset: "22", color: "#38bdf8", struct: "iphdr" },
    { label: "Src IP (4B)", offset: "26", color: "#38bdf8", struct: "iphdr" },
    { label: "Dst IP (4B)", offset: "30", color: "#38bdf8", struct: "iphdr" },
    { label: "Src Port (2B)", offset: "34", color: "#22c55e", struct: "tcphdr" },
    { label: "Dst Port (2B)", offset: "36", color: "#22c55e", struct: "tcphdr" },
    { label: "Seq/Ack/Flags", offset: "38", color: "#22c55e", struct: "tcphdr" },
  ];
  return (
    <div>
      <div style={{ fontSize: 10, color: "#64748b", marginBottom: 6 }}>buf[] memory layout — overlaid struct pointers:</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
        {fields.map((f, i) => (
          <div key={i} style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span style={{ fontSize: 9, color: "#334155", width: 24, textAlign: "right" }}>{f.offset}</span>
            <div style={{
              flex: 1, padding: "3px 8px", borderRadius: 3, fontSize: 10,
              background: f.color + "10", border: `1px solid ${f.color}25`, color: f.color,
            }}>{f.label}</div>
            <span style={{ fontSize: 9, color: f.color + "80", width: 50 }}>{f.struct}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function GenericDiagram({ text }) {
  return <div style={{ fontSize: 10, color: "#4b5563", fontStyle: "italic" }}>{text}</div>;
}

function getDiagram(id) {
  switch (id) {
    case "headers": return <HeadersDiagram />;
    case "socket": return <SocketDiagram />;
    case "bind": return <BindDiagram />;
    case "bpf-tree": return <BPFTreeDiagram />;
    case "fprog": return <GenericDiagram text="sock_fprog = { .len = 8, .filter = &code[0] } — a thin wrapper carrying length + pointer for the kernel." />;
    case "attach": return <AttachDiagram />;
    case "signals": case "signals2": return <GenericDiagram text="SIGINT/SIGTERM → handler sets running=0 → while(running) exits → cleanup runs." />;
    case "recv": return <RecvDiagram />;
    case "parser": return <PacketParserDiagram />;
    case "cleanup": return <GenericDiagram text="SO_DETACH_FILTER removes BPF → close() frees socket + all queued skbs → process exits cleanly." />;
    default: return null;
  }
}

// ═══════════════════════════════════════════════════════════════════
// MAIN COMPONENT
// ═══════════════════════════════════════════════════════════════════

export default function BPFCodeExplorer() {
  const [active, setActive] = useState(0);
  const [expandedDetail, setExpandedDetail] = useState(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const playRef = useRef(null);
  const detailRef = useRef(null);

  const section = SECTIONS[active];

  useEffect(() => {
    if (isPlaying) {
      playRef.current = setInterval(() => {
        setActive(s => {
          if (s >= SECTIONS.length - 1) { setIsPlaying(false); return s; }
          return s + 1;
        });
      }, 4000);
      return () => clearInterval(playRef.current);
    }
  }, [isPlaying]);

  useEffect(() => { setExpandedDetail(null); }, [active]);

  useEffect(() => {
    if (detailRef.current) detailRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [active]);

  return (
    <div style={{
      fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
      background: "#060910",
      color: "#c9d1d9",
      minHeight: "100vh",
    }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600;700&family=Source+Serif+4:ital,wght@0,400;0,600;0,700;1,400&family=Outfit:wght@300;400;500;600;700&display=swap');
        * { box-sizing:border-box; margin:0; padding:0; }
        ::-webkit-scrollbar{width:5px;height:5px} ::-webkit-scrollbar-track{background:#080b14} ::-webkit-scrollbar-thumb{background:#1a1f2e;border-radius:3px}
        @keyframes fadeIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
        @keyframes glowPulse{0%,100%{box-shadow:0 0 8px var(--glow-color,#38bdf830)}50%{box-shadow:0 0 20px var(--glow-color,#38bdf860)}}
        .anim-in{animation:fadeIn 0.35s ease both}
        .glow{animation:glowPulse 2s ease infinite}
        .nav-item{cursor:pointer;transition:all 0.25s;border-left:2px solid transparent;padding:6px 12px}
        .nav-item:hover{background:rgba(255,255,255,0.02)}
        .detail-card{cursor:pointer;padding:10px 14px;border-radius:8px;border:1px solid #12161f;transition:all 0.25s;background:#0a0d16}
        .detail-card:hover{border-color:#1e293b;background:#0d1019}
      `}</style>

      {/* Header Bar */}
      <div style={{
        padding: "14px 20px", borderBottom: "1px solid #10131c",
        display: "flex", alignItems: "center", justifyContent: "space-between",
        background: "linear-gradient(180deg,#0a0d16,#060910)",
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{ width: 34, height: 34, borderRadius: 8, background: `linear-gradient(135deg,${section.accent},${section.accent}80)`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: 16, transition: "background 0.4s" }}>{section.icon}</div>
          <div>
            <div style={{ fontFamily: "'Outfit',sans-serif", fontWeight: 700, fontSize: 15, color: "#f0f6fc", letterSpacing: "-0.01em" }}>
              BPF C Code — Deep Interactive Walkthrough
            </div>
            <div style={{ fontFamily: "'Outfit',sans-serif", fontSize: 10, color: "#2d333b" }}>
              11 sections · every syscall, struct, and kernel interaction explained
            </div>
          </div>
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button onClick={() => { setActive(s => Math.max(0, s - 1)); setIsPlaying(false); }}
            style={{ background: "#111520", border: "1px solid #1a1f2e", color: "#64748b", padding: "5px 12px", borderRadius: 5, cursor: "pointer", fontFamily: "inherit", fontSize: 11 }}>◂</button>
          <button onClick={() => {
            if (isPlaying) setIsPlaying(false);
            else { if (active >= SECTIONS.length - 1) setActive(0); setIsPlaying(true); }
          }} style={{ background: isPlaying ? "#ef4444" : "#22c55e", border: "none", color: isPlaying ? "#fff" : "#060910", padding: "5px 14px", borderRadius: 5, cursor: "pointer", fontFamily: "'Outfit',sans-serif", fontSize: 11, fontWeight: 600 }}>
            {isPlaying ? "⏸ Pause" : "⏵ Auto"}
          </button>
          <button onClick={() => { setActive(s => Math.min(SECTIONS.length - 1, s + 1)); setIsPlaying(false); }}
            style={{ background: "#111520", border: "1px solid #1a1f2e", color: "#64748b", padding: "5px 12px", borderRadius: 5, cursor: "pointer", fontFamily: "inherit", fontSize: 11 }}>▸</button>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "200px 1fr 1fr", minHeight: "calc(100vh - 62px)" }}>

        {/* LEFT NAV: Section list */}
        <div style={{ borderRight: "1px solid #10131c", overflowY: "auto", padding: "8px 0" }}>
          {SECTIONS.map((s, i) => (
            <div key={s.id} className="nav-item"
              onClick={() => { setActive(i); setIsPlaying(false); }}
              style={{
                borderLeftColor: i === active ? s.accent : "transparent",
                background: i === active ? s.accent + "08" : "transparent",
              }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 13 }}>{s.icon}</span>
                <div>
                  <div style={{
                    fontFamily: "'Outfit',sans-serif", fontSize: 11, fontWeight: i === active ? 600 : 400,
                    color: i === active ? "#f0f6fc" : "#4b5563",
                    transition: "color 0.2s",
                  }}>{s.num} {s.title.split("—")[0]}</div>
                  <div style={{ fontSize: 9, color: i === active ? s.accent : "#1e293b", fontFamily: "'Outfit',sans-serif", transition: "color 0.3s" }}>
                    {s.subtitle}
                  </div>
                </div>
              </div>
            </div>
          ))}
          {/* Progress */}
          <div style={{ padding: "12px 14px", borderTop: "1px solid #10131c", marginTop: 8 }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 9, color: "#334155", fontFamily: "'Outfit',sans-serif", marginBottom: 4 }}>
              <span>Progress</span>
              <span>{active + 1}/{SECTIONS.length}</span>
            </div>
            <div style={{ height: 3, background: "#111520", borderRadius: 2, overflow: "hidden" }}>
              <div style={{ height: "100%", width: `${((active + 1) / SECTIONS.length) * 100}%`, background: section.accent, borderRadius: 2, transition: "all 0.4s ease" }} />
            </div>
          </div>
        </div>

        {/* MIDDLE: Code + Diagram */}
        <div style={{ borderRight: "1px solid #10131c", display: "flex", flexDirection: "column" }}>
          {/* Code View */}
          <div style={{ flex: 1, padding: "14px 16px", overflowY: "auto" }}>
            <div style={{ fontFamily: "'Outfit',sans-serif", fontSize: 9, color: "#334155", fontWeight: 600, letterSpacing: "0.12em", textTransform: "uppercase", marginBottom: 8 }}>
              Source Code — {section.title}
            </div>
            <pre style={{ fontSize: 11.5, lineHeight: 1.75 }}>
              {section.code.split("\n").map((line, i) => {
                let hl = null;
                for (const h of section.highlights) {
                  if (i >= h.lines[0] && i <= (h.lines[1] ?? h.lines[0])) { hl = h; break; }
                }
                return (
                  <div key={i} style={{
                    padding: "1px 10px",
                    background: hl ? hl.color + "0c" : "transparent",
                    borderLeft: hl ? `2.5px solid ${hl.color}` : "2.5px solid transparent",
                    color: hl ? hl.color + "dd" : "#2d333b",
                    transition: "all 0.3s",
                    borderRadius: 1,
                  }}>
                    <span style={{ color: "#1a1f2e", marginRight: 8, fontSize: 9, display: "inline-block", width: 14, textAlign: "right" }}>{i}</span>
                    {line || " "}
                  </div>
                );
              })}
            </pre>
            {/* Color legend */}
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
              {section.highlights.map((h, i) => (
                <div key={i} style={{ display: "flex", alignItems: "center", gap: 4 }}>
                  <div style={{ width: 8, height: 8, borderRadius: 2, background: h.color }} />
                  <span style={{ fontSize: 9, color: "#4b5563", fontFamily: "'Outfit',sans-serif" }}>{h.label}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Visual Diagram */}
          <div style={{ borderTop: "1px solid #10131c", padding: "14px 16px", minHeight: 140 }}>
            <div style={{ fontFamily: "'Outfit',sans-serif", fontSize: 9, color: "#334155", fontWeight: 600, letterSpacing: "0.12em", textTransform: "uppercase", marginBottom: 8 }}>
              Visual — {section.title}
            </div>
            <div className="anim-in" key={active}>
              {getDiagram(section.diagram)}
            </div>
          </div>
        </div>

        {/* RIGHT: Explanation + Deep Dive */}
        <div style={{ overflowY: "auto", padding: "16px 18px" }} ref={detailRef}>
          <div className="anim-in" key={active}>
            {/* Section title */}
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
              <div style={{
                fontSize: 11, fontWeight: 700, letterSpacing: "0.08em",
                color: section.accent, fontFamily: "'Outfit',sans-serif",
                background: section.accent + "12", padding: "3px 10px", borderRadius: 4,
              }}>{section.num}</div>
              <div>
                <div style={{ fontFamily: "'Outfit',sans-serif", fontSize: 16, fontWeight: 700, color: "#f0f6fc" }}>
                  {section.title}
                </div>
                <div style={{ fontFamily: "'Outfit',sans-serif", fontSize: 11, color: "#334155" }}>
                  {section.subtitle}
                </div>
              </div>
            </div>

            {/* Main explanation */}
            <div style={{
              fontFamily: "'Source Serif 4',Georgia,serif",
              fontSize: 13.5, lineHeight: 1.8, color: "#8b949e",
              marginBottom: 18,
              paddingBottom: 16,
              borderBottom: "1px solid #10131c",
            }}>
              {section.explanation}
            </div>

            {/* Deep dive cards */}
            <div style={{
              fontFamily: "'Outfit',sans-serif", fontSize: 10, color: section.accent,
              fontWeight: 600, letterSpacing: "0.1em", textTransform: "uppercase", marginBottom: 10,
            }}>
              Deep Dive ({section.deepDive.length} topics) — click to expand
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {section.deepDive.map((d, i) => {
                const isOpen = expandedDetail === i;
                return (
                  <div key={i} className="detail-card"
                    onClick={() => setExpandedDetail(isOpen ? null : i)}
                    style={{
                      borderColor: isOpen ? section.accent + "40" : "#12161f",
                      background: isOpen ? section.accent + "06" : "#0a0d16",
                    }}>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <div style={{
                          width: 18, height: 18, borderRadius: 4,
                          background: section.accent + "18", border: `1px solid ${section.accent}30`,
                          display: "flex", alignItems: "center", justifyContent: "center",
                          fontSize: 9, fontWeight: 700, color: section.accent,
                        }}>{i + 1}</div>
                        <span style={{
                          fontFamily: "'Outfit',sans-serif", fontSize: 12, fontWeight: 600,
                          color: isOpen ? "#f0f6fc" : "#8b949e",
                          transition: "color 0.2s",
                        }}>{d.title}</span>
                      </div>
                      <span style={{ fontSize: 10, color: "#334155", transition: "transform 0.2s", transform: isOpen ? "rotate(90deg)" : "none" }}>▸</span>
                    </div>
                    {isOpen && (
                      <div className="anim-in" style={{
                        marginTop: 10, paddingTop: 10,
                        borderTop: `1px solid ${section.accent}15`,
                        fontFamily: "'Source Serif 4',Georgia,serif",
                        fontSize: 12.5, lineHeight: 1.75, color: "#7c85a3",
                      }}>
                        {d.desc}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Kernel call chain (where applicable) */}
            {(section.id === "socket" || section.id === "attach" || section.id === "recv-loop") && (
              <div style={{
                marginTop: 18, padding: "12px 14px", borderRadius: 8,
                background: "#080b14", border: "1px solid #10131c",
              }}>
                <div style={{ fontFamily: "'Outfit',sans-serif", fontSize: 10, color: "#334155", fontWeight: 600, letterSpacing: "0.1em", textTransform: "uppercase", marginBottom: 8 }}>
                  Kernel Call Chain
                </div>
                <div style={{ fontFamily: "inherit", fontSize: 10.5, color: "#4b5563", lineHeight: 1.8 }}>
                  {section.id === "socket" && (
                    <>
                      <span style={{ color: "#6366f1" }}>socket()</span> → sys_socket() → __sys_socket() → sock_create() → <span style={{ color: "#38bdf8" }}>packet_create()</span>
                      <br />→ alloc struct sock → register in packet protocol family → return fd
                    </>
                  )}
                  {section.id === "attach" && (
                    <>
                      <span style={{ color: "#ef4444" }}>setsockopt()</span> → sys_setsockopt() → sock_setsockopt()
                      <br />→ <span style={{ color: "#38bdf8" }}>sk_attach_filter()</span> → copy_from_user()
                      <br />→ <span style={{ color: "#f59e0b" }}>sk_chk_filter()</span> [verify] → sk→sk_filter = filter
                    </>
                  )}
                  {section.id === "recv-loop" && (
                    <>
                      <span style={{ color: "#22c55e" }}>recv()</span> → sys_recvfrom() → sock_recvmsg() → packet_recvmsg()
                      <br />→ skb_recv_datagram() → [sleep if queue empty]
                      <br />→ <span style={{ color: "#38bdf8" }}>copy_to_user()</span>(buf, skb→data, len) → return n
                    </>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
