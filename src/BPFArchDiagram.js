import { useState, useEffect, useRef } from "react";

// ═══════════════════════════════════════════════════════════════
// SECTION DATA
// ═══════════════════════════════════════════════════════════════

const S = [
{
  id:"arch", num:"00", title:"System Architecture Map", tag:"WHERE EVERYTHING LIVES", accent:"#e0a4ff",
  body:`Before any code runs, let's see where every component physically resides in the system. This is the most important mental model to have — understanding the boundary between userspace and kernel space is key to understanding BPF.`,
  points:[
    { t:"Your C program (pktmon.c)", desc:"Lives in USERSPACE. The compiled binary runs as a normal process with its own virtual memory space. It cannot directly touch kernel memory, hardware, or other processes' memory. It must use syscalls to request anything from the kernel.", zone:"user" },
    { t:"sock_filter code[] array", desc:"The 8 BPF instructions are initially just data sitting on your program's STACK in userspace memory. They're plain C structs — 8 bytes each, 64 bytes total. The kernel hasn't seen them yet. They exist only in your process's address space.", zone:"user" },
    { t:"socket() file descriptor", desc:"The integer 'sock' (e.g. fd=3) lives in userspace, but it's just a HANDLE — a reference number. The actual socket object (struct sock, receive queue, buffer pointers) lives in KERNEL memory. The fd is your ticket to access it via syscalls.", zone:"boundary" },
    { t:"BPF bytecode (after attach)", desc:"After setsockopt(SO_ATTACH_FILTER), the kernel COPIES your bytecode into its own kmalloc'd memory. The BPF program now lives in KERNEL space, attached to sk→sk_filter. Your userspace copy becomes irrelevant — the kernel has its own.", zone:"kernel" },
    { t:"sk_buff (packet data)", desc:"Every packet in the Linux kernel is wrapped in struct sk_buff. This lives entirely in KERNEL memory — allocated by the network driver when the NIC delivers a frame. BPF reads directly from skb→data. Userspace never sees this until recv() copies it out.", zone:"kernel" },
    { t:"Network Interface Card", desc:"The physical NIC sits in HARDWARE. It receives electrical/optical signals, converts them to digital frames, and uses DMA (Direct Memory Access) to write packet data directly into kernel ring buffers. The CPU is interrupted (or polled via NAPI) to process them.", zone:"hw" },
    { t:"recv() buffer buf[65535]", desc:"Your 65KB buffer is stack-allocated in USERSPACE. When recv() succeeds, the kernel's copy_to_user() copies bytes from the kernel sk_buff across the boundary into this buffer. This is the only moment packet data crosses into userspace.", zone:"user" },
    { t:"BPF Verifier (sk_chk_filter)", desc:"Runs inside the KERNEL during setsockopt(). It validates your bytecode: checks opcodes, jump targets, termination. If verification fails, the syscall returns -EINVAL and your filter is rejected. The verifier is the security gate.", zone:"kernel" },
  ]
},
{
  id:"socket", num:"01", title:"Socket Creation", tag:"USERSPACE → KERNEL SYSCALL", accent:"#818cf8",
  body:`socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)) is the first syscall. Your process asks the kernel to create a raw packet socket. The kernel allocates internal structures and returns a file descriptor — your handle to this kernel object.`,
  points:[
    { t:"AF_PACKET — Layer 2 access", desc:"Unlike AF_INET (which gives you parsed TCP/UDP data), AF_PACKET taps directly into the data link layer. The kernel calls packet_create() in net/packet/af_packet.c, allocating a struct packet_sock. You get raw ethernet frames — the same bytes the NIC received.", zone:"kernel" },
    { t:"SOCK_RAW — full frame", desc:"Includes the 14-byte ethernet header (6B dst MAC + 6B src MAC + 2B EtherType). SOCK_DGRAM would strip it. We need SOCK_RAW because our BPF filter reads offset 12 (EtherType), which is part of the ethernet header.", zone:"kernel" },
    { t:"htons(ETH_P_ALL) — all protocols", desc:"ETH_P_ALL (0x0003) tells the kernel to deliver frames for every EtherType. htons() converts from host byte order (little-endian on x86) to network byte order (big-endian). Without this, the kernel receives a garbled protocol number.", zone:"kernel" },
    { t:"File descriptor returned", desc:"The kernel creates struct socket → struct sock → empty sk_receive_queue, then maps this to a file descriptor (e.g. fd=3) in your process's fd table. The integer 3 lives in userspace; everything it points to lives in the kernel.", zone:"boundary" },
    { t:"No filter yet", desc:"At this moment, the socket has NO BPF filter. sk→sk_filter is NULL. The kernel will deliver EVERY packet from EVERY interface to this socket's receive queue. On a busy network, thousands of irrelevant packets per second would flood through.", zone:"kernel" },
  ]
},
{
  id:"bind", num:"02", title:"Interface Binding", tag:"NARROWING THE SCOPE", accent:"#22d3ee",
  body:`bind() with sockaddr_ll restricts the socket to a single network interface. Without this, the socket captures from ALL interfaces — eth0, wlan0, lo, docker0, everything. Binding focuses the capture.`,
  points:[
    { t:"struct sockaddr_ll", desc:"The link-layer socket address: sll_family=AF_PACKET, sll_protocol=htons(ETH_P_ALL), sll_ifindex=interface number. The = {0} zero-initialization is critical — uninitialized padding could confuse the kernel.", zone:"user" },
    { t:"if_nametoindex(\"eth0\")", desc:"Converts human-readable interface name to the kernel's numeric index. Reads /sys/class/net/<name>/ifindex. Returns 0 if not found. The kernel identifies interfaces by index, not by name.", zone:"boundary" },
    { t:"bind() syscall", desc:"Calls packet_bind() in kernel. Stores sll_ifindex in the socket's internal state. Now packet_rcv() only delivers frames arriving on this specific interface — other NICs' traffic is ignored for this socket.", zone:"kernel" },
  ]
},
{
  id:"bpf-def", num:"03", title:"BPF Filter Definition", tag:"USERSPACE MEMORY", accent:"#fbbf24",
  body:`The 8-instruction BPF program is defined as a C array of struct sock_filter on your stack. Right now it's just data in userspace memory — 64 bytes of bytecode that the kernel hasn't seen yet.`,
  points:[
    { t:"[0] ldh [12] — Load EtherType", desc:"BPF_LD|BPF_H|BPF_ABS, 12 → Load 2 bytes (halfword) from absolute packet offset 12 into accumulator A. Offset 12 in an ethernet frame = the EtherType field (after 6B dst MAC + 6B src MAC). This reads what protocol the frame carries.", zone:"user" },
    { t:"[1] jeq #0x0800 — IPv4 check", desc:"If A == 0x0800 (IPv4), fall through (jt=0). If not, jump +5 instructions to [7] DROP. This single check rejects ARP (0x0806), IPv6 (0x86DD), VLAN (0x8100), LLDP (0x88CC) — anything that isn't IPv4.", zone:"user" },
    { t:"[2] ldb [23] — Load IP Protocol", desc:"BPF_LD|BPF_B|BPF_ABS, 23 → Load 1 byte from offset 23. The IP header starts at byte 14. The Protocol field is at byte 9 of the IP header. 14 + 9 = 23. This tells us TCP(6), UDP(17), ICMP(1), etc.", zone:"user" },
    { t:"[3] jeq #1 — ICMP check", desc:"If A == 1 (ICMP), fall through. Else jump +3 to [7] DROP. This rejects ALL TCP, UDP, IGMP, GRE, ESP, OSPF — only ICMP survives past this checkpoint.", zone:"user" },
    { t:"[4] ld [30] — Load Dest IP", desc:"BPF_LD|BPF_W|BPF_ABS, 30 → Load 4 bytes (word) from offset 30. This is the destination IP address. 14 (eth header) + 16 (offset of daddr in IP header) = 30. Note: BPF_W loads a full 32-bit word, unlike BPF_H (16-bit) or BPF_B (8-bit).", zone:"user" },
    { t:"[5] jeq #0x0AC5E20A — IP match", desc:"10.197.226.10 in hex: 0x0A=10, 0xC5=197, 0xE2=226, 0x0A=10 → 0x0AC5E20A in network byte order. If match, fall through to ACCEPT. If not, jump +1 to DROP. Only ICMP packets TO this specific IP survive.", zone:"user" },
    { t:"[6] ret #65535 — ACCEPT", desc:"Return 0xFFFF = pass up to 65535 bytes to userspace. The full packet reaches recv().", zone:"user" },
    { t:"[7] ret #0 — DROP", desc:"Return 0 = pass 0 bytes = drop. kfree_skb() frees the packet. Socket never notified. recv() stays asleep.", zone:"user" },
  ]
},
{
  id:"attach", num:"04", title:"Filter Attachment", tag:"THE CRITICAL BOUNDARY CROSSING", accent:"#f43f5e",
  body:`setsockopt(SO_ATTACH_FILTER) is the most important moment in the program. It copies BPF bytecode from userspace into kernel memory, verifies it for safety, and activates it. After this, every packet must pass BPF before reaching the socket.`,
  points:[
    { t:"sock_fprog wrapper", desc:"struct sock_fprog = { .len = 8, .filter = code }. Bundles the instruction count with a pointer to the array. The kernel needs both — C arrays don't carry their own length. This struct lives on your stack in userspace.", zone:"user" },
    { t:"Step 1: copy_from_user()", desc:"The kernel copies sock_fprog from userspace, then copies 8 × 8 = 64 bytes of bytecode into kmalloc'd kernel memory. Userspace memory is NOT directly accessible to the kernel — explicit copy is mandatory for security. Your original array becomes irrelevant after this.", zone:"boundary" },
    { t:"Step 2: sk_chk_filter() — Verifier", desc:"The kernel walks every instruction checking: all opcodes valid, all jumps land on valid instruction indices, last instruction is a return (guarantees termination), no backward jumps (prevents loops), memory offsets in bounds. If ANY check fails → returns -EINVAL, filter rejected.", zone:"kernel" },
    { t:"Step 3: sk→sk_filter = filter", desc:"The verified bytecode is stored in the socket's sk_filter pointer. Any old filter is freed. From this EXACT instant, every incoming packet for this socket must pass through sk_filter() before being queued. The transition is atomic — no packets slip through unfiltered.", zone:"kernel" },
    { t:"Security model", desc:"The verifier is the security boundary. It guarantees: no kernel crash possible, no arbitrary memory access, no infinite execution, no sandbox escape. Even root's BPF programs get verified — the kernel trusts NOTHING from userspace.", zone:"kernel" },
  ]
},
{
  id:"pkt-arrive", num:"05", title:"Packet Arrives at NIC", tag:"HARDWARE → KERNEL", accent:"#f97316",
  body:`A ping packet arrives at the physical network interface. The NIC hardware converts it to digital data and notifies the kernel. The packet begins its journey up through the network stack — where BPF waits.`,
  points:[
    { t:"Physical signal → digital frame", desc:"The NIC receives electrical signals (copper) or light pulses (fiber). Its hardware DSP decodes the physical layer, extracts the ethernet frame, validates the FCS (frame check sequence). Bad frames are dropped in hardware — they never reach the kernel.", zone:"hw" },
    { t:"DMA to ring buffer", desc:"The NIC uses Direct Memory Access to write the frame bytes directly into a pre-allocated kernel ring buffer — no CPU involvement. This is zero-copy at the hardware level. The NIC then triggers a hardware interrupt (or the kernel polls via NAPI).", zone:"kernel" },
    { t:"sk_buff creation", desc:"The network driver allocates struct sk_buff — the kernel's universal packet container. It wraps the raw frame data with metadata: arrival timestamp, interface index, protocol hints, pointers to each protocol layer header. Every packet in Linux is an sk_buff.", zone:"kernel" },
    { t:"netif_receive_skb()", desc:"The main kernel entry point for received packets. It runs in softirq context (high priority, no sleeping). The packet is delivered to registered protocol handlers — including AF_PACKET sockets like ours.", zone:"kernel" },
    { t:"packet_rcv() → sk_filter()", desc:"For our AF_PACKET socket, packet_rcv() is called. Before queueing anything, it calls sk_filter(sk, skb) — this is where YOUR BPF program executes. The packet's fate is decided in the next microseconds.", zone:"kernel" },
  ]
},
{
  id:"bpf-exec", num:"06", title:"BPF Execution", tag:"KERNEL — THE DECISION POINT", accent:"#eab308",
  body:`The kernel's BPF virtual machine executes your 8 instructions against the packet's raw bytes. It reads specific offsets from skb→data, compares values, and returns a verdict. This runs in softirq context — nanoseconds per packet, no sleeping allowed.`,
  points:[
    { t:"Checkpoint 1: EtherType", desc:"ldh [12] reads bytes 12-13 from the packet (skb→data + 12). For an ICMP ping to 10.197.226.10, this returns 0x0800 (IPv4). The jeq passes → continue. An ARP packet would return 0x0806 → jump to DROP. An IPv6 packet: 0x86DD → DROP.", zone:"kernel" },
    { t:"Checkpoint 2: IP Protocol", desc:"ldb [23] reads byte 23 from the packet. For ICMP, this returns 1. The jeq passes → continue. A TCP packet would return 6 → DROP. UDP: 17 → DROP. Only ICMP (protocol 1) survives this gate.", zone:"kernel" },
    { t:"Checkpoint 3: Destination IP", desc:"ld [30] reads 4 bytes at offset 30 — the destination IP address. For a packet to 10.197.226.10, this returns 0x0AC5E20A. The jeq matches → fall through to ACCEPT. A ping to 8.8.8.8 (0x08080808) would NOT match → DROP.", zone:"kernel" },
    { t:"Verdict returned", desc:"The BPF program returns either 65535 (ACCEPT — pass full packet) or 0 (DROP — discard). This return value goes back to sk_filter(), which decides the packet's fate. Total execution: ~50-200 nanoseconds.", zone:"kernel" },
  ]
},
{
  id:"verdict", num:"07", title:"Accept or Drop", tag:"KERNEL PACKET FATE", accent:"#10b981",
  body:`Based on BPF's return value, the kernel either queues the packet for your application or silently destroys it. This is the fork in the road — and it happens entirely inside kernel space.`,
  points:[
    { t:"ACCEPT path (ret 65535)", desc:"sk_filter() returns > 0. The kernel: (1) clones the sk_buff with skb_clone(), (2) trims it to 65535 bytes with skb_trim(), (3) appends to sk→sk_receive_queue with skb_queue_tail(), (4) wakes up your blocked recv() via sk→sk_data_ready(). The packet now waits in kernel memory for your process.", zone:"kernel" },
    { t:"DROP path (ret 0)", desc:"sk_filter() returns 0. The kernel calls kfree_skb(skb) — the packet's memory is freed immediately. No queue insertion. No wakeup. No signal. Your recv() stays peacefully asleep, completely unaware this packet existed. Cost: nearly zero.", zone:"kernel" },
    { t:"What gets dropped in our filter", desc:"ALL TCP traffic (any port, any IP). ALL UDP traffic (DNS, DHCP, everything). ALL ICMP to other IPs. ALL ARP broadcasts. ALL IPv6 neighbor discovery. ALL LLDP, STP, VLAN frames. ONLY ICMP packets to 10.197.226.10 survive.", zone:"kernel" },
    { t:"Why this is efficient", desc:"Dropped packets never cross the kernel-userspace boundary. No copy_to_user(), no context switch, no cache pollution in your application. On a 10Gbps link with millions of packets/sec, BPF drops the irrelevant 99.99% in nanoseconds, and your app only processes the handful that match.", zone:"kernel" },
  ]
},
{
  id:"recv", num:"08", title:"recv() — Packet Reaches Userspace", tag:"KERNEL → USERSPACE", accent:"#34d399",
  body:`recv() blocks until a BPF-accepted ICMP packet arrives. The kernel copies packet bytes from its sk_buff across the boundary into your userspace buffer. Your process wakes up, parses the raw bytes using struct pointer overlays, and prints the summary.`,
  points:[
    { t:"Blocking recv()", desc:"recv(sock, buf, 65535, 0) calls sys_recvfrom() → sock_recvmsg() → packet_recvmsg(). If sk_receive_queue is empty, your process enters a wait queue and SLEEPS. The CPU does other work. Zero CPU consumed while waiting.", zone:"boundary" },
    { t:"copy_to_user()", desc:"When a BPF-accepted packet is queued, sk_data_ready() wakes your process. The kernel runs copy_to_user(buf, skb→data, len) — copying raw packet bytes from kernel memory into your buf[65535] in userspace. This is the ONLY moment data crosses the boundary.", zone:"boundary" },
    { t:"Struct pointer overlays", desc:"(struct ethhdr *)buf reads the ethernet header. (struct iphdr *)(buf + 14) reads the IP header. (buf + ETH_HLEN + ip_hlen) reaches the ICMP header. No data is copied — you're interpreting the same buffer bytes through different struct lenses.", zone:"user" },
    { t:"EINTR handling", desc:"When Ctrl+C fires during recv(), SIGINT interrupts the syscall. recv() returns -1 with errno=EINTR. The code checks this, does 'continue' to re-check while(running), sees running=0, and exits cleanly. Without this, Ctrl+C would appear as a fatal error.", zone:"user" },
  ]
},
{
  id:"ebpf", num:"09", title:"Bridge to eBPF", tag:"THE EVOLUTION", accent:"#a78bfa",
  body:`Classic BPF (cBPF) works, but it was designed in 1992 for simple packet filtering. eBPF (extended BPF), introduced in Linux 3.18 (2014) and massively expanded since, is a complete revolution — a general-purpose in-kernel virtual machine that can do everything cBPF does and orders of magnitude more.`,
  points:[
    { t:"cBPF limitations we just hit", desc:"Our filter HARDCODES offset 36 for TCP ports — assumes 20-byte IP header (no options). We can only filter packets — can't modify, redirect, or generate them. Only 2 registers (A and X). No function calls. No persistent state between packets. No maps, no shared data. Attach only to sockets.", zone:"user" },
    { t:"eBPF register expansion", desc:"eBPF has 11 64-bit registers (R0-R10) vs cBPF's 2 (A, X). 64-bit operations native. This alone makes programs far more expressive — you can hold multiple values simultaneously, work with 64-bit pointers, and do complex computations without constant load/store juggling.", zone:"kernel" },
    { t:"eBPF Maps — persistent state", desc:"eBPF programs can create maps (hash tables, arrays, ring buffers, LRU caches) that persist across packet invocations. You could count ICMP packets per source IP, track ping latency distributions, or build rate limiters — impossible with cBPF's stateless model.", zone:"kernel" },
    { t:"eBPF helper functions", desc:"eBPF programs can call kernel helper functions: bpf_get_current_pid_tgid(), bpf_ktime_get_ns(), bpf_skb_load_bytes(), bpf_redirect(), bpf_perf_event_output(). These provide safe access to kernel data that cBPF could never touch.", zone:"kernel" },
    { t:"XDP — eXpress Data Path", desc:"eBPF can attach at XDP hooks — BEFORE the kernel even allocates an sk_buff. Filtering at XDP runs on the raw NIC ring buffer, achieving 10-26 million packets/second. Our cBPF filter runs after sk_buff allocation, which is much slower.", zone:"hw" },
    { t:"Beyond packets — system-wide", desc:"eBPF isn't limited to networking. It hooks into: tracepoints (system-wide observability), kprobes (any kernel function), uprobes (any userspace function), cgroup (container resource control), LSM (security policies), scheduler (CPU scheduling). BPF started as packet filter; eBPF became the kernel's universal extension mechanism.", zone:"kernel" },
    { t:"eBPF verifier evolution", desc:"The eBPF verifier is exponentially more sophisticated. It tracks register value ranges, proves pointer safety, prevents use-after-free, bounds-checks every memory access, limits program complexity (1M instructions max), and enforces type safety. It's a static analyzer that formally proves your program is safe before the kernel runs it.", zone:"kernel" },
    { t:"Our filter in eBPF (conceptual)", desc:"In eBPF with XDP, our ICMP filter would: (1) attach at the NIC driver level (before sk_buff allocation), (2) use an eBPF map to track per-source-IP ping counts, (3) potentially respond to pings directly from XDP (without going through the full network stack), (4) export stats to userspace via a ring buffer. All kernel-side, all verified, all at line-rate.", zone:"kernel" },
  ]
},
];

const ZONE_META = {
  hw:       { label: "HARDWARE",  color: "#f97316", bg: "#f9731608", icon: "⚡" },
  kernel:   { label: "KERNEL",    color: "#38bdf8", bg: "#38bdf808", icon: "⚙️" },
  boundary: { label: "BOUNDARY",  color: "#eab308", bg: "#eab30808", icon: "↕️" },
  user:     { label: "USERSPACE", color: "#a78bfa", bg: "#a78bfa08", icon: "📱" },
};

// ═══════════════════════════════════════════════════════════════
// COMPONENTS
// ═══════════════════════════════════════════════════════════════

const ZoneBadge = ({ zone }) => {
  const z = ZONE_META[zone];
  return (
    <span style={{
      fontSize: 8, fontWeight: 700, letterSpacing: ".1em",
      padding: "2px 7px", borderRadius: 3,
      background: z.color + "18", border: `1px solid ${z.color}30`,
      color: z.color, textTransform: "uppercase", whiteSpace: "nowrap",
    }}>{z.icon} {z.label}</span>
  );
};

function ArchDiagram({ activePoint, section }) {
  const isArch = section.id === "arch";
  const isEbpf = section.id === "ebpf";

  const layers = [
    {
      zone: "user", label: "USERSPACE", sub: "Process virtual memory",
      items: isEbpf
        ? ["pktmon.c binary", "sock_filter[] (initial)", "buf[65535]", "bpf() syscall", "libbpf / BCC tools"]
        : ["pktmon.c binary", "sock_filter code[8]", "struct sock_fprog", "buf[65535] recv buffer", "fd = 3 (handle only)"],
    },
    {
      zone: "boundary", label: "SYSCALL BOUNDARY", sub: "User ↔ Kernel transition",
      items: isEbpf
        ? ["bpf() syscall", "setsockopt()", "recv() / perf_event_read()"]
        : ["socket()", "bind()", "setsockopt(SO_ATTACH_FILTER)", "recv()"],
    },
    {
      zone: "kernel", label: "KERNEL SPACE", sub: "Ring 0 — privileged memory",
      items: isEbpf
        ? ["eBPF VM (JIT compiled)", "eBPF Maps (hash/array/ring)", "eBPF Verifier (static analysis)", "sk_buff / XDP frame", "sk_receive_queue", "helper functions"]
        : ["struct sock + sk_filter", "BPF bytecode (kmalloc'd)", "sk_chk_filter() verifier", "sk_buff packet data", "sk_receive_queue", "copy_to_user()"],
    },
    {
      zone: "hw", label: "HARDWARE", sub: "Physical NIC + DMA",
      items: isEbpf
        ? ["NIC + DMA ring buffer", "XDP hook (pre-sk_buff!)", "AF_XDP zero-copy", "Hardware offload (some NICs)"]
        : ["NIC receives frames", "DMA → ring buffer", "Hardware IRQ / NAPI poll"],
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
      {layers.map((layer, li) => {
        const zm = ZONE_META[layer.zone];
        const hasActive = activePoint !== null && section.points[activePoint]?.zone === layer.zone;
        return (
          <div key={li}>
            {li > 0 && (
              <div style={{ display: "flex", justifyContent: "center", height: 18, position: "relative" }}>
                <div style={{ width: 1.5, height: "100%", background: hasActive ? zm.color + "60" : "#1a1f2e" }} />
                <div style={{ position: "absolute", top: "50%", transform: "translateY(-50%)", right: "30%", fontSize: 8, color: "#2a2f3a", fontStyle: "italic" }}>
                  {li === 1 ? "syscalls cross here" : li === 2 ? "kernel manages" : "interrupts"}
                </div>
              </div>
            )}
            <div style={{
              padding: "10px 12px", borderRadius: 8,
              background: hasActive ? zm.color + "0a" : "#0b0e15",
              border: `1px solid ${hasActive ? zm.color + "30" : "#111520"}`,
              transition: "all .4s",
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
                <span style={{ fontSize: 12 }}>{zm.icon}</span>
                <span style={{ fontSize: 9, fontWeight: 700, color: zm.color, letterSpacing: ".1em" }}>{layer.label}</span>
                <span style={{ fontSize: 9, color: "#2a2f3a" }}>{layer.sub}</span>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                {layer.items.map((item, ii) => (
                  <span key={ii} style={{
                    fontSize: 9.5, padding: "3px 8px", borderRadius: 4,
                    background: zm.color + "0c", border: `1px solid ${zm.color}20`,
                    color: zm.color + "cc",
                  }}>{item}</span>
                ))}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function BPFFlowDiagram() {
  const steps = [
    { l: "[0] ldh [12]", d: "EtherType", c: "#60a5fa" },
    { l: "[1] jeq 0x0800", d: "IPv4?", c: "#60a5fa", branch: true },
    { l: "[2] ldb [23]", d: "Protocol", c: "#4ade80" },
    { l: "[3] jeq #1", d: "ICMP?", c: "#4ade80", branch: true },
    { l: "[4] ld [30]", d: "Dest IP", c: "#fbbf24" },
    { l: "[5] jeq 0x0AC5E20A", d: "10.197.226.10?", c: "#fbbf24", branch: true },
    { l: "[6] ret 65535", d: "✓ ACCEPT", c: "#22c55e", terminal: true },
    { l: "[7] ret 0", d: "✗ DROP", c: "#ef4444", terminal: true },
  ];
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
      {steps.map((s, i) => (
        <div key={i} style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <span style={{ fontSize: 10, color: s.c, fontWeight: 600, width: 140, fontFamily: "monospace" }}>{s.l}</span>
          <span style={{ fontSize: 10, color: "#6b7280", flex: 1 }}>{s.d}</span>
          {s.branch && <span style={{ fontSize: 8, color: "#4b5563" }}>YES↓ NO→[7]</span>}
          {s.terminal && <span style={{
            fontSize: 8, padding: "1px 6px", borderRadius: 3,
            background: s.c + "15", color: s.c, border: `1px solid ${s.c}30`,
          }}>{i === 6 ? "→ recv()" : "→ kfree_skb()"}</span>}
        </div>
      ))}
    </div>
  );
}

function EbpfComparison() {
  const rows = [
    { f: "Registers", cbpf: "2 (A, X) 32-bit", ebpf: "11 (R0-R10) 64-bit", better: true },
    { f: "Instruction set", cbpf: "~30 opcodes", ebpf: "100+ opcodes + JIT", better: true },
    { f: "Persistent state", cbpf: "None", ebpf: "Maps (hash, array, ring, LRU)", better: true },
    { f: "Helper functions", cbpf: "None", ebpf: "100+ kernel helpers", better: true },
    { f: "Attach points", cbpf: "Sockets only", ebpf: "XDP, TC, kprobe, tracepoint, LSM...", better: true },
    { f: "Packet modify", cbpf: "Cannot", ebpf: "Full rewrite + redirect", better: true },
    { f: "Performance", cbpf: "Good (interpreted)", ebpf: "Extreme (JIT to native)", better: true },
    { f: "Max program", cbpf: "4096 instructions", ebpf: "1M instructions", better: true },
    { f: "Verifier", cbpf: "Basic (jump checks)", ebpf: "Advanced (value tracking, type safety)", better: true },
    { f: "Ecosystem", cbpf: "tcpdump, raw setsockopt", ebpf: "libbpf, BCC, bpftrace, Cilium, Falco", better: true },
  ];
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <div style={{ display: "flex", gap: 4, marginBottom: 4 }}>
        <span style={{ flex: 1.2, fontSize: 8, color: "#4b5563", fontWeight: 700 }}>FEATURE</span>
        <span style={{ flex: 1.5, fontSize: 8, color: "#64748b", fontWeight: 700 }}>cBPF (our code)</span>
        <span style={{ flex: 2, fontSize: 8, color: "#a78bfa", fontWeight: 700 }}>eBPF</span>
      </div>
      {rows.map((r, i) => (
        <div key={i} style={{ display: "flex", gap: 4, alignItems: "center", padding: "2px 0" }}>
          <span style={{ flex: 1.2, fontSize: 9.5, color: "#4b5563" }}>{r.f}</span>
          <span style={{ flex: 1.5, fontSize: 9.5, color: "#52525b" }}>{r.cbpf}</span>
          <span style={{ flex: 2, fontSize: 9.5, color: "#a78bfa", fontWeight: 500 }}>{r.ebpf}</span>
        </div>
      ))}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// MAIN COMPONENT
// ═══════════════════════════════════════════════════════════════

export default function BPFArchDiagram() {
  const [active, setActive] = useState(0);
  const [openPt, setOpenPt] = useState(null);
  const [playing, setPlaying] = useState(false);
  const timer = useRef(null);
  const rightRef = useRef(null);

  const sec = S[active];

  useEffect(() => {
    if (playing) {
      timer.current = setInterval(() => {
        setActive(s => {
          if (s >= S.length - 1) { setPlaying(false); return s; }
          return s + 1;
        });
      }, 5000);
      return () => clearInterval(timer.current);
    }
  }, [playing]);

  useEffect(() => { setOpenPt(null); }, [active]);
  useEffect(() => { if (rightRef.current) rightRef.current.scrollTop = 0; }, [active]);

  return (
    <div style={{ fontFamily: "'IBM Plex Mono','Fira Code',monospace", background: "#080a10", color: "#c9d1d9", minHeight: "100vh" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600;700&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:4px} ::-webkit-scrollbar-track{background:#080a10} ::-webkit-scrollbar-thumb{background:#1a1f2e;border-radius:2px}
        @keyframes fu{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
        @keyframes gp{0%,100%{box-shadow:0 0 6px var(--gc,#38bdf830)}50%{box-shadow:0 0 18px var(--gc,#38bdf860)}}
        .fu{animation:fu .3s ease both}
        .ni{cursor:pointer;padding:7px 12px;border-left:2.5px solid transparent;transition:all .2s}
        .ni:hover{background:rgba(255,255,255,.015)}
        .pc{cursor:pointer;padding:10px 12px;border-radius:6px;border:1px solid #111520;background:#0a0d14;transition:all .25s}
        .pc:hover{border-color:#1a1f2e}
      `}</style>

      {/* HEADER */}
      <div style={{ padding: "10px 16px", borderBottom: "1px solid #111520", display: "flex", alignItems: "center", justifyContent: "space-between", background: "#0a0d14" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ width: 30, height: 30, borderRadius: 6, background: `linear-gradient(135deg,${sec.accent},${sec.accent}80)`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14, transition: "all .4s" }}>
            {sec.id === "ebpf" ? "🚀" : sec.id === "arch" ? "🗺️" : "⚡"}
          </div>
          <div>
            <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontWeight:700, fontSize:13, color:"#e2e8f0" }}>
              BPF Architecture & Code Flow → eBPF Bridge
            </div>
            <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:9, color:"#2a2f3a" }}>
              ICMP filter for 10.197.226.10 · where everything lives · how it flows · what comes next
            </div>
          </div>
        </div>
        <div style={{ display: "flex", gap: 3 }}>
          <button onClick={() => { setActive(s => Math.max(0, s-1)); setPlaying(false); }}
            style={{ background:"#111520", border:"1px solid #1a1f2e", color:"#4b5563", padding:"3px 10px", borderRadius:4, cursor:"pointer", fontFamily:"inherit", fontSize:10 }}>◂</button>
          <button onClick={() => {
            if(playing) setPlaying(false);
            else { if(active >= S.length-1) setActive(0); setPlaying(true); }
          }} style={{ background:playing?"#ef4444":"#22c55e", border:"none", color:playing?"#fff":"#080a10", padding:"3px 12px", borderRadius:4, cursor:"pointer", fontFamily:"'IBM Plex Sans',sans-serif", fontSize:9, fontWeight:600 }}>
            {playing?"⏸":"⏵ Auto"}
          </button>
          <button onClick={() => { setActive(s => Math.min(S.length-1, s+1)); setPlaying(false); }}
            style={{ background:"#111520", border:"1px solid #1a1f2e", color:"#4b5563", padding:"3px 10px", borderRadius:4, cursor:"pointer", fontFamily:"inherit", fontSize:10 }}>▸</button>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "170px 1fr 1fr", minHeight: "calc(100vh - 50px)" }}>

        {/* LEFT NAV */}
        <div style={{ borderRight: "1px solid #111520", overflowY: "auto", paddingTop: 4 }}>
          {S.map((s, i) => (
            <div key={s.id} className="ni" onClick={() => { setActive(i); setPlaying(false); }}
              style={{
                borderLeftColor: i === active ? s.accent : "transparent",
                background: i === active ? s.accent + "08" : "transparent",
              }}>
              <div style={{ display:"flex", alignItems:"baseline", gap:5 }}>
                <span style={{ fontSize:8, color: i===active ? s.accent : "#1a1f2e", fontWeight:700 }}>{s.num}</span>
                <div>
                  <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:10, fontWeight: i===active?600:400, color: i===active?"#e2e8f0":"#3b4252", lineHeight:1.25 }}>{s.title}</div>
                  <div style={{ fontSize:7, color: i===active ? s.accent : "#141820", fontWeight:600, letterSpacing:".06em", marginTop:1 }}>{s.tag}</div>
                </div>
              </div>
            </div>
          ))}
          <div style={{ padding: "8px 12px", borderTop:"1px solid #111520", marginTop: 4 }}>
            <div style={{ height:2, background:"#111520", borderRadius:1 }}>
              <div style={{ height:"100%", width:`${((active+1)/S.length)*100}%`, background:sec.accent, borderRadius:1, transition:"all .4s" }} />
            </div>
            <div style={{ textAlign:"center", fontSize:8, color:"#1a1f2e", marginTop:3 }}>{active+1}/{S.length}</div>
          </div>
        </div>

        {/* MIDDLE — ARCHITECTURE DIAGRAM */}
        <div style={{ borderRight: "1px solid #111520", display: "flex", flexDirection: "column" }}>
          <div style={{ padding:"10px 14px", borderBottom:"1px solid #111520" }}>
            <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:8, color:"#1e293b", fontWeight:700, letterSpacing:".12em", textTransform:"uppercase" }}>
              {sec.id === "ebpf" ? "eBPF Architecture" : "System Architecture"} — {sec.title}
            </div>
          </div>
          <div style={{ flex: 1, padding:"12px 14px", overflowY: "auto" }}>
            <div className="fu" key={`arch-${active}`}>
              <ArchDiagram activePoint={openPt} section={sec} />
            </div>

            {/* BPF flow (shown for bpf-related sections) */}
            {["bpf-def","bpf-exec","attach"].includes(sec.id) && (
              <div style={{ marginTop: 14, padding:"10px 12px", borderRadius:6, background:"#0a0c10", border:"1px solid #111520" }}>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:8, color:"#fbbf24", fontWeight:700, letterSpacing:".1em", marginBottom:6 }}>BPF INSTRUCTION FLOW</div>
                <BPFFlowDiagram />
              </div>
            )}

            {/* eBPF comparison table */}
            {sec.id === "ebpf" && (
              <div style={{ marginTop: 14, padding:"10px 12px", borderRadius:6, background:"#0a0c10", border:"1px solid #111520" }}>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:8, color:"#a78bfa", fontWeight:700, letterSpacing:".1em", marginBottom:6 }}>cBPF vs eBPF COMPARISON</div>
                <EbpfComparison />
              </div>
            )}

            {/* Packet fate diagram (verdict section) */}
            {sec.id === "verdict" && (
              <div style={{ marginTop: 14, padding:"10px 12px", borderRadius:6, border:"1px solid #111520" }}>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:8, color:"#10b981", fontWeight:700, letterSpacing:".1em", marginBottom:6 }}>PACKET FATE FLOW</div>
                {[
                  { pkt:"ARP broadcast", r:"DROP", c:"#ef4444", at:"EtherType ≠ 0x0800" },
                  { pkt:"TCP SYN :443", r:"DROP", c:"#ef4444", at:"Protocol ≠ 1" },
                  { pkt:"UDP DNS :53", r:"DROP", c:"#ef4444", at:"Protocol ≠ 1" },
                  { pkt:"ICMP → 8.8.8.8", r:"DROP", c:"#ef4444", at:"DstIP ≠ 10.197.226.10" },
                  { pkt:"ICMP → 10.197.226.10", r:"ACCEPT", c:"#22c55e", at:"All 3 checks pass" },
                ].map((r,i) => (
                  <div key={i} style={{ display:"flex", alignItems:"center", gap:6, padding:"3px 0", fontSize:10 }}>
                    <span style={{ color:"#4b5563", width:120 }}>{r.pkt}</span>
                    <span style={{ color:"#2a2f3a" }}>→</span>
                    <span style={{ fontSize:9, color:"#6b7280", width: 130 }}>{r.at}</span>
                    <span style={{ color:"#2a2f3a" }}>→</span>
                    <span style={{ fontSize:9, fontWeight:600, padding:"1px 6px", borderRadius:3, background:r.c+"15", color:r.c, border:`1px solid ${r.c}30` }}>{r.r}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* RIGHT — EXPLANATION + DETAIL CARDS */}
        <div style={{ overflowY: "auto", padding: "12px 14px" }} ref={rightRef}>
          <div className="fu" key={active}>
            {/* Header */}
            <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:10 }}>
              <span style={{ fontSize:9, fontWeight:700, color:sec.accent, background:sec.accent+"15", padding:"2px 7px", borderRadius:3, fontFamily:"monospace" }}>{sec.num}</span>
              <div>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:14, fontWeight:700, color:"#f0f6fc" }}>{sec.title}</div>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:9, color:"#2a2f3a" }}>{sec.tag}</div>
              </div>
            </div>

            {/* Body */}
            <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:12.5, lineHeight:1.75, color:"#7c85a3", marginBottom:14, paddingBottom:12, borderBottom:"1px solid #111520" }}>
              {sec.body}
            </div>

            {/* Detail cards */}
            <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:8, color:sec.accent, fontWeight:700, letterSpacing:".1em", textTransform:"uppercase", marginBottom:8 }}>
              {sec.points.length} Detail{sec.points.length > 1 ? "s" : ""} — click to expand
            </div>
            <div style={{ display:"flex", flexDirection:"column", gap:6 }}>
              {sec.points.map((p, i) => {
                const open = openPt === i;
                const zm = ZONE_META[p.zone];
                return (
                  <div key={i} className="pc" onClick={() => setOpenPt(open ? null : i)}
                    style={{ borderColor: open ? sec.accent+"35" : "#111520", background: open ? sec.accent+"06" : "#0a0d14" }}>
                    <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", gap: 6 }}>
                      <div style={{ display:"flex", alignItems:"center", gap:6, flex:1, minWidth:0 }}>
                        <div style={{
                          width:16, height:16, borderRadius:3, flexShrink:0,
                          background:sec.accent+"18", border:`1px solid ${sec.accent}30`,
                          display:"flex", alignItems:"center", justifyContent:"center",
                          fontSize:8, fontWeight:700, color:sec.accent,
                        }}>{i+1}</div>
                        <span style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:11, fontWeight:600, color: open?"#f0f6fc":"#6b7280", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>{p.t}</span>
                      </div>
                      <div style={{ display:"flex", alignItems:"center", gap:4, flexShrink:0 }}>
                        <ZoneBadge zone={p.zone} />
                        <span style={{ fontSize:9, color:"#2a2f3a", transition:"transform .2s", transform: open?"rotate(90deg)":"none" }}>▸</span>
                      </div>
                    </div>
                    {open && (
                      <div className="fu" style={{
                        marginTop:8, paddingTop:8, borderTop:`1px solid ${sec.accent}12`,
                        fontFamily:"'IBM Plex Sans',sans-serif", fontSize:12, lineHeight:1.7, color:"#6b7280",
                      }}>
                        {p.desc}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* eBPF call-to-action at end */}
            {sec.id === "ebpf" && (
              <div style={{
                marginTop: 16, padding: "14px", borderRadius: 8,
                background: "linear-gradient(135deg, #a78bfa10, #ec489910)",
                border: "1px solid #a78bfa25",
              }}>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:13, fontWeight:700, color:"#e0d4ff", marginBottom:6 }}>
                  The evolution is clear
                </div>
                <div style={{ fontFamily:"'IBM Plex Sans',sans-serif", fontSize:11.5, color:"#7c73a8", lineHeight:1.7 }}>
                  Classic BPF gave us safe, in-kernel packet filtering — and our ICMP monitor proves the concept works beautifully. But eBPF takes this kernel-programmability idea and extends it to <em>everything</em>: networking at line-rate with XDP, observability with tracepoints, security with LSM hooks, and even CPU scheduling. The BPF filter we wrote is the foundation; eBPF is the skyscraper built on top of it. Tools like Cilium (Kubernetes networking), Falco (security), bpftrace (tracing), and Katran (load balancing) are all eBPF programs doing what our 8-instruction filter does — just at a vastly larger scale.
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
