# ⚡ BPF Packet Filtering Playground

### Kernel-Level Packet Filtering + Interactive Visualization UI

---

## 🚀 Overview

This project is a **deep dive into Linux networking internals** using:

* 🧠 **Classic BPF (C, raw sockets, kernel filtering)**
* 🌐 **Interactive React Visualization UI**
* 🔬 **Real packet capture + conceptual understanding**

---

## 🌐 Live Demo (React UI)

👉 **Try it here:**
🔗 https://adi3120.github.io/bpf-ui/

---

## 🧠 What is the React App?

The React app is a **visual learning and debugging interface** for BPF.

It helps you understand:

* How packets flow inside Linux
* How BPF instructions are executed
* What happens before `recv()` gets data
* Why packets are dropped or accepted

---

## 🎯 What the UI Shows

### 🔍 1. BPF Code Explorer

* Step-by-step breakdown of BPF instructions
* Visual mapping of:

  * Ethernet fields
  * IP headers
  * TCP fields

👉 Helps answer:

> “What does this BPF instruction actually do?”

---

### 🧠 2. Architecture Diagram

* Kernel vs Userspace separation
* Packet journey visualization
* Socket + BPF interaction

---

### ⚡ 3. Interactive Learning

* Switch between views
* Understand flow without reading raw code
* Built for **intuition, not just syntax**

---

## 🧩 System Architecture

```mermaid
flowchart TD
    A[Browser UI React] -->|Visualizes| B[Conceptual BPF Flow]

    C[Network Interface Card] --> D[Linux Kernel]
    D --> E[sk_buff]
    E --> F[BPF Filter]
    F -->|ACCEPT| G[Socket Queue]
    F -->|DROP| H[Packet Discarded]
    G --> I[recv]
    I --> J[C Program Output]
```

---

## 🔥 Core Idea

> The React app does NOT capture packets —
> it explains and visualizes what your C program is doing internally.

---

## 🧠 Why this UI is powerful

Without UI:

* BPF looks like cryptic bytecode 😵

With UI:

* You see **decision flow visually**
* You understand **packet offsets instantly**
* You connect **code ↔ real packets**

---

## 🧩 Backend (C Programs)

### 🔹 TCP HTTP Filter

📄 

Captures:

* IPv4
* TCP
* Destination Port 80

---

### 🔹 ICMP Targeted Filter

📄 

Captures:

* IPv4
* ICMP
* Destination IP `10.197.226.10`

---

## ⚙️ How Everything Connects

```mermaid
flowchart LR
    A[C BPF Program] --> B[Kernel BPF Execution]
    B --> C[Filtered Packets]
    C --> D[Terminal Output]

    E[React UI] --> F[Visual Explanation]
    F --> G[Human Understanding]
```

---

## 🛠️ How to Use This Project

---

### 🔧 1. Compile Programs

```bash
gcc -Wall -O2 -o bpf_filter tcp_port80_filter.c
gcc -Wall -O2 -o pktmon ipv4_icmp_bpf_filter.c
```

---

### ▶️ 2. Run TCP Filter

```bash
sudo ./bpf_filter
```

---

### ▶️ 3. Run ICMP Filter

```bash
sudo ./pktmon
```

---

### 🧪 4. Generate Traffic

#### HTTP Traffic

```bash
curl http://<your-ip>
```

#### ICMP Traffic

```bash
ping 10.197.226.10
```

---

### 🌐 5. Open UI

```text
https://adi3120.github.io/bpf-ui/
```

👉 Use it alongside terminal output

---

## 🔄 Real Workflow (Recommended)

```mermaid
sequenceDiagram
    participant User
    participant UI
    participant Terminal
    participant Kernel

    User->>Terminal: Run BPF program
    User->>Network: Generate traffic
    Kernel->>Terminal: Send filtered packets
    User->>UI: Understand flow visually
```

---

## 🔥 What You Learn

* How Linux processes packets internally
* Where BPF executes (kernel space)
* Difference between:

  * SYN vs PSH vs FIN
* Why filtering in kernel is efficient

---

## ⚠️ Important Notes

* UI is **educational only**
* C program is **actual packet capture**
* GitHub Pages cannot access your private server

---

## 🚀 Future Vision

* 🔴 Live packet streaming to UI
* 🔥 eBPF upgrade
* 📊 Real-time dashboards
* 🛡️ Intrusion detection system

---

## 💡 Final Thought

> This project bridges the gap between
> **“I wrote a filter”**
> and
> **“I understand how Linux processes packets.”**

---

## ⭐ If this helped you

Star the repo ⭐
Build something crazy with it 🚀

---


## 🧠 How It Works

### 🔄 End-to-End Flow

```mermaid
flowchart TD
    A[NIC Hardware] --> B[Kernel Network Stack]
    B --> C[sk_buff created]
    C --> D[BPF Filter Executes]
    D -->|ACCEPT| E[Socket Receive Queue]
    D -->|DROP| F[Packet Destroyed]
    E --> G[recv syscall]
    G --> H[Userspace Buffer]
    H --> I[Parsed + Printed]
```

---

## ⚡ BPF Decision Tree (TCP Filter)

```mermaid
flowchart TD
    A[EtherType == IPv4?] -->|No| DROP
    A -->|Yes| B[Protocol == TCP?]
    B -->|No| DROP
    B -->|Yes| C[Dest Port == 80?]
    C -->|No| DROP
    C -->|Yes| ACCEPT
```

---

## ⚡ BPF Decision Tree (ICMP Filter)

```mermaid
flowchart TD
    A[EtherType == IPv4?] -->|No| DROP
    A -->|Yes| B[Protocol == ICMP?]
    B -->|No| DROP
    B -->|Yes| C[Dest IP == 10.197.226.10?]
    C -->|No| DROP
    C -->|Yes| ACCEPT
```

---

## 🧠 Architecture (CRITICAL CONCEPT)

```mermaid
flowchart LR
    subgraph Userspace
        U1[C Program]
        U2[Buffer]
    end

    subgraph Kernel
        K1[Socket]
        K2[BPF Filter]
        K3[sk_buff]
    end

    subgraph Hardware
        H1[NIC]
    end

    H1 --> K3 --> K2 --> K1 --> U2
    U1 -->|syscalls| K1
```

---

## 🔥 Key Insight

> **BPF runs inside the kernel BEFORE packets reach your application**

👉 This means:

* 🚀 Zero unnecessary copies
* ⚡ High performance
* 🔒 Safe (verified bytecode)

---

## 📊 Example Output

```
Packet #1
IPv4: 10.1.1.2 → 10.197.226.10
TCP: port 54321 → port 80
Flags: [SYN]
```

---

## 🌐 Web UI

Your UI shows:

* 📦 Packet flow diagrams
* 🧠 BPF instruction breakdown
* 🔍 Kernel internals visualization

---

## 🚀 Deployment

### Local Server (Offline)

```bash
python3 -m http.server 3000
```

---

### GitHub Pages

```bash
npm run deploy
```

---

### Public URL

[BPF Explanation and architecture - React APP](https://adi3120.github.io/bpf-ui/)

---

## ⚠️ Important Notes

* Requires:

  * `sudo` or `CAP_NET_RAW`
* Works on:

  * Linux only (uses `AF_PACKET`)
* Assumes:

  * Standard IP header (no options)

---

## 🧠 Learning Outcomes

After this project you understand:

* ✅ Raw sockets
* ✅ Kernel packet flow
* ✅ Classic BPF internals
* ✅ Memory boundaries (user vs kernel)
* ✅ Packet parsing in C

---

## 🚀 Future Improvements

* 🔥 eBPF version (XDP-level filtering)
* 📊 Live dashboard (C → WebSocket → UI)
* 🛡️ Intrusion detection system
* 📡 Packet replay + simulation

---

## 🧩 Tech Stack

* C (Linux networking)
* Classic BPF
* React (UI)
* GitHub Pages

---

## 💡 Final Thought

> This project is not just packet filtering —
> it’s understanding how Linux **thinks about networking internally**

---

## ⭐ If you liked this

Give it a star ⭐ and build something crazy with it.

---

