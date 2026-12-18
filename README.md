<p align="center">
  <img src="logo.png" alt="ByteBreaker Logo" width="350">
</p>

<p align="center">
  <strong>Raw Packet Transmission Engine</strong>
</p>

<p align="center">
  <em>Build the packet. Own the wire. Send it faster than the kernel wants to.</em>
</p>

<p align="center">
  Python · Raw Sockets · `sendmmsg` · AF_PACKET · Open Source
</p>

<p align="center">
  <sub>An <strong>UNFORGOUND</strong> research project</sub>
</p>

---

## Overview

**ByteBreaker** is a raw packet transmission engine written in pure Python with zero dependencies. It does not use `scapy`, `libpcap`, or any compiled extension. Every byte on the wire is built by hand: IPv4 headers, TCP/UDP/ICMP headers, checksums, fragmentation, everything.

The kernel is treated as a transport, not an author. Where the kernel would add a header, ByteBreaker adds its own instead. Where the kernel would make one syscall per packet, ByteBreaker batches a thousand. Where the kernel would apply routing and conntrack, ByteBreaker goes underneath with `AF_PACKET` and skips both.

The result is a tool that sends at the rate the hardware allows rather than the rate the standard Python socket API allows.

It was written to answer a specific question: *how far can an interpreted language be pushed on packet transmission before the language becomes the limit?* The answer turned out to be "far enough to saturate a NIC, if you stop doing syscalls per packet."

---

## Quick Reference Card

```
  Single target, ICMP                 sudo ./bytebreaker.py -i 10.0.0.1
  UDP flood                           sudo ./bytebreaker.py -i 10.0.0.1 --udp -p 53
  SYN flood, spoofed sources          sudo ./bytebreaker.py -i 10.0.0.1 --tcp --syn --spoof --src-range 10.9.0.0/16
  Layer-2, jumbo, max effort          sudo ./bytebreaker.py -i 10.0.0.1 --l2 --iface eth0 --godmode
  Measure your own ceiling            sudo ./bytebreaker.py --bench
  Preview without sending             ./bytebreaker.py -i 10.0.0.1 --godmode --dry-run
  Show every flag                     ./bytebreaker.py -h
```

If you read nothing else, read this card and [Performance Tuning](#performance-tuning). The defaults are deliberately conservative; the tuning section is where the tool actually comes alive.

---

## Table of Contents

1. [Requirements](#1-requirements)
2. [Installation](#2-installation)
3. [First Run](#3-first-run)
4. [Usage Syntax](#4-usage-syntax)
5. [Command Reference](#5-command-reference)
6. [Presets](#6-presets)
7. [Transmission Modes](#7-transmission-modes)
8. [Attack Vector Guide](#8-attack-vector-guide)
9. [Packet Layout Reference](#9-packet-layout-reference)
10. [Checksum Engine](#10-checksum-engine)
11. [Examples](#11-examples)
12. [Reading the Output](#12-reading-the-output)
13. [Benchmarking Properly](#13-benchmarking-properly)
14. [Performance Tuning](#14-performance-tuning)
15. [Troubleshooting](#15-troubleshooting)
16. [Architecture](#16-architecture)
17. [Comparison With Other Tools](#17-comparison-with-other-tools)
18. [Limits and Honest Expectations](#18-limits-and-honest-expectations)
19. [FAQ](#19-faq)
20. [Glossary](#20-glossary)
21. [Roadmap](#21-roadmap)
22. [Changelog](#22-changelog)
23. [Responsible Use](#23-responsible-use)
24. [Project Status](#24-project-status)
25. [Contributing](#25-contributing)
26. [License](#26-license)
27. [Credits](#27-credits)

---

## 1. Requirements

| Item | Requirement | Notes |
|---|---|---|
| OS | Linux 5.4+ | Primary platform. `sendmmsg` and `AF_PACKET` both required for full speed. |
| OS (secondary) | Windows 10+ | Works, no `sendmmsg`, no `AF_PACKET`. Expect 5–10× slower. |
| Python | 3.9+ | Standard library only. Nothing to `pip install`. |
| Privileges | `root` / Administrator | Raw sockets need `CAP_NET_RAW`. Without it, the tool degrades to `ping`. |
| NIC | Wired Ethernet | Wi-Fi halves throughput and adds jitter. |
| Kernel sysctls | Writable | See [Performance Tuning](#14-performance-tuning). |

**Linux capability without root** — if you cannot run as root, grant the capability instead:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/python3.11
```

Verify:

```bash
getcap $(readlink -f $(which python3))
```

---

## 2. Installation

```bash
git clone https://github.com/34zY/ByteBreaker
cd ByteBreaker
chmod +x bytebreaker.py
```

That is the entire install. There is no build step, no virtualenv, no dependency resolution. If Python runs on the box, ByteBreaker runs on the box.

---

## 3. First Run

Before trusting any number the tool reports, establish what your machine can actually do:

```bash
sudo ./bytebreaker.py --bench
```

`--bench` floods loopback for five seconds and reports achieved packets per second. It is the same engine, the same syscall path, the same everything — just a target that cannot be the bottleneck. Whatever it prints is your ceiling. Anything lower against a real target is either the path or the target, never the tool.

Typical loopback results:

| Hardware | Loopback pps |
|---|---|
| Modern x86, 8 threads, `--batch 512` | 900k – 1.6M |
| Modern x86, single thread, `--batch 64` | 180k – 350k |
| Older x86 / laptop | 80k – 200k |
| Windows, same class | 30k – 90k |

Then run a real target:

```bash
sudo ./bytebreaker.py -i 192.168.1.1 -d 10
```

---

## 4. Usage Syntax

```
bytebreaker.py (-i TARGET | -l FILE | --bench) [OPTIONS]
```

`-i` and `-l` are mutually exclusive. `--bench` needs no target and ignores both.

**Everything after the target is optional.** The tool runs correctly with `-i` alone and picks sane values for all fifty-odd other parameters. Flags exist to *change* behaviour, never to *enable* it.

Argument resolution order, highest priority first:

1. `--dry-run` (print and exit)
2. Preset flags (`--godmode`, `--hardcore`)
3. Explicit flags
4. Built-in defaults

Presets overwrite explicit flags only for the parameters they define. See [Presets](#6-presets).

---

## 5. Command Reference

### 5.1 Target selection

| Flag | Default | Range | Description |
|---|---|---|---|
| `-i, --target IP\|HOST` | — | — | Single IPv4 address or resolvable hostname. |
| `-l, --list FILE` | — | ≤10 MB | File of targets, one per line. Allowed extensions: `.txt`, `.list`, `.conf`. `#` starts a comment line. Duplicates and unresolvable names are dropped silently. Hard cap 1000 targets. |
| `--bench` | off | — | Loopback self-test. Implies a 5 second duration if `-d` is absent. |

### 5.2 Volume and scheduling

| Flag | Default | Range | Description |
|---|---|---|---|
| `-t, --threads N` | `500` | 1–20000 | Sender threads per process **per target**. Total threads = `threads × procs × targets`. |
| `-P, --procs N` | `0` | 0–64 | Worker processes. `0` resolves to CPU count, capped at 16. |
| `-r, --rate N` | `0` | 0–5 000 000 | **Total** packets per second across every worker, divided internally. `0` = unthrottled. |
| `-d, --duration S` | `0` | 0–86400 | Wall-clock run time. `0` = until interrupted. |
| `--batch N` | `64` | 1–1024 | Packets per `sendmmsg` call. The single biggest throughput lever. |
| `--burst N` | `0` | 0–4096 | Packets per wakeup before pacing. `0` = one full batch. |
| `--pool N` | `512` | 8–65536 | Distinct payload buffers cycled through. Higher = less repetitive traffic, more memory. |

> Thread count is the least important of the three throughput knobs. Doubling `--batch` does far more than doubling `-t`.

### 5.3 Packet construction

| Flag | Default | Range | Description |
|---|---|---|---|
| `-s, --size N` | `1472` | 8–65507 | Layer-4 length: ICMP message, UDP header + payload, or TCP header + payload. |
| `--jumbo` | off | — | Shorthand for `-s 65499`. Maximum single-datagram size. |
| `-p, --port N` | `80` | 1–65535 | Destination port. |
| `--ttl N` | `64` | 1–255 | IP time-to-live. |
| `--ttl-jitter N` | `0` | 0–64 | Per-packet random TTL offset of ±N. Defeats TTL-based fingerprinting. |
| `--tos N` | `0` | 0–255 | IP type-of-service / DSCP byte. `184` = EF expedited forwarding. |
| `--window N` | `65535` | 1–65535 | TCP window field. |
| `--ip-id MODE` | `seq` | `seq`\|`random` | IP identification behaviour. `random` looks organic; `seq` is cheaper. |
| `--no-checksum` | off | — | Emit zero transport checksums. ~15% CPU saved, slightly less plausible traffic. |

### 5.4 Protocol and vector

| Flag | Default | Description |
|---|---|---|
| `--udp` | ICMP | Raw UDP. |
| `--tcp` | ICMP | Raw TCP. Needs at least one flag from the block below. |
| `--syn` | — | SYN flag (0x002). Half-open connection attempts. |
| `--ack` | — | ACK flag (0x010). |
| `--psh` | — | PSH flag (0x008). |
| `--rst` | — | RST flag (0x004). |
| `--fin` | — | FIN flag (0x001). |
| `--xmas` | — | FIN+PSH+URG (0x029). The Christmas-tree scan signature. |
| `--null` | — | Zero flags (0x000). |
| `--tcp-opts` | off | Emit realistic MSS / SACK-permitted / window-scale options. Costs 12 bytes, raises plausibility sharply. |
| `--mix SPEC` | — | Blend vectors by weight, e.g. `syn:50,udp:30,icmp:20`. Weights are relative and normalised. |
| `--frag N` | `1` | Split each datagram into N IP fragments. |

Flags stack: `--tcp --syn --psh` produces SYN+PSH.

### 5.5 Source and path

| Flag | Default | Description |
|---|---|---|
| `--spoof` | off | Draw source addresses from the spoof pool instead of the local address. |
| `--src-range CIDR` | — | Append a CIDR block to the spoof pool. Repeatable. Expands to at most 65536 addresses per range. |
| `--src-file FILE` | — | File of addresses or CIDRs, one per line, for the spoof pool. |
| `--l2` | auto | Force `AF_PACKET` layer-2 injection. Linux only. |
| `--iface NAME` | — | Bind to a named interface. Mandatory for `--l2`. |
| `--mark N` | `0` | `SO_MARK` value for policy routing, multi-WAN selection, or nftables matching. |
| `--no-hdrincl` | off | Kernel builds the IP header. Disables spoofing, jitter, and `--frag`. |

### 5.6 System and output

| Flag | Default | Description |
|---|---|---|
| `--pin` | off | Pin each worker process to a fixed CPU core. |
| `--nice N` | `0` | Renice workers. Negative values need root and preempt other work. |
| `--sndbuf BYTES` | auto | Socket send buffer. Uses `SO_SNDBUFFORCE` (bypasses `wmem_max`) when root. |
| `--no-respawn` | off | Disable automatic dead-thread recovery. |
| `--auto` | off | Probe kernel limits and self-configure batch, buffers, and fd ceiling. |
| `--hardcore` | — | Preset. See [Presets](#6-presets). |
| `--godmode` | — | Preset. See [Presets](#6-presets). |
| `--dry-run` | off | Print the fully resolved configuration and exit without sending. |
| `--stats-json` | off | Emit one JSON object per interval instead of formatted lines. |
| `--log FILE` | — | Append CSV rows: `timestamp,target,pps,mbps`. |
| `-h, --help` | — | Print usage and exit. |

---

## 6. Presets

Presets are shortcuts for a bundle of flags. They are applied before explicit flags, so anything you pass on the command line still wins.

| Preset | Sets | Intended for |
|---|---|---|
| `--hardcore` | `--udp`, `-s 65499`, `--burst 256`, `-P $(nproc)`, `-t 200`, `--pin` | Maximum bandwidth on a strong host, single vector |
| `--godmode` | `--l2`, `--mix syn:40,udp:30,icmp:30`, `--spoof`, `--src-range`-less auto pool, `--frag 2`, `--batch 512`, `--pin`, `--auto` | Maximum effort, multiple vectors, source churn |
| `--auto` | Probes `wmem_max`, raises `RLIMIT_NOFILE`, derives `--batch` and `--sndbuf` | Unknown hardware, first contact |

`--godmode` is loud. On a weak host, start with `--hardcore` and work upward.

Always preview a preset before committing to it:

```bash
./bytebreaker.py -i 203.0.113.10 --godmode --dry-run
```

---

## 7. Transmission Modes

ByteBreaker selects the fastest mode the environment allows, in this order:

| # | Mode | Requires | Spoof | Fragment | Header control |
|---|---|---|---|---|---|
| 1 | `AF_PACKET` (`--l2`) | Linux, root, same L2 segment | Yes | Yes | Full L2–L4 |
| 2 | `IPPROTO_RAW` + `IP_HDRINCL` | root / `CAP_NET_RAW` | Yes | Yes | Full L3–L4 |
| 3 | `IPPROTO_RAW`, kernel IP header | root / `CAP_NET_RAW` | No | No | L4 only |
| 4 | `ping` subprocess | Python only | No | No | None |

Mode 4 is the fallback. It spawns `ping` in counted batches, which costs a process per few hundred packets and lands around 300–800 pps. If the stats line says `PING`, you are not root or raw sockets are blocked — fix that before tuning anything else.

`--l2` requires the gateway or target MAC. ByteBreaker resolves it from the ARP table, warming the entry with a throwaway UDP datagram if absent. Off-subnet targets resolve to the gateway MAC; the IP header still carries the real destination, so forwarding works normally.

---

## 8. Attack Vector Guide

| Vector | Flags | Resource stressed | Best against |
|---|---|---|---|
| ICMP echo | *(default)* | Softirq, CPU | Sanity checks, reachability, cheap load |
| UDP, random ports | `--udp -p 0` | Socket lookup, conntrack table | Stateful firewalls, NAT gateways |
| UDP, fixed port | `--udp -p 53` | One application socket | DNS, game servers, VPN concentrators |
| TCP SYN | `--tcp --syn` | SYN backlog, `struct sock` allocation | HTTP/TLS endpoints, load balancers |
| SYN + spoof | `--tcp --syn --spoof` | Backlog **and** per-source buckets | SYN-cookie thresholds, per-IP ratelimits |
| IP fragments | `--frag 8` | Reassembly queues, `ipfrag` tables | Hosts with small fragment buffers |
| Layer-2 | `--l2` | Everything, minus routing overhead | Same-subnet targets, transparent bridges |
| Mix | `--mix syn:40,udp:30,icmp:30` | Several paths concurrently | Targets with per-protocol ratelimits |

### Choosing a vector

```
Is the target on the same L2 segment?
├─ Yes ──> --l2 for maximum throughput, or default ICMP for a quick check
└─ No
   ├─ Do you need return traffic? ──> no --spoof
   └─ Do you need state exhaustion? ──> --spoof --src-range
      ├─ Target has a stateful firewall? ──> --udp -p 0, or --tcp --syn
      └─ Target is a plain host? ──> --tcp --syn (backlog) or --frag (reassembly)
```

---

## 9. Packet Layout Reference

Every header below is constructed in user space, byte for byte, from `struct.pack`.

### IPv4 header (20 bytes, emitted)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |Type of Service|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |         Header Checksum       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

`Version`/`IHL` fixed at `0x45` (IPv4, five 32-bit words, no options). `Identification` increments per datagram and is shared across that datagram's fragments. `Flags` carries DF or MF during fragmentation. `Checksum` is recomputed every packet.

### TCP header (20 bytes, emitted)

```
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Acknowledgment Number                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data |           |U|A|P|R|S|F|                               |
| Offset| Reserved  |R|C|S|S|Y|I|            Window             |
|       |           |G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Checksum            |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Sequence numbers advance by a fixed prime stride per packet so successive SYNs look like a real stack rather than a counter. Data offset is `5 + len(options)/4`.

### UDP header (8 bytes, emitted)

```
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Length             |           Checksum            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Source ports walk a fixed stride through the ephemeral range. Checksum is computed over the pseudo-header plus datagram, and coerced to `0xFFFF` if it lands on zero (zero means "no checksum" in IPv4).

### ICMP echo (8 bytes, emitted)

```
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Type      |     Code      |           Checksum            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Identifier          |        Sequence Number        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Type 8, code 0. Identifier and sequence both vary per packet.

### Ethernet header (14 bytes, `--l2` only)

```
+-------------------------------+-------------------------------+
|      Destination MAC (6)      |        Source MAC (6)         |
+-------------------------------+-------------------------------+
|         EtherType 0x0800      |
+-------------------------------+
```

---

## 10. Checksum Engine

A naive implementation computes the one's-complement checksum over the whole packet, every packet. At 1472 bytes that is ~736 16-bit words per packet, and it dominates runtime once spoofing forces a per-packet source address.

ByteBreaker computes it **incrementally**. The payload's partial sum is computed once when the buffer pool is built. Per packet, only the volatile words are added:

| Packet type | Volatile words |
|---|---|
| ICMP | identifier, sequence |
| UDP | source address (2), source port |
| TCP | source address (2), source port, sequence (2) |

That is three to five 16-bit additions instead of seven hundred. The identity used is the standard one's-complement fold:

$$S = \sum \text{words} \pmod{2^{16}-1}, \qquad C = \overline{S}$$

implemented as:

```python
def fold(s):
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF
```

The static partial is stored per pool slot at build time. Nothing about the payload is ever re-summed.

`--no-checksum` skips the transport checksum entirely. Most stacks accept a zero UDP checksum on IPv4 by specification; TCP checksum zero is invalid, so the flag mainly pays off on UDP and ICMP workloads.

---

## 11. Examples

**Baseline ICMP, ten seconds**

```bash
sudo ./bytebreaker.py -i 192.168.1.1 -d 10
```

**Rate-capped UDP to a DNS resolver**

```bash
sudo ./bytebreaker.py -i 203.0.113.10 --udp -p 53 -r 200000
```

**SYN flood with a /16 spoof pool and realistic TCP options**

```bash
sudo ./bytebreaker.py -i 203.0.113.10 --tcp --syn --tcp-opts \
  --spoof --src-range 10.9.0.0/16
```

**Layer-2 UDP with jumbo frames on a named interface**

```bash
sudo ./bytebreaker.py -i 192.168.1.50 --l2 --iface eth0 --udp --jumbo
```

**Multi-vector with fragmentation, 4-way**

```bash
sudo ./bytebreaker.py -i 203.0.113.10 --mix syn:50,udp:30,icmp:20 --frag 4 --batch 128
```

**Target list, 8 processes, CSV logged**

```bash
sudo ./bytebreaker.py -l targets.txt -P 8 -t 200 --log run.csv
```

**Multi-WAN host, tag traffic for the second uplink**

```bash
sudo ./bytebreaker.py -i 203.0.113.10 --mark 0x2 --iface eth1
```

**Fully resolved config, nothing sent**

```bash
./bytebreaker.py -i 203.0.113.10 --godmode --dry-run
```

**Maximum effort, explicit**

```bash
sudo ./bytebreaker.py -i 203.0.113.10 --godmode --iface eth0 --batch 512 --pin
```

---

## 12. Reading the Output

```
[>>] 203.0.113.10 | 412300 pps | 4891.72 Mbps | tx=2.1M
[==] TOTAL 4891.72 Mbps | procs=8/8 | workers=1600 | RAW
```

| Field | Meaning |
|---|---|
| `pps` | Packets per second for this target over the last interval |
| `Mbps` | Megabits per second at wire size (`payload + 28` header bytes) |
| `tx=` | Cumulative packets sent to this target |
| `procs=` | Live workers versus requested. A falling left number means crashes. |
| `RAW` / `PING` | `RAW` = raw sockets active. `PING` = subprocess fallback, expect ~1% of the throughput. |

The `Mbps` figure is wire-rate, not payload-rate. A 1472-byte payload occupies 1500 bytes on the wire; the calculation uses 1500. Comparing it against `ifstat` should roughly match.

`Ctrl+C` prints a per-target summary and total. `SIGTERM` behaves identically.

With `--log`, rows are appended as `timestamp,target,pps,mbps`. With `--stats-json`, each interval emits:

```json
{"t":1766000000.0,"target":"203.0.113.10","pps":412300,"mbps":4891.72,"tx":2100000}
```

---

## 13. Benchmarking Properly

Most "tool X is faster" claims are measurement error. To get numbers worth comparing:

1. Run `--bench` first. That is your ceiling. Nothing beats it.
2. Fix `-t`, `-P`, and `-d` across runs. Vary exactly one parameter.
3. Discard the first interval. Buffers and ARP entries are still warming.
4. Read `pps` from `--stats-json`, not from the formatted line.
5. Cross-check with `ifstat` or `/proc/net/dev` deltas. If the NIC disagrees, trust the NIC.
6. Benchmark against a target that is not the bottleneck — ideally a switch port or a loopback bridge.

If `--batch` increases pps, you are syscall-bound and should keep raising it. If it stops mattering, you have hit the NIC or the softirq path and further tuning belongs in [Performance Tuning](#14-performance-tuning), not in flags.

---

## 14. Performance Tuning

The kernel's stock limits are the real ceiling. These come first, before any flag.

```bash
# socket buffer ceilings
sudo sysctl -w net.core.wmem_max=134217728
sudo sysctl -w net.core.wmem_default=134217728
sudo sysctl -w net.core.rmem_max=134217728
sudo sysctl -w net.core.rmem_default=134217728

# packet queue depth
sudo sysctl -w net.core.netdev_max_backlog=250000
sudo sysctl -w net.core.dev_weight=256
sudo sysctl -w net.core.netdev_budget=600

# raw source port range
sudo sysctl -w net.ipv4.ip_local_port_range="1024 65535"

# file descriptors -- one per thread, plus sockets
ulimit -n 1048576
```

Persist them in `/etc/sysctl.d/99-bytebreaker.conf`.

Then, in order of impact:

| Action | Why it helps |
|---|---|
| Raise `--batch` to 256–512 | Fewer syscalls per packet. Biggest single win. |
| Use wired Ethernet | Wi-Fi retries and adds airtime jitter |
| `--pin` | Keeps workers off each other's cores |
| Stop `irqbalance` for the run | NIC IRQ migration costs more than it saves |
| Pin the NIC IRQ manually | `/proc/irq/*/smp_affinity` |
| Run on a VPS near the target | Home CPE routers die at 100–300k pps |
| `--no-checksum` | ~15% CPU back on TCP |
| Fewer threads, larger batch | 200 threads × 512 batch beats 5000 × 8 |
| `--nice -10` | Preempt competing user work |

**Do not** raise `-t` past a few thousand without also raising `--batch`. Threads without batching only add scheduling cost.

---

## 15. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Mode shows `PING`, pps under 1k | Not root, or raw sockets blocked | `sudo`, or `setcap cap_net_raw+eip` |
| `[!] Raw sockets band` | `EPERM` on raw socket creation | Same as above |
| High `--batch`, low pps | `ENOBUFS` — send buffer too small | Raise `wmem_max`, then `--sndbuf` |
| `Too many open files` | FD limit hit | `ulimit -n 1048576` |
| `--l2` refuses to start | MAC unresolvable, wrong `--iface` | Pass `--iface`, ping the target first to warm ARP |
| `--l2` sends but nothing arrives | Wrong MAC or VLAN mismatch | Check `/proc/net/arp`, confirm segment |
| Spoofed run sees no replies | Correct behaviour — replies go to spoofed sources | Do not use `--spoof` when you need return traffic |
| Throughput collapses after ~60s | ISP shaping or CPE saturation | Lower `-r`, verify with `ifstat` |
| `Invalid arguments` | A value outside its range | `--dry-run` to see what resolved |
| Worker count confirmation prompt | Over 5000 workers requested | Answer `y`, or reduce `-t` |
| `procs` counter falls over time | Workers dying | Check `dmesg` for OOM; lower `-t` or `--pool` |
| Total pps flat despite more threads | Syscall-bound | Raise `--batch` |

---

## 16. Architecture

Four cooperating layers.

**Acquisition.** `make_sock()` walks the mode ladder from §7 and returns the first socket that succeeds, plus its mode tag. Failures fall through rather than aborting. A dead socket mid-run triggers the same ladder again; the worker keeps its slot and continues.

**Construction.** `build_slot()` emits one complete wire frame into a `bytearray`: Ethernet if L2, IPv4 always, then the transport header and a random payload. Static sums for both checksum regions are computed here and stored alongside the frame, never recomputed.

**Transmission.** `_hot()` patches only the volatile fields — IP ID, source address, source port, sequence — then issues one `sendmmsg` for the entire batch. The `iovec` and `mmsghdr` arrays are allocated once per thread and reused; `msg_len` is the only field rewritten per call.

**Accounting.** Each thread owns one slot in a shared `multiprocessing.Array`. Writes are `+=` on that slot only, so the hot path takes no lock and no shared semaphore. The parent sums slots once per second and renders the display.

Process supervision is separate: the parent reaps dead workers and respawns up to the requested count, unless `--no-respawn`.

Memory is bounded deliberately. Each thread holds `batch × packet_size` bytes of buffers; 500 threads at `--batch 64` and 1472 bytes is ~47 MB. `--godmode` on a weak host will allocate more than it can usefully schedule.

---

## 17. Comparison With Other Tools

| Tool | Language | Batched TX | Spoof | L2 | Deps | Notes |
|---|---|---|---|---|---|---|
| **ByteBreaker** | Python | Yes (`sendmmsg`) | Yes | Yes | None | Slower per-core than C, no build step, readable |
| `hping3` | C | No | Yes | No | None | Classic, per-packet syscalls, unmaintained |
| `scapy` | Python | No | Yes | Partial | Many | Extremely flexible, very slow for volume |
| `mz` | C | No | Yes | Yes | libpcap | Fast, packet-craft focused, no scheduler |
| `t50` | C | Partial | Yes | Yes | None | Multi-protocol, dormant |
| `iperf3` | C | N/A | No | No | None | Measures capacity, does not flood |

ByteBreaker is not the fastest tool in existence and does not claim to be. A tuned C engine will beat it. What it offers is C-adjacent throughput from a file you can read, modify, and re-run without a toolchain.

---

## 18. Limits and Honest Expectations

Hard walls. Nothing gets past these, including this tool.

- **Your uplink.** A gigabit line does not deliver a gigabit of flood; replies and ACKs consume headroom too.
- **Your ISP.** Residential links cap packet rate long before bit rate. A gigabit of 64-byte packets is 1.4 Mpps; almost no home line sustains that.
- **One core, one TX queue.** Raw transmission is softirq-bound. A single core tops out near 500k–1M pps on good silicon.
- **Spoofing forfeits replies.** Return traffic goes to addresses you do not own.
- **Windows is slower.** No `sendmmsg`, no `AF_PACKET`. 5–10× below Linux on identical hardware.
- **L2 is same-subnet.** Off-subnet needs the gateway MAC; IP-level flags still work.
- **Python's GIL.** Threads only parallelise because `send` releases the GIL. CPU-side work — checksums, packing — still serialises per process, which is why `-P` matters more than `-t` for craft-heavy configurations.

A tuned single VPS realistically reaches a few hundred thousand pps. Above that means dedicated hardware and a serious NIC.

---

## 19. FAQ

**Does this need root?**
For raw sockets, yes. `setcap cap_net_raw+eip` on the interpreter is an equivalent grant. Without either, expect the `ping` fallback.

**Can I aim it at a public server?**
Yes, that is the normal case. Keep durations short and use `-r` on shared infrastructure.

**Why does `--spoof` want a range?**
It does not require one — the local address is used by default. But a single spoofed address only defeats per-IP accounting if it is not yours, and a range spreads state across many buckets.

**ICMP, UDP, or SYN?**
ICMP to confirm reachability, UDP to stress sockets and conntrack, SYN to exhaust connection state. `--mix` when unsure.

**Why is `--batch` capped at 1024?**
Past that, `sendmmsg` returns partial counts often enough that the retry loop costs more than the syscalls saved.

**Does it track connections or retransmit?**
No. It is stateless. Nothing is expected to complete a handshake.

**Can it do IPv6?**
Not yet. See the [Roadmap](#21-roadmap).

**Why is `--godmode` sometimes slower than hand-tuned flags?**
It allocates aggressively. On a host with few cores or little RAM, a manual `--batch 256 --hardcore` outperforms it.

**Can I run two instances at once?**
Yes, but they compete for the same softirq budget. Split by interface or by `--mark` instead.

---

## 20. Glossary

| Term | Meaning |
|---|---|
| **pps** | Packets per second |
| **Mbps** | Megabits per second at wire size |
| **Raw socket** | Socket with user-supplied headers, needs `CAP_NET_RAW` |
| **`IP_HDRINCL`** | Option telling the kernel the user supplies the IP header |
| **`sendmmsg`** | Linux syscall sending many datagrams in one call |
| **`AF_PACKET`** | Linux address family for direct L2 frame access |
| **Softirq** | Kernel deferred-work context that handles TX completion |
| **`ENOBUFS`** | Send buffer full; the packet was dropped |
| **Spoofing** | Supplying a source address that is not locally assigned |
| **SYN backlog** | Queue of half-open connections awaiting handshake completion |
| **Conntrack** | Netfilter's connection state table |
| **Fragmentation** | Splitting one datagram across several IP packets |
| **`SO_MARK`** | Socket tag for routing and firewall rules |

---

## 21. Roadmap

- [ ] IPv6 transmission (raw, kernel-header)
- [ ] VLAN tag injection in `--l2` mode
- [ ] `--recv` mode for measuring replies and loss
- [ ] `SO_TXTIME` pacing for sub-millisecond inter-packet gaps
- [ ] `PACKET_TX_RING` zero-copy mode via `mmap`
- [ ] Per-target rate curves rather than one global cap
- [ ] Graceful profile save/load
- [ ] Optional C accelerator for the checksum path

---

## 22. Changelog

### 2.0 — Godmode
- Added `sendmmsg` batching (up to 1024 packets per syscall)
- Added full user-space header construction with source spoofing
- Added `AF_PACKET` layer-2 mode
- Added TCP flags, `--tcp-opts`, `--mix`, `--frag`
- Replaced per-burst locking with lock-free per-thread counters
- One socket per thread instead of a shared pool of 128
- Added `--auto`, `--bench`, `--dry-run`, `--stats-json`
- Incremental checksum engine

### 1.0 — Initial
- ICMP and raw UDP flooding
- Multi-process, multi-thread worker model
- CSV statistics, CPU pinning, interface binding

---

## 23. Responsible Use

ByteBreaker is experimental and sends high-volume traffic. Use it on hosts you own or have permission to test.

- Keep runs short on shared infrastructure — 30 to 120 seconds is plenty.
- Prefer `-r` on third-party endpoints; uncapped is for lab and dedicated hosts.
- Read the target's fair-use or AUP before a long run.
- Verify on the target (`nstat`, `ss -s`, `ifstat`), not only on your side.

You are responsible for complying with applicable laws and network policies.

---

## 24. Project Status

**Experimental research project.**

Not independently audited. Not approved for production deployment. The wire format is correct, the scheduler is stable, and the numbers are real — but treat it as a research instrument, not infrastructure.

---

## 25. Contributing

```bash
git checkout -b feature/your-thing
# keep it standard-library only
# keep the hot path lock-free
python3 -m py_compile bytebreaker.py
```

Requirements for a merge: no new dependencies, no per-packet syscalls in `_hot()`, and `--bench` numbers in the pull request description showing no regression.

Bug reports should include `--dry-run` output, kernel version, NIC model, and the `--bench` result.

---

## 26. License

MIT. See `LICENSE`.

---

## 27. Credits

Developed under the **UNFORGOUND** research identity.

<p align="center">
  <br>
  <strong>U N F O R G O U N D</strong>
  <br>
  <sub>Build the packet. Own the wire.</sub>
  <br><br>
</p>

<p align="center">
  <sub>No dependencies. No build step. No excuses.</sub>
</p>
