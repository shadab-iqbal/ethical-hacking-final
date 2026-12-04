# Host Enumeration Report

> Authorized security assessment. Handle as confidential.

| Item | Value |
|---|---|
| Tool version | 0.1.0 |
| Scan started | 2026-12-04 00:22:56 UTC |
| Scan finished | 2026-12-04 00:24:21 UTC |
| Duration | 1m 25s |
| Addresses in scope | 1 |
| Addresses excluded | none |
| Hosts up | 1 |
| AI analysis | disabled (--no-ai) |

## Summary

| IP | Hostname | OS | Domain | Open Ports |
|---|---|---|---|---|
| [192.168.238.128](#host-192168238128) | - | Linux | - | 22/tcp, 80/tcp |

## Network Topology

```mermaid
graph LR
  scanner(["Scanner"])
  n192_168_202_2["192.168.202.2"]
  n192_168_238_128["192.168.238.128"]
  n192_168_202_2 --> n192_168_238_128
  scanner --> n192_168_202_2
```

| Host | Hops | Path |
|---|---|---|
| 192.168.238.128 | 2 | 192.168.202.2 -> 192.168.238.128 |

## Host: 192.168.238.128

### Verified Information

| Field | Value |
|---|---|
| IP Address | 192.168.238.128 |
| Hostname | N/A |
| Domain | N/A |
| Operating System | Linux |

**Active Services**

| Service | Port | Protocol | Version |
|---|---|---|---|
| ssh | 22 | tcp | OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0) |
| http | 80 | tcp | aiohttp 3.13.5 (Python 3.14) |

### Unverified Information

- ssh 'OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0)' detected on 22/tcp; version not verified, check it against known CVEs
- http 'aiohttp 3.13.5 (Python 3.14)' detected on 80/tcp; version not verified, check it against known CVEs
- 53/udp (domain) is open|filtered: not confirmed open
- 67/udp (dhcps) is open|filtered: not confirmed open
- 68/udp (dhcpc) is open|filtered: not confirmed open
- 69/udp (tftp) is open|filtered: not confirmed open
- 123/udp (ntp) is open|filtered: not confirmed open
- 135/udp (msrpc) is open|filtered: not confirmed open
- 137/udp (netbios-ns) is open|filtered: not confirmed open
- 138/udp (netbios-dgm) is open|filtered: not confirmed open
- 139/udp (netbios-ssn) is open|filtered: not confirmed open
- 161/udp (snmp) is open|filtered: not confirmed open
- 162/udp (snmptrap) is open|filtered: not confirmed open
- 445/udp (microsoft-ds) is open|filtered: not confirmed open
- 500/udp (isakmp) is open|filtered: not confirmed open
- 514/udp (syslog) is open|filtered: not confirmed open
- 520/udp (route) is open|filtered: not confirmed open
- 631/udp (ipp) is open|filtered: not confirmed open
- 1434/udp (ms-sql-m) is open|filtered: not confirmed open
- 1900/udp (upnp) is open|filtered: not confirmed open
- 4500/udp (nat-t-ike) is open|filtered: not confirmed open
- 49152/udp (unknown) is open|filtered: not confirmed open
- Nmap OS guess: Actiontec MI424WR-GEN3I WAP (88% confidence)
- Network path: 192.168.202.2 -> 192.168.238.128

### AI Analysis
> Model: gemma4:e4b | Analyzed: N/A

_AI analysis was skipped because --no-ai was specified._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.238.128`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:22 -0500
Nmap scan report for 192.168.238.128
Host is up (0.0017s latency).
Nmap done: 1 IP address (1 host up) scanned in 0.06 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.238.128`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:22 -0500
Warning: 192.168.238.128 giving up on port because retransmission cap hit (6).
Nmap scan report for 192.168.238.128
Host is up (0.0039s latency).
Not shown: 973 closed tcp ports (reset)
PORT      STATE    SERVICE       VERSION
3/tcp     filtered compressnet
22/tcp    open     ssh           OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0)
80/tcp    open     http          aiohttp 3.13.5 (Python 3.14)
366/tcp   filtered odmr
514/tcp   filtered shell
714/tcp   filtered iris-xpcs
1009/tcp  filtered unknown
1026/tcp  filtered LSA-or-nterm
1048/tcp  filtered neod2
1094/tcp  filtered rootd
1503/tcp  filtered imtc-mcs
1971/tcp  filtered netop-school
2525/tcp  filtered ms-v-worlds
2909/tcp  filtered funk-dialout
3031/tcp  filtered eppc
5002/tcp  filtered rfe
5120/tcp  filtered barracuda-bbs
6025/tcp  filtered x11
7103/tcp  filtered unknown
7999/tcp  filtered irdmi2
8085/tcp  filtered unknown
8089/tcp  filtered unknown
8254/tcp  filtered unknown
8291/tcp  filtered winbox
9595/tcp  filtered pds
9876/tcp  filtered sd
50002/tcp filtered iiimsf
Device type: WAP|general purpose
Running (JUST GUESSING): Actiontec embedded (88%), Linux 2.4.X|3.X (88%)
OS CPE: cpe:/h:actiontec:mi424wr-gen3i cpe:/o:linux:linux_kernel cpe:/o:linux:linux_kernel:2.4.37 cpe:/o:linux:linux_kernel:3.2
Aggressive OS guesses: Actiontec MI424WR-GEN3I WAP (88%), DD-WRT v24-sp2 (Linux 2.4.37) (87%), Linux 3.2 (86%)
No exact OS matches for host (test conditions non-ideal).
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 80.27 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.238.128`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:24 -0500
Nmap scan report for 192.168.238.128
Host is up.

PORT      STATE         SERVICE
53/udp    open|filtered domain
67/udp    open|filtered dhcps
68/udp    open|filtered dhcpc
69/udp    open|filtered tftp
123/udp   open|filtered ntp
135/udp   open|filtered msrpc
137/udp   open|filtered netbios-ns
138/udp   open|filtered netbios-dgm
139/udp   open|filtered netbios-ssn
161/udp   open|filtered snmp
162/udp   open|filtered snmptrap
445/udp   open|filtered microsoft-ds
500/udp   open|filtered isakmp
514/udp   open|filtered syslog
520/udp   open|filtered route
631/udp   open|filtered ipp
1434/udp  open|filtered ms-sql-m
1900/udp  open|filtered upnp
4500/udp  open|filtered nat-t-ike
49152/udp open|filtered unknown

Nmap done: 1 IP address (1 host up) scanned in 3.20 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.238.128`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:24 -0500
Nmap scan report for 192.168.238.128
Host is up (0.0024s latency).

PORT    STATE    SERVICE
80/tcp  open     http
443/tcp filtered https

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
1   2.18 ms 192.168.202.2
2   3.67 ms 192.168.238.128

Nmap done: 1 IP address (1 host up) scanned in 1.39 seconds
```

---
