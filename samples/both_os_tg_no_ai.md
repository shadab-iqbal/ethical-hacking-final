# Host Enumeration Report

> Authorized security assessment. Handle as confidential.

| Item | Value |
|---|---|
| Tool version | 0.1.0 |
| Scan started | 2026-12-04 01:03:52 UTC |
| Scan finished | 2026-12-04 01:06:29 UTC |
| Duration | 2m 36s |
| Addresses in scope | 2 |
| Addresses excluded | none |
| Hosts up | 2 |
| AI analysis | disabled (--no-ai) |

## Summary

| IP | Hostname | OS | Domain | Open Ports |
|---|---|---|---|---|
| [192.168.202.1](#host-1921682021) | - | Windows | - | 135/tcp, 139/tcp, 445/tcp, 5357/tcp, 137/udp |
| [192.168.202.130](#host-192168202130) | - | Unknown | - | - |

## Network Topology

```mermaid
graph LR
  scanner(["Scanner"])
  n192_168_202_1["192.168.202.1"]
  scanner --> n192_168_202_1
```

| Host | Hops | Path |
|---|---|---|
| 192.168.202.1 | 1 | 192.168.202.1 |

## Host: 192.168.202.1

### Verified Information

| Field | Value |
|---|---|
| IP Address | 192.168.202.1 |
| Hostname | N/A |
| Domain | N/A |
| Operating System | Windows |
| NetBIOS Name | DESKTOP-Q1MJKAL |
| Domain/Workgroup | WORKGROUP |
| SMB Signing | required |
| Windows Services | MS-RPC endpoint mapper (135), NetBIOS session (139), SMB (445), Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP) (5357) |

**Active Services**

| Service | Port | Protocol | Version |
|---|---|---|---|
| msrpc | 135 | tcp | Microsoft Windows RPC |
| netbios-ssn | 139 | tcp | Microsoft Windows netbios-ssn |
| microsoft-ds | 445 | tcp | N/A |
| http | 5357 | tcp | Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP) |
| netbios-ns | 137 | udp | N/A |

### Unverified Information

- msrpc 'Microsoft Windows RPC' detected on 135/tcp; version not verified, check it against known CVEs
- netbios-ssn 'Microsoft Windows netbios-ssn' detected on 139/tcp; version not verified, check it against known CVEs
- http 'Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)' detected on 5357/tcp; version not verified, check it against known CVEs
- 53/udp (domain) is open|filtered: not confirmed open
- 67/udp (dhcps) is open|filtered: not confirmed open
- 68/udp (dhcpc) is open|filtered: not confirmed open
- 69/udp (tftp) is open|filtered: not confirmed open
- 123/udp (ntp) is open|filtered: not confirmed open
- 135/udp (msrpc) is open|filtered: not confirmed open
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
- Nmap OS guess: Microsoft Windows 11 24H2 (97% confidence)
- MAC address 00:50:56:C0:00:08 (vendor: VMware)
- Network path: 192.168.202.1

### AI Analysis
> Model: gemma4:e4b | Analyzed: N/A

_AI analysis was skipped because --no-ai was specified._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.202.1 192.168.202.130`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:03 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00029s latency).
MAC Address: 00:50:56:C0:00:08 (VMware)
Nmap scan report for 192.168.202.130
Host is up.
Nmap done: 2 IP addresses (2 hosts up) scanned in 0.14 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:03 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00057s latency).
Not shown: 996 filtered tcp ports (no-response)
PORT     STATE SERVICE       VERSION
135/tcp  open  msrpc         Microsoft Windows RPC
139/tcp  open  netbios-ssn   Microsoft Windows netbios-ssn
445/tcp  open  microsoft-ds?
5357/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
MAC Address: 00:50:56:C0:00:08 (VMware)
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: general purpose|phone
Running (JUST GUESSING): Microsoft Windows 11|10|2022|2008|Phone (97%)
OS CPE: cpe:/o:microsoft:windows_11 cpe:/o:microsoft:windows_10 cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_server_2008::sp1 cpe:/o:microsoft:windows
Aggressive OS guesses: Microsoft Windows 11 24H2 (97%), Microsoft Windows 11 21H2 (96%), Microsoft Windows 10 (91%), Microsoft Windows 10 1607 (91%), Microsoft Windows 10 1703 or Windows 11 21H2 - 23H2 (90%), Microsoft Windows Server 2022 (90%), Microsoft Windows Server 2008 SP1 (88%), Microsoft Windows Phone 7.5 or 8.0 (88%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 20.24 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:04 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00021s latency).

PORT      STATE         SERVICE
53/udp    open|filtered domain
67/udp    open|filtered dhcps
68/udp    open|filtered dhcpc
69/udp    open|filtered tftp
123/udp   open|filtered ntp
135/udp   open|filtered msrpc
137/udp   open          netbios-ns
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
MAC Address: 00:50:56:C0:00:08 (VMware)

Nmap done: 1 IP address (1 host up) scanned in 1.69 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:04 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00020s latency).

PORT    STATE    SERVICE
80/tcp  filtered http
443/tcp filtered https
MAC Address: 00:50:56:C0:00:08 (VMware)

TRACEROUTE
HOP RTT     ADDRESS
1   0.20 ms 192.168.202.1

Nmap done: 1 IP address (1 host up) scanned in 1.42 seconds
```

Command: `nmap -n -Pn -p 139,445 --script smb-os-discovery,smb-protocols,smb-security-mode,smb2-security-mode,smb-enum-shares,smb-enum-users 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:04 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00016s latency).

PORT    STATE SERVICE
139/tcp open  netbios-ssn
445/tcp open  microsoft-ds
MAC Address: 00:50:56:C0:00:08 (VMware)

Host script results:
| smb2-security-mode: 
|   3.1.1: 
|_    Message signing enabled and required
| smb-protocols: 
|   dialects: 
|     2.0.2
|     2.1
|     3.0
|     3.0.2
|_    3.1.1

Nmap done: 1 IP address (1 host up) scanned in 0.28 seconds
```

Command: `smbclient -L //192.168.202.1/ -N`

```
session setup failed: NT_STATUS_ACCESS_DENIED
```

Command: `nmblookup -A 192.168.202.1`

```
Looking up status of 192.168.202.1
	DESKTOP-Q1MJKAL <20> -         M <ACTIVE> 
	WORKGROUP       <00> - <GROUP> M <ACTIVE> 
	DESKTOP-Q1MJKAL <00> -         M <ACTIVE> 

	MAC Address = 00-50-56-C0-00-08
```

Command: `enum4linux-ng -A 192.168.202.1`

```
[92mENUM4LINUX - next generation (v1.3.10)[0m

 ==========================
|    Target Information    |
 ==========================
[94m[*] Target ........... 192.168.202.1[0m
[94m[*] Username ......... ''[0m
[94m[*] Random Username .. 'chmrkliz'[0m
[94m[*] Password ......... ''[0m
[94m[*] Timeout .......... 10 second(s)[0m

 ======================================
|    Listener Scan on 192.168.202.1    |
 ======================================
[94m[*] Checking LDAP[0m
[91m[-] Could not connect to LDAP on 389/tcp: timed out[0m
[94m[*] Checking LDAPS[0m
[91m[-] Could not connect to LDAPS on 636/tcp: timed out[0m
[94m[*] Checking SMB[0m
[92m[+] SMB is accessible on 445/tcp[0m
[94m[*] Checking SMB over NetBIOS[0m
[92m[+] SMB over NetBIOS is accessible on 139/tcp[0m

 ============================================================
|    NetBIOS Names and Workgroup/Domain for 192.168.202.1    |
 ============================================================
[92m[+] Got domain/workgroup name: WORKGROUP[0m
[92m[+] Full NetBIOS names information:
- DESKTOP-Q1MJKAL <20> -         M <ACTIVE>  File Server Service
- WORKGROUP       <00> - <GROUP> M <ACTIVE>  Domain/Workgroup Name
- DESKTOP-Q1MJKAL <00> -         M <ACTIVE>  Workstation Service
- MAC Address = 00-50-56-C0-00-08[0m

 ==========================================
|    SMB Dialect Check on 192.168.202.1    |
 ==========================================
[94m[*] Trying on 445/tcp[0m
[92m[+] Supported dialects and settings:
Supported dialects:
  SMB 1.0: false
  SMB 2.0.2: true
  SMB 2.1: true
  SMB 3.0: true
  SMB 3.1.1: true
Preferred dialect: SMB 3.0
SMB1 only: false
SMB signing required: true[0m

 ============================================================
|    Domain Information via SMB session for 192.168.202.1    |
 ============================================================
[94m[*] Enumerating via unauthenticated SMB session on 445/tcp[0m
[92m[+] Found domain information via SMB
NetBIOS computer name: DESKTOP-Q1MJKAL
NetBIOS domain name: ''
DNS domain: DESKTOP-Q1MJKAL
FQDN: DESKTOP-Q1MJKAL
Derived membership: workgroup member
Derived domain: unknown[0m

 ==========================================
|    RPC Session Check on 192.168.202.1    |
 ==========================================
[94m[*] Check for anonymous access (null session)[0m
[91m[-] Could not establish null session: STATUS_ACCESS_DENIED[0m
[94m[*] Check for guest access[0m
[91m[-] Could not establish guest session: STATUS_LOGON_FAILURE[0m
[91m[-] Sessions failed, neither null nor user sessions were possible[0m

 ================================================
|    OS Information via RPC for 192.168.202.1    |
 ================================================
[94m[*] Enumerating via unauthenticated SMB session on 445/tcp[0m
[92m[+] Found OS information via SMB[0m
[94m[*] Enumerating via 'srvinfo'[0m
[91m[-] Skipping 'srvinfo' run, not possible with provided credentials[0m
[92m[+] After merging OS information we have the following result:
OS: Windows 10, Windows Server 2019, Windows Server 2016
OS version: '10.0'
OS release: ''
OS build: '26100'
Native OS: not supported
Native LAN manager: not supported
Platform id: null
Server type: null
Server type string: null[0m

[93m[!] Aborting remainder of tests since sessions failed, rerun with valid credentials[0m

Completed after 22.42 seconds
```

---

## Host: 192.168.202.130

### Verified Information

| Field | Value |
|---|---|
| IP Address | 192.168.202.130 |
| Hostname | N/A |
| Domain | N/A |
| Operating System | Unknown |

**Active Services**

No open services were detected.

_OS type could not be verified; see Unverified Information._

### Unverified Information

No unverified information was identified.

### AI Analysis
> Model: gemma4:e4b | Analyzed: N/A

_AI analysis was skipped because --no-ai was specified._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.202.1 192.168.202.130`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:03 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00029s latency).
MAC Address: 00:50:56:C0:00:08 (VMware)
Nmap scan report for 192.168.202.130
Host is up.
Nmap done: 2 IP addresses (2 hosts up) scanned in 0.14 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.202.130`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:04 -0500
Nmap scan report for 192.168.202.130
Host is up (0.00016s latency).
All 1000 scanned ports on 192.168.202.130 are in ignored states.
Not shown: 1000 filtered tcp ports (no-response)
Too many fingerprints match this host to give specific OS details
Network Distance: 0 hops

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 103.79 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.202.130`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:06 -0500
Nmap scan report for 192.168.202.130
Host is up (0.000014s latency).

PORT      STATE  SERVICE
53/udp    closed domain
67/udp    closed dhcps
68/udp    closed dhcpc
69/udp    closed tftp
123/udp   closed ntp
135/udp   closed msrpc
137/udp   closed netbios-ns
138/udp   closed netbios-dgm
139/udp   closed netbios-ssn
161/udp   closed snmp
162/udp   closed snmptrap
445/udp   closed microsoft-ds
500/udp   closed isakmp
514/udp   closed syslog
520/udp   closed route
631/udp   closed ipp
1434/udp  closed ms-sql-m
1900/udp  closed upnp
4500/udp  closed nat-t-ike
49152/udp closed unknown

Nmap done: 1 IP address (1 host up) scanned in 0.18 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.202.130`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 20:06 -0500
Nmap scan report for 192.168.202.130
Host is up.

PORT    STATE    SERVICE
80/tcp  filtered http
443/tcp filtered https

Nmap done: 1 IP address (1 host up) scanned in 3.09 seconds
```

---
