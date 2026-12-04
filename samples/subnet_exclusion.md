# Host Enumeration Report

> Authorized security assessment. Handle as confidential.

| Item | Value |
|---|---|
| Tool version | 0.1.0 |
| Scan started | 2026-12-04 00:45:12 UTC |
| Scan finished | 2026-12-04 00:47:38 UTC |
| Duration | 2m 25s |
| Addresses in scope | 253 |
| Addresses excluded | 192.168.202.130 |
| Hosts up | 4 |
| AI analysis | gemma4:e4b at http://localhost:11434 (timeout 120s) |

## Summary

| IP | Hostname | OS | Domain | Open Ports |
|---|---|---|---|---|
| [192.168.202.1](#host-1921682021) | - | Windows | - | 135/tcp, 139/tcp, 445/tcp, 5357/tcp, 137/udp |
| [192.168.202.2](#host-1921682022) | - | Windows | - | 53/tcp, 53/udp |
| [192.168.202.129](#host-192168202129) | - | Linux | - | 22/tcp, 80/tcp |
| [192.168.202.254](#host-192168202254) | - | Unknown | - | - |

## Network Topology

```mermaid
graph LR
  scanner(["Scanner"])
  n192_168_202_129["192.168.202.129"]
  n192_168_202_1["192.168.202.1"]
  n192_168_202_254["192.168.202.254"]
  n192_168_202_2["192.168.202.2"]
  scanner --> n192_168_202_1
  scanner --> n192_168_202_129
  scanner --> n192_168_202_2
  scanner --> n192_168_202_254
```

| Host | Hops | Path |
|---|---|---|
| 192.168.202.1 | 1 | 192.168.202.1 |
| 192.168.202.2 | 1 | 192.168.202.2 |
| 192.168.202.129 | 1 | 192.168.202.129 |
| 192.168.202.254 | 1 | 192.168.202.254 |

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

_AI analysis was skipped: Ollama is not reachable at http://localhost:11434 (is 'ollama serve' running?)._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.202.1 192.168.202.2 192.168.202.3 192.168.202.4 192.168.202.5 192.168.202.6 192.168.202.7 192.168.202.8 192.168.202.9 192.168.202.10 192.168.202.11 192.168.202.12 192.168.202.13 192.168.202.14 192.168.202.15 192.168.202.16 192.168.202.17 192.168.202.18 192.168.202.19 192.168.202.20 192.168.202.21 192.168.202.22 192.168.202.23 192.168.202.24 192.168.202.25 192.168.202.26 192.168.202.27 192.168.202.28 192.168.202.29 192.168.202.30 192.168.202.31 192.168.202.32 192.168.202.33 192.168.202.34 192.168.202.35 192.168.202.36 192.168.202.37 192.168.202.38 192.168.202.39 192.168.202.40 192.168.202.41 192.168.202.42 192.168.202.43 192.168.202.44 192.168.202.45 192.168.202.46 192.168.202.47 192.168.202.48 192.168.202.49 192.168.202.50 192.168.202.51 192.168.202.52 192.168.202.53 192.168.202.54 192.168.202.55 192.168.202.56 192.168.202.57 192.168.202.58 192.168.202.59 192.168.202.60 192.168.202.61 192.168.202.62 192.168.202.63 192.168.202.64 192.168.202.65 192.168.202.66 192.168.202.67 192.168.202.68 192.168.202.69 192.168.202.70 192.168.202.71 192.168.202.72 192.168.202.73 192.168.202.74 192.168.202.75 192.168.202.76 192.168.202.77 192.168.202.78 192.168.202.79 192.168.202.80 192.168.202.81 192.168.202.82 192.168.202.83 192.168.202.84 192.168.202.85 192.168.202.86 192.168.202.87 192.168.202.88 192.168.202.89 192.168.202.90 192.168.202.91 192.168.202.92 192.168.202.93 192.168.202.94 192.168.202.95 192.168.202.96 192.168.202.97 192.168.202.98 192.168.202.99 192.168.202.100 192.168.202.101 192.168.202.102 192.168.202.103 192.168.202.104 192.168.202.105 192.168.202.106 192.168.202.107 192.168.202.108 192.168.202.109 192.168.202.110 192.168.202.111 192.168.202.112 192.168.202.113 192.168.202.114 192.168.202.115 192.168.202.116 192.168.202.117 192.168.202.118 192.168.202.119 192.168.202.120 192.168.202.121 192.168.202.122 192.168.202.123 192.168.202.124 192.168.202.125 192.168.202.126 192.168.202.127 192.168.202.128 192.168.202.129 192.168.202.131 192.168.202.132 192.168.202.133 192.168.202.134 192.168.202.135 192.168.202.136 192.168.202.137 192.168.202.138 192.168.202.139 192.168.202.140 192.168.202.141 192.168.202.142 192.168.202.143 192.168.202.144 192.168.202.145 192.168.202.146 192.168.202.147 192.168.202.148 192.168.202.149 192.168.202.150 192.168.202.151 192.168.202.152 192.168.202.153 192.168.202.154 192.168.202.155 192.168.202.156 192.168.202.157 192.168.202.158 192.168.202.159 192.168.202.160 192.168.202.161 192.168.202.162 192.168.202.163 192.168.202.164 192.168.202.165 192.168.202.166 192.168.202.167 192.168.202.168 192.168.202.169 192.168.202.170 192.168.202.171 192.168.202.172 192.168.202.173 192.168.202.174 192.168.202.175 192.168.202.176 192.168.202.177 192.168.202.178 192.168.202.179 192.168.202.180 192.168.202.181 192.168.202.182 192.168.202.183 192.168.202.184 192.168.202.185 192.168.202.186 192.168.202.187 192.168.202.188 192.168.202.189 192.168.202.190 192.168.202.191 192.168.202.192 192.168.202.193 192.168.202.194 192.168.202.195 192.168.202.196 192.168.202.197 192.168.202.198 192.168.202.199 192.168.202.200 192.168.202.201 192.168.202.202 192.168.202.203 192.168.202.204 192.168.202.205 192.168.202.206 192.168.202.207 192.168.202.208 192.168.202.209 192.168.202.210 192.168.202.211 192.168.202.212 192.168.202.213 192.168.202.214 192.168.202.215 192.168.202.216 192.168.202.217 192.168.202.218 192.168.202.219 192.168.202.220 192.168.202.221 192.168.202.222 192.168.202.223 192.168.202.224 192.168.202.225 192.168.202.226 192.168.202.227 192.168.202.228 192.168.202.229 192.168.202.230 192.168.202.231 192.168.202.232 192.168.202.233 192.168.202.234 192.168.202.235 192.168.202.236 192.168.202.237 192.168.202.238 192.168.202.239 192.168.202.240 192.168.202.241 192.168.202.242 192.168.202.243 192.168.202.244 192.168.202.245 192.168.202.246 192.168.202.247 192.168.202.248 192.168.202.249 192.168.202.250 192.168.202.251 192.168.202.252 192.168.202.253 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00025s latency).
MAC Address: 00:50:56:C0:00:08 (VMware)
Nmap scan report for 192.168.202.2
Host is up (0.00025s latency).
MAC Address: 00:50:56:E4:58:8A (VMware)
Nmap scan report for 192.168.202.129
Host is up (0.00029s latency).
MAC Address: 00:0C:29:25:92:B0 (VMware)
Nmap scan report for 192.168.202.254
Host is up (0.00038s latency).
MAC Address: 00:50:56:E7:D3:38 (VMware)
Nmap done: 253 IP addresses (4 hosts up) scanned in 1.94 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00059s latency).
Not shown: 996 filtered tcp ports (no-response)
PORT     STATE SERVICE       VERSION
135/tcp  open  msrpc         Microsoft Windows RPC
139/tcp  open  netbios-ssn   Microsoft Windows netbios-ssn
445/tcp  open  microsoft-ds?
5357/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
MAC Address: 00:50:56:C0:00:08 (VMware)
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: general purpose|phone
Running (JUST GUESSING): Microsoft Windows 11|10|2022|Phone|2008 (97%)
OS CPE: cpe:/o:microsoft:windows_11 cpe:/o:microsoft:windows_10 cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows cpe:/o:microsoft:windows_server_2008::sp1
Aggressive OS guesses: Microsoft Windows 11 24H2 (97%), Microsoft Windows 11 21H2 (94%), Microsoft Windows 10 1703 or Windows 11 21H2 - 23H2 (90%), Microsoft Windows Server 2022 (90%), Microsoft Windows 10 (90%), Microsoft Windows 10 1607 (89%), Microsoft Windows Phone 7.5 or 8.0 (88%), Microsoft Windows Server 2008 SP1 (87%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 20.30 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00037s latency).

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

Nmap done: 1 IP address (1 host up) scanned in 1.72 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00032s latency).

PORT    STATE    SERVICE
80/tcp  filtered http
443/tcp filtered https
MAC Address: 00:50:56:C0:00:08 (VMware)

TRACEROUTE
HOP RTT     ADDRESS
1   0.31 ms 192.168.202.1

Nmap done: 1 IP address (1 host up) scanned in 1.39 seconds
```

Command: `nmap -n -Pn -p 139,445 --script smb-os-discovery,smb-protocols,smb-security-mode,smb2-security-mode,smb-enum-shares,smb-enum-users 192.168.202.1`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00026s latency).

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

Nmap done: 1 IP address (1 host up) scanned in 0.31 seconds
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
[94m[*] Random Username .. 'uhudohfs'[0m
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

Completed after 22.39 seconds
```

---

## Host: 192.168.202.2

### Verified Information

| Field | Value |
|---|---|
| IP Address | 192.168.202.2 |
| Hostname | N/A |
| Domain | N/A |
| Operating System | Windows |
| Windows Services | DNS (53) |

**Active Services**

| Service | Port | Protocol | Version |
|---|---|---|---|
| domain | 53 | tcp | (unknown banner: Akamai Vantio CacheServe 7.7.3.0.d) |
| domain | 53 | udp | N/A |

### Unverified Information

- domain '(unknown banner: Akamai Vantio CacheServe 7.7.3.0.d)' detected on 53/tcp; version not verified, check it against known CVEs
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
- Nmap OS guess: VMware Player virtual NAT device (89% confidence)
- MAC address 00:50:56:E4:58:8A (vendor: VMware)
- Network path: 192.168.202.2
- OS type Windows identified with medium confidence. Evidence: nmap OS CPE: cpe:/a:vmware:player cpe:/o:microsoft:windows_xp::sp3 cpe:/o:microsoft:windows_7 cpe:/o:microsoft:windows_server_2012

### AI Analysis
> Model: gemma4:e4b | Analyzed: N/A

_AI analysis was skipped: Ollama is not reachable at http://localhost:11434 (is 'ollama serve' running?)._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.202.1 192.168.202.2 192.168.202.3 192.168.202.4 192.168.202.5 192.168.202.6 192.168.202.7 192.168.202.8 192.168.202.9 192.168.202.10 192.168.202.11 192.168.202.12 192.168.202.13 192.168.202.14 192.168.202.15 192.168.202.16 192.168.202.17 192.168.202.18 192.168.202.19 192.168.202.20 192.168.202.21 192.168.202.22 192.168.202.23 192.168.202.24 192.168.202.25 192.168.202.26 192.168.202.27 192.168.202.28 192.168.202.29 192.168.202.30 192.168.202.31 192.168.202.32 192.168.202.33 192.168.202.34 192.168.202.35 192.168.202.36 192.168.202.37 192.168.202.38 192.168.202.39 192.168.202.40 192.168.202.41 192.168.202.42 192.168.202.43 192.168.202.44 192.168.202.45 192.168.202.46 192.168.202.47 192.168.202.48 192.168.202.49 192.168.202.50 192.168.202.51 192.168.202.52 192.168.202.53 192.168.202.54 192.168.202.55 192.168.202.56 192.168.202.57 192.168.202.58 192.168.202.59 192.168.202.60 192.168.202.61 192.168.202.62 192.168.202.63 192.168.202.64 192.168.202.65 192.168.202.66 192.168.202.67 192.168.202.68 192.168.202.69 192.168.202.70 192.168.202.71 192.168.202.72 192.168.202.73 192.168.202.74 192.168.202.75 192.168.202.76 192.168.202.77 192.168.202.78 192.168.202.79 192.168.202.80 192.168.202.81 192.168.202.82 192.168.202.83 192.168.202.84 192.168.202.85 192.168.202.86 192.168.202.87 192.168.202.88 192.168.202.89 192.168.202.90 192.168.202.91 192.168.202.92 192.168.202.93 192.168.202.94 192.168.202.95 192.168.202.96 192.168.202.97 192.168.202.98 192.168.202.99 192.168.202.100 192.168.202.101 192.168.202.102 192.168.202.103 192.168.202.104 192.168.202.105 192.168.202.106 192.168.202.107 192.168.202.108 192.168.202.109 192.168.202.110 192.168.202.111 192.168.202.112 192.168.202.113 192.168.202.114 192.168.202.115 192.168.202.116 192.168.202.117 192.168.202.118 192.168.202.119 192.168.202.120 192.168.202.121 192.168.202.122 192.168.202.123 192.168.202.124 192.168.202.125 192.168.202.126 192.168.202.127 192.168.202.128 192.168.202.129 192.168.202.131 192.168.202.132 192.168.202.133 192.168.202.134 192.168.202.135 192.168.202.136 192.168.202.137 192.168.202.138 192.168.202.139 192.168.202.140 192.168.202.141 192.168.202.142 192.168.202.143 192.168.202.144 192.168.202.145 192.168.202.146 192.168.202.147 192.168.202.148 192.168.202.149 192.168.202.150 192.168.202.151 192.168.202.152 192.168.202.153 192.168.202.154 192.168.202.155 192.168.202.156 192.168.202.157 192.168.202.158 192.168.202.159 192.168.202.160 192.168.202.161 192.168.202.162 192.168.202.163 192.168.202.164 192.168.202.165 192.168.202.166 192.168.202.167 192.168.202.168 192.168.202.169 192.168.202.170 192.168.202.171 192.168.202.172 192.168.202.173 192.168.202.174 192.168.202.175 192.168.202.176 192.168.202.177 192.168.202.178 192.168.202.179 192.168.202.180 192.168.202.181 192.168.202.182 192.168.202.183 192.168.202.184 192.168.202.185 192.168.202.186 192.168.202.187 192.168.202.188 192.168.202.189 192.168.202.190 192.168.202.191 192.168.202.192 192.168.202.193 192.168.202.194 192.168.202.195 192.168.202.196 192.168.202.197 192.168.202.198 192.168.202.199 192.168.202.200 192.168.202.201 192.168.202.202 192.168.202.203 192.168.202.204 192.168.202.205 192.168.202.206 192.168.202.207 192.168.202.208 192.168.202.209 192.168.202.210 192.168.202.211 192.168.202.212 192.168.202.213 192.168.202.214 192.168.202.215 192.168.202.216 192.168.202.217 192.168.202.218 192.168.202.219 192.168.202.220 192.168.202.221 192.168.202.222 192.168.202.223 192.168.202.224 192.168.202.225 192.168.202.226 192.168.202.227 192.168.202.228 192.168.202.229 192.168.202.230 192.168.202.231 192.168.202.232 192.168.202.233 192.168.202.234 192.168.202.235 192.168.202.236 192.168.202.237 192.168.202.238 192.168.202.239 192.168.202.240 192.168.202.241 192.168.202.242 192.168.202.243 192.168.202.244 192.168.202.245 192.168.202.246 192.168.202.247 192.168.202.248 192.168.202.249 192.168.202.250 192.168.202.251 192.168.202.252 192.168.202.253 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00025s latency).
MAC Address: 00:50:56:C0:00:08 (VMware)
Nmap scan report for 192.168.202.2
Host is up (0.00025s latency).
MAC Address: 00:50:56:E4:58:8A (VMware)
Nmap scan report for 192.168.202.129
Host is up (0.00029s latency).
MAC Address: 00:0C:29:25:92:B0 (VMware)
Nmap scan report for 192.168.202.254
Host is up (0.00038s latency).
MAC Address: 00:50:56:E7:D3:38 (VMware)
Nmap done: 253 IP addresses (4 hosts up) scanned in 1.94 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.202.2`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:46 -0500
Nmap scan report for 192.168.202.2
Host is up (0.00079s latency).
Not shown: 999 closed tcp ports (reset)
PORT   STATE SERVICE VERSION
53/tcp open  domain  (unknown banner: Akamai Vantio CacheServe 7.7.3.0.d)
1 service unrecognized despite returning data. If you know the service/version, please submit the following fingerprint at https://nmap.org/cgi-bin/submit.cgi?new-service :
SF-Port53-TCP:V=7.99%I=7%D=12/3%Time=6B120D57%P=x86_64-pc-linux-gnu%r(DNSV
SF:ersionBindReqTCP,4F,"\0M\0\x06\x81\x80\0\x01\0\x01\0\0\0\0\x07version\x
SF:04bind\0\0\x10\0\x03\xc0\x0c\0\x10\0\x03\0\0\0\x01\0#\"Akamai\x20Vantio
SF:\x20CacheServe\x207\.7\.3\.0\.d");
MAC Address: 00:50:56:E4:58:8A (VMware)
Device type: specialized|general purpose
Running (JUST GUESSING): VMware Player (89%), Microsoft Windows XP|7|2012 (86%)
OS CPE: cpe:/a:vmware:player cpe:/o:microsoft:windows_xp::sp3 cpe:/o:microsoft:windows_7 cpe:/o:microsoft:windows_server_2012
Aggressive OS guesses: VMware Player virtual NAT device (89%), Microsoft Windows XP SP3 or Windows 7 or Windows Server 2012 (86%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 14.96 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.202.2`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:46 -0500
Nmap scan report for 192.168.202.2
Host is up (0.0046s latency).

PORT      STATE         SERVICE
53/udp    open          domain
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
MAC Address: 00:50:56:E4:58:8A (VMware)

Nmap done: 1 IP address (1 host up) scanned in 1.71 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.202.2`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:46 -0500
Nmap scan report for 192.168.202.2
Host is up (0.00039s latency).

PORT    STATE  SERVICE
80/tcp  closed http
443/tcp closed https
MAC Address: 00:50:56:E4:58:8A (VMware)

TRACEROUTE
HOP RTT     ADDRESS
1   0.39 ms 192.168.202.2

Nmap done: 1 IP address (1 host up) scanned in 0.20 seconds
```

Command: `nmap -n -Pn -p 445 --script smb-os-discovery,smb-protocols,smb-security-mode,smb2-security-mode,smb-enum-shares,smb-enum-users 192.168.202.2`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:46 -0500
Nmap scan report for 192.168.202.2
Host is up (0.00028s latency).

PORT    STATE  SERVICE
445/tcp closed microsoft-ds
MAC Address: 00:50:56:E4:58:8A (VMware)

Nmap done: 1 IP address (1 host up) scanned in 0.24 seconds
```

Command: `smbclient -L //192.168.202.2/ -N`

```
do_connect: Connection to 192.168.202.2 failed (Error NT_STATUS_CONNECTION_REFUSED)
```

Command: `nmblookup -A 192.168.202.2`

```
Looking up status of 192.168.202.2
No reply from 192.168.202.2
```

Command: `enum4linux-ng -A 192.168.202.2`

```
[92mENUM4LINUX - next generation (v1.3.10)[0m

 ==========================
|    Target Information    |
 ==========================
[94m[*] Target ........... 192.168.202.2[0m
[94m[*] Username ......... ''[0m
[94m[*] Random Username .. 'wbocuqig'[0m
[94m[*] Password ......... ''[0m
[94m[*] Timeout .......... 10 second(s)[0m

 ======================================
|    Listener Scan on 192.168.202.2    |
 ======================================
[94m[*] Checking LDAP[0m
[91m[-] Could not connect to LDAP on 389/tcp: connection refused[0m
[94m[*] Checking LDAPS[0m
[91m[-] Could not connect to LDAPS on 636/tcp: connection refused[0m
[94m[*] Checking SMB[0m
[91m[-] Could not connect to SMB on 445/tcp: connection refused[0m
[94m[*] Checking SMB over NetBIOS[0m
[91m[-] Could not connect to SMB over NetBIOS on 139/tcp: connection refused[0m

 ============================================================
|    NetBIOS Names and Workgroup/Domain for 192.168.202.2    |
 ============================================================
[91m[-] Could not get NetBIOS names information via 'nmblookup': timed out[0m

[93m[!] Aborting remainder of tests since neither SMB nor LDAP are accessible[0m

Completed after 10.03 seconds
```

---

## Host: 192.168.202.129

### Verified Information

| Field | Value |
|---|---|
| IP Address | 192.168.202.129 |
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
- 514/udp (syslog) is open|filtered: not confirmed open
- 4500/udp (nat-t-ike) is open|filtered: not confirmed open
- Nmap OS guess: Linux 4.15 - 5.19 (97% confidence)
- MAC address 00:0C:29:25:92:B0 (vendor: VMware)
- Network path: 192.168.202.129

### AI Analysis
> Model: gemma4:e4b | Analyzed: N/A

_AI analysis was skipped: Ollama is not reachable at http://localhost:11434 (is 'ollama serve' running?)._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.202.1 192.168.202.2 192.168.202.3 192.168.202.4 192.168.202.5 192.168.202.6 192.168.202.7 192.168.202.8 192.168.202.9 192.168.202.10 192.168.202.11 192.168.202.12 192.168.202.13 192.168.202.14 192.168.202.15 192.168.202.16 192.168.202.17 192.168.202.18 192.168.202.19 192.168.202.20 192.168.202.21 192.168.202.22 192.168.202.23 192.168.202.24 192.168.202.25 192.168.202.26 192.168.202.27 192.168.202.28 192.168.202.29 192.168.202.30 192.168.202.31 192.168.202.32 192.168.202.33 192.168.202.34 192.168.202.35 192.168.202.36 192.168.202.37 192.168.202.38 192.168.202.39 192.168.202.40 192.168.202.41 192.168.202.42 192.168.202.43 192.168.202.44 192.168.202.45 192.168.202.46 192.168.202.47 192.168.202.48 192.168.202.49 192.168.202.50 192.168.202.51 192.168.202.52 192.168.202.53 192.168.202.54 192.168.202.55 192.168.202.56 192.168.202.57 192.168.202.58 192.168.202.59 192.168.202.60 192.168.202.61 192.168.202.62 192.168.202.63 192.168.202.64 192.168.202.65 192.168.202.66 192.168.202.67 192.168.202.68 192.168.202.69 192.168.202.70 192.168.202.71 192.168.202.72 192.168.202.73 192.168.202.74 192.168.202.75 192.168.202.76 192.168.202.77 192.168.202.78 192.168.202.79 192.168.202.80 192.168.202.81 192.168.202.82 192.168.202.83 192.168.202.84 192.168.202.85 192.168.202.86 192.168.202.87 192.168.202.88 192.168.202.89 192.168.202.90 192.168.202.91 192.168.202.92 192.168.202.93 192.168.202.94 192.168.202.95 192.168.202.96 192.168.202.97 192.168.202.98 192.168.202.99 192.168.202.100 192.168.202.101 192.168.202.102 192.168.202.103 192.168.202.104 192.168.202.105 192.168.202.106 192.168.202.107 192.168.202.108 192.168.202.109 192.168.202.110 192.168.202.111 192.168.202.112 192.168.202.113 192.168.202.114 192.168.202.115 192.168.202.116 192.168.202.117 192.168.202.118 192.168.202.119 192.168.202.120 192.168.202.121 192.168.202.122 192.168.202.123 192.168.202.124 192.168.202.125 192.168.202.126 192.168.202.127 192.168.202.128 192.168.202.129 192.168.202.131 192.168.202.132 192.168.202.133 192.168.202.134 192.168.202.135 192.168.202.136 192.168.202.137 192.168.202.138 192.168.202.139 192.168.202.140 192.168.202.141 192.168.202.142 192.168.202.143 192.168.202.144 192.168.202.145 192.168.202.146 192.168.202.147 192.168.202.148 192.168.202.149 192.168.202.150 192.168.202.151 192.168.202.152 192.168.202.153 192.168.202.154 192.168.202.155 192.168.202.156 192.168.202.157 192.168.202.158 192.168.202.159 192.168.202.160 192.168.202.161 192.168.202.162 192.168.202.163 192.168.202.164 192.168.202.165 192.168.202.166 192.168.202.167 192.168.202.168 192.168.202.169 192.168.202.170 192.168.202.171 192.168.202.172 192.168.202.173 192.168.202.174 192.168.202.175 192.168.202.176 192.168.202.177 192.168.202.178 192.168.202.179 192.168.202.180 192.168.202.181 192.168.202.182 192.168.202.183 192.168.202.184 192.168.202.185 192.168.202.186 192.168.202.187 192.168.202.188 192.168.202.189 192.168.202.190 192.168.202.191 192.168.202.192 192.168.202.193 192.168.202.194 192.168.202.195 192.168.202.196 192.168.202.197 192.168.202.198 192.168.202.199 192.168.202.200 192.168.202.201 192.168.202.202 192.168.202.203 192.168.202.204 192.168.202.205 192.168.202.206 192.168.202.207 192.168.202.208 192.168.202.209 192.168.202.210 192.168.202.211 192.168.202.212 192.168.202.213 192.168.202.214 192.168.202.215 192.168.202.216 192.168.202.217 192.168.202.218 192.168.202.219 192.168.202.220 192.168.202.221 192.168.202.222 192.168.202.223 192.168.202.224 192.168.202.225 192.168.202.226 192.168.202.227 192.168.202.228 192.168.202.229 192.168.202.230 192.168.202.231 192.168.202.232 192.168.202.233 192.168.202.234 192.168.202.235 192.168.202.236 192.168.202.237 192.168.202.238 192.168.202.239 192.168.202.240 192.168.202.241 192.168.202.242 192.168.202.243 192.168.202.244 192.168.202.245 192.168.202.246 192.168.202.247 192.168.202.248 192.168.202.249 192.168.202.250 192.168.202.251 192.168.202.252 192.168.202.253 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00025s latency).
MAC Address: 00:50:56:C0:00:08 (VMware)
Nmap scan report for 192.168.202.2
Host is up (0.00025s latency).
MAC Address: 00:50:56:E4:58:8A (VMware)
Nmap scan report for 192.168.202.129
Host is up (0.00029s latency).
MAC Address: 00:0C:29:25:92:B0 (VMware)
Nmap scan report for 192.168.202.254
Host is up (0.00038s latency).
MAC Address: 00:50:56:E7:D3:38 (VMware)
Nmap done: 253 IP addresses (4 hosts up) scanned in 1.94 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.202.129`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:46 -0500
Nmap scan report for 192.168.202.129
Host is up (0.00067s latency).
Not shown: 998 closed tcp ports (reset)
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0)
80/tcp open  http    aiohttp 3.13.5 (Python 3.14)
MAC Address: 00:0C:29:25:92:B0 (VMware)
Aggressive OS guesses: Linux 4.15 - 5.19 (97%), Linux 6.18 (94%), Android 11 (Linux 4.9) (93%), Android 12 (Linux 5.4) (93%), Linux 3.8 (93%), Android 10 - 12 (Linux 4.14 - 4.19) (93%), Linux 3.2 - 4.14 (93%), Linux 5.4 - 5.10 (93%), OpenWrt 21.02 (Linux 5.4) (93%), MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3) (93%)
No exact OS matches for host (If you know what OS is running on it, see https://nmap.org/submit/ ).
TCP/IP fingerprint:
OS:SCAN(V=7.99%E=4%D=12/3%OT=22%CT=1%CU=36958%PV=Y%DS=1%DC=D%G=Y%M=000C29%T
OS:M=6B120D83%P=x86_64-pc-linux-gnu)SEQ(SP=104%GCD=1%ISR=108%TI=Z%CI=Z%II=I
OS:%TS=21)SEQ(SP=104%GCD=1%ISR=10B%TI=Z%CI=Z%II=I%TS=21)SEQ(SP=107%GCD=1%IS
OS:R=10B%TI=Z%CI=Z%II=I%TS=21)SEQ(SP=107%GCD=1%ISR=10D%TI=Z%CI=Z%II=I%TS=21
OS:)SEQ(SP=FE%GCD=2%ISR=10D%TI=Z%CI=Z%II=I%TS=22)OPS(O1=M5B4ST11NWA%O2=M5B4
OS:ST11NWA%O3=M5B4NNT11NWA%O4=M5B4ST11NWA%O5=M5B4ST11NWA%O6=M5B4ST11)WIN(W1
OS:=FE88%W2=FE88%W3=FE88%W4=FE88%W5=FE88%W6=FE88)ECN(R=Y%DF=Y%T=40%W=FAF0%O
OS:=M5B4NNSNWA%CC=Y%Q=)T1(R=Y%DF=Y%T=40%S=O%A=S+%F=AS%RD=0%Q=)T2(R=N)T3(R=N
OS:)T4(R=Y%DF=Y%T=40%W=0%S=A%A=Z%F=R%O=%RD=0%Q=)T5(R=Y%DF=Y%T=40%W=0%S=Z%A=
OS:S+%F=AR%O=%RD=0%Q=)T6(R=Y%DF=Y%T=40%W=0%S=A%A=Z%F=R%O=%RD=0%Q=)T7(R=Y%DF
OS:=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)U1(R=Y%DF=N%T=40%IPL=164%UN=0%RIPL=
OS:G%RID=G%RIPCK=G%RUCK=G%RUD=G)IE(R=Y%DFI=N%T=40%CD=S)

Network Distance: 1 hop
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 17.93 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.202.129`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:46 -0500
Warning: 192.168.202.129 giving up on port because retransmission cap hit (6).
Nmap scan report for 192.168.202.129
Host is up (0.00069s latency).

PORT      STATE         SERVICE
53/udp    open|filtered domain
67/udp    open|filtered dhcps
68/udp    open|filtered dhcpc
69/udp    closed        tftp
123/udp   closed        ntp
135/udp   closed        msrpc
137/udp   closed        netbios-ns
138/udp   closed        netbios-dgm
139/udp   closed        netbios-ssn
161/udp   closed        snmp
162/udp   closed        snmptrap
445/udp   closed        microsoft-ds
500/udp   closed        isakmp
514/udp   open|filtered syslog
520/udp   closed        route
631/udp   closed        ipp
1434/udp  closed        ms-sql-m
1900/udp  closed        upnp
4500/udp  open|filtered nat-t-ike
49152/udp closed        unknown
MAC Address: 00:0C:29:25:92:B0 (VMware)

Nmap done: 1 IP address (1 host up) scanned in 10.36 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.202.129`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:47 -0500
Nmap scan report for 192.168.202.129
Host is up (0.00049s latency).

PORT    STATE  SERVICE
80/tcp  open   http
443/tcp closed https
MAC Address: 00:0C:29:25:92:B0 (VMware)

TRACEROUTE
HOP RTT     ADDRESS
1   0.49 ms 192.168.202.129

Nmap done: 1 IP address (1 host up) scanned in 0.18 seconds
```

---

## Host: 192.168.202.254

### Verified Information

| Field | Value |
|---|---|
| IP Address | 192.168.202.254 |
| Hostname | N/A |
| Domain | N/A |
| Operating System | Unknown |

**Active Services**

No open services were detected.

_OS type could not be verified; see Unverified Information._

### Unverified Information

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
- MAC address 00:50:56:E7:D3:38 (vendor: VMware)
- Network path: 192.168.202.254

### AI Analysis
> Model: gemma4:e4b | Analyzed: N/A

_AI analysis was skipped: Ollama is not reachable at http://localhost:11434 (is 'ollama serve' running?)._

### Command Outputs

Command: `nmap -n -sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 192.168.202.1 192.168.202.2 192.168.202.3 192.168.202.4 192.168.202.5 192.168.202.6 192.168.202.7 192.168.202.8 192.168.202.9 192.168.202.10 192.168.202.11 192.168.202.12 192.168.202.13 192.168.202.14 192.168.202.15 192.168.202.16 192.168.202.17 192.168.202.18 192.168.202.19 192.168.202.20 192.168.202.21 192.168.202.22 192.168.202.23 192.168.202.24 192.168.202.25 192.168.202.26 192.168.202.27 192.168.202.28 192.168.202.29 192.168.202.30 192.168.202.31 192.168.202.32 192.168.202.33 192.168.202.34 192.168.202.35 192.168.202.36 192.168.202.37 192.168.202.38 192.168.202.39 192.168.202.40 192.168.202.41 192.168.202.42 192.168.202.43 192.168.202.44 192.168.202.45 192.168.202.46 192.168.202.47 192.168.202.48 192.168.202.49 192.168.202.50 192.168.202.51 192.168.202.52 192.168.202.53 192.168.202.54 192.168.202.55 192.168.202.56 192.168.202.57 192.168.202.58 192.168.202.59 192.168.202.60 192.168.202.61 192.168.202.62 192.168.202.63 192.168.202.64 192.168.202.65 192.168.202.66 192.168.202.67 192.168.202.68 192.168.202.69 192.168.202.70 192.168.202.71 192.168.202.72 192.168.202.73 192.168.202.74 192.168.202.75 192.168.202.76 192.168.202.77 192.168.202.78 192.168.202.79 192.168.202.80 192.168.202.81 192.168.202.82 192.168.202.83 192.168.202.84 192.168.202.85 192.168.202.86 192.168.202.87 192.168.202.88 192.168.202.89 192.168.202.90 192.168.202.91 192.168.202.92 192.168.202.93 192.168.202.94 192.168.202.95 192.168.202.96 192.168.202.97 192.168.202.98 192.168.202.99 192.168.202.100 192.168.202.101 192.168.202.102 192.168.202.103 192.168.202.104 192.168.202.105 192.168.202.106 192.168.202.107 192.168.202.108 192.168.202.109 192.168.202.110 192.168.202.111 192.168.202.112 192.168.202.113 192.168.202.114 192.168.202.115 192.168.202.116 192.168.202.117 192.168.202.118 192.168.202.119 192.168.202.120 192.168.202.121 192.168.202.122 192.168.202.123 192.168.202.124 192.168.202.125 192.168.202.126 192.168.202.127 192.168.202.128 192.168.202.129 192.168.202.131 192.168.202.132 192.168.202.133 192.168.202.134 192.168.202.135 192.168.202.136 192.168.202.137 192.168.202.138 192.168.202.139 192.168.202.140 192.168.202.141 192.168.202.142 192.168.202.143 192.168.202.144 192.168.202.145 192.168.202.146 192.168.202.147 192.168.202.148 192.168.202.149 192.168.202.150 192.168.202.151 192.168.202.152 192.168.202.153 192.168.202.154 192.168.202.155 192.168.202.156 192.168.202.157 192.168.202.158 192.168.202.159 192.168.202.160 192.168.202.161 192.168.202.162 192.168.202.163 192.168.202.164 192.168.202.165 192.168.202.166 192.168.202.167 192.168.202.168 192.168.202.169 192.168.202.170 192.168.202.171 192.168.202.172 192.168.202.173 192.168.202.174 192.168.202.175 192.168.202.176 192.168.202.177 192.168.202.178 192.168.202.179 192.168.202.180 192.168.202.181 192.168.202.182 192.168.202.183 192.168.202.184 192.168.202.185 192.168.202.186 192.168.202.187 192.168.202.188 192.168.202.189 192.168.202.190 192.168.202.191 192.168.202.192 192.168.202.193 192.168.202.194 192.168.202.195 192.168.202.196 192.168.202.197 192.168.202.198 192.168.202.199 192.168.202.200 192.168.202.201 192.168.202.202 192.168.202.203 192.168.202.204 192.168.202.205 192.168.202.206 192.168.202.207 192.168.202.208 192.168.202.209 192.168.202.210 192.168.202.211 192.168.202.212 192.168.202.213 192.168.202.214 192.168.202.215 192.168.202.216 192.168.202.217 192.168.202.218 192.168.202.219 192.168.202.220 192.168.202.221 192.168.202.222 192.168.202.223 192.168.202.224 192.168.202.225 192.168.202.226 192.168.202.227 192.168.202.228 192.168.202.229 192.168.202.230 192.168.202.231 192.168.202.232 192.168.202.233 192.168.202.234 192.168.202.235 192.168.202.236 192.168.202.237 192.168.202.238 192.168.202.239 192.168.202.240 192.168.202.241 192.168.202.242 192.168.202.243 192.168.202.244 192.168.202.245 192.168.202.246 192.168.202.247 192.168.202.248 192.168.202.249 192.168.202.250 192.168.202.251 192.168.202.252 192.168.202.253 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:45 -0500
Nmap scan report for 192.168.202.1
Host is up (0.00025s latency).
MAC Address: 00:50:56:C0:00:08 (VMware)
Nmap scan report for 192.168.202.2
Host is up (0.00025s latency).
MAC Address: 00:50:56:E4:58:8A (VMware)
Nmap scan report for 192.168.202.129
Host is up (0.00029s latency).
MAC Address: 00:0C:29:25:92:B0 (VMware)
Nmap scan report for 192.168.202.254
Host is up (0.00038s latency).
MAC Address: 00:50:56:E7:D3:38 (VMware)
Nmap done: 253 IP addresses (4 hosts up) scanned in 1.94 seconds
```

Command: `nmap -n -Pn -sS -sV --top-ports 1000 -T4 -O --osscan-guess 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:47 -0500
Nmap scan report for 192.168.202.254
Host is up (0.00024s latency).
All 1000 scanned ports on 192.168.202.254 are in ignored states.
Not shown: 1000 filtered tcp ports (no-response)
MAC Address: 00:50:56:E7:D3:38 (VMware)
Too many fingerprints match this host to give specific OS details
Network Distance: 1 hop

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 24.16 seconds
```

Command: `nmap -n -Pn -sU --top-ports 20 -T4 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:47 -0500
Nmap scan report for 192.168.202.254
Host is up (0.00033s latency).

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
MAC Address: 00:50:56:E7:D3:38 (VMware)

Nmap done: 1 IP address (1 host up) scanned in 1.75 seconds
```

Command: `nmap -n -Pn -p 80,443 --traceroute 192.168.202.254`

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-03 19:47 -0500
Nmap scan report for 192.168.202.254
Host is up (0.00041s latency).

PORT    STATE    SERVICE
80/tcp  filtered http
443/tcp filtered https
MAC Address: 00:50:56:E7:D3:38 (VMware)

TRACEROUTE
HOP RTT     ADDRESS
1   0.41 ms 192.168.202.254

Nmap done: 1 IP address (1 host up) scanned in 1.39 seconds
```

---
