# Chapter 5: Enumeration Lab

**Name:** Jad Nabil bin Jefri

**Student ID:** 52215226019

**Class:** L01 - B01

**Victim Machine:** Metasploitable 2 (IP: 192.168.56.106)

**Attacker Machine:** Windows 10 (VirtualBox)

---

## SECTION A — BASIC ENUMERATION

### Challenge 1 — NetBIOS Enumeration

**Command:**
```sh
`nmap -Pn -p445 --script smb-os-discovery 192.168.56.106` (Nmap TCP)
```

**Evidence:**

<img width="1241" height="952" alt="image" src="https://github.com/user-attachments/assets/b09b0659-fe0b-4369-9439-1bee5b562265" />

**Findings:**
* **OS:** Unix (Samba 3.0.20-Debian)

* **Computer name:** metasploitable

* **Domain name:** localdomain

* **QDN:** metasploitable.localdomain

* **System time:** 2026-12-12T22:37:39-05:00

* **Interpretation/Analysis:**

The SMB service (port 445) is exposed and actively responding to unauthenticated queries. The enumeration successfully revealed critical system information, including the exact hostname (metasploitable), the local domain (localdomain), and the underlying operating system. Most importantly, it identified the system as running Samba version 3.0.20. This is an outdated and highly vulnerable version of the SMB protocol. An attacker can use this specific version number to search for known exploits (such as remote code execution vulnerabilities) and target the file-sharing service.

**Limitations:**
While the script successfully identified the host and domain, the NetBIOS computer name field returned blank. Additionally, if the firewall on the target had been configured to drop traffic on port 445, this discovery would not have been possible.

---

### Challenge 2 - Fast Nmap Scan

**Command:**
```sh
`nmap -F 192.168.56.106
```

**Evidence:** 

<img width="1072" height="637" alt="Screenshot 2026-12-13 113215" src="https://github.com/user-attachments/assets/d6a763b1-377c-4ae2-b1f8-67d3163ab93a" />

**Findings:**

The fast scan revealed a massive attack surface with 18 open TCP ports, including:

* 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 80 (HTTP)

* 139 & 445 (SMB/NetBIOS)

* 3306 (MySQL), 5432 (PostgreSQL)

* 5900 (VNC), 6000 (X11)

**Interpretation/Analysis:**
The target has a massive attack surface. The presence of legacy protocols Telnet (port 23) and FTP (port 21) indicates poor security hygiene. Exposing database like MYSQL and PostgreSQL directly to the network is a critical misconfiguration, as is exposing remote desktop services like VNC (5900)

**Limitation:**
The -F flag only scans the top 100 most common ports. It is possible that other vulnerable services are running on higher, non-standard ports.


### Challenge 3 - DNS Records

**Command:** 
```bash
nslookup google.com
nslookup -type=MX google.com 8.8.8.8
nslookup -type=NS google.com 8.8.8.8
```

**Evidence:**

<img width="715" height="406" alt="Screenshot 2026-12-13 120215" src="https://github.com/user-attachments/assets/de1118a6-a299-4c04-942e-633b09766e5b" />

<img width="908" height="173" alt="image" src="https://github.com/user-attachments/assets/53328dab-765f-4d64-a945-d34da3169c35" />

<img width="917" height="230" alt="image" src="https://github.com/user-attachments/assets/35103eff-98a3-47ed-ac3d-36b543c70bc4" />

**Findings:**

* **A/AAAA Record:** Resolved to IPv4 addresses (e.g., 173.194.118.x) and IPv6 addresses (2404:6800...).

* **MX Records:** Discovered smtp.google.com (MX preference = 10).

* **NS Records:** Discover authoritative name servers ns1, ns2, ns3, and ns4.google.com

**Interpretation/Analysis:**
Public DNS enumeration allows an attacker to map an an organization's external infrastructure. By finding MX records, an attacker identifies where to direct phishing campaigns. By finding NS records, an attacker can check if the domain is vulnerable to a DNS Zone Transfer.

**Limitations:**
During the initial attempt, Windows nslookup returned the default A/AAAA records instead of the requested MX/NS records. This occurred because the query was sent to the local VirtualBox/ISP DNS resolver (fe80::1) which did not properly forward the specific record type requests. To bypass this local limitation, the queries had to be explicitly directed to a public DNS resolver (8.8.8.80

### Challenge 4 — SNMPwalk

**Command:**
`snmpwalk -v2c -c public 192.168.56.106` 

**Evidence:**

<img width="482" height="67" alt="image" src="https://github.com/user-attachments/assets/dffc1d28-58f7-44fa-b100-e1ee8004fa8b" />

**Findings:**
The SNMP query returned Timeout: No Response from 192.168.56.106. No SNMP MIB tree data (sysDescr, sysName, interfaces, or processes) was retrieved.

**Interpretation/Analysis:**
The timeout indicates that no SNMP response was received from UDP port 161 on the victim. This can occur because:

* The SNMP daemon (snmpd) on Metasploitable 2 is not running, or

* It is configured to listen only on 127.0.0.1 (localhost) and does not accept external queries, or

* UDP packets to port 161 are being dropped in the VirtualBox network.

**Limitation:**

SNMP uses UDP, which is connectionless, so a lack of response cannot be distinguished from a filtered port or a downed service. Additionally, Metasploitable 2's Ubuntu 8.04 repositories (us.archive.ubuntu.com) are offline, preventing apt-get install snmp or snmpwalk from being installed locally. Nmap UDP scans from Windows also returned 0 hosts up. Under these constraints, SNMP enumeration could not be completed.

### Challenge 5 — TTL OS Fingerprinting

**Command:**
```bash
ping 192.168.56.106
```

**Evidence:**

<img width="901" height="297" alt="image" src="https://github.com/user-attachments/assets/65488e2c-5997-4a1f-9d66-61fd9b6cccca" />

**Interpretation/Analysis:**
A TTL value of 64 is the default initial TTL for Linux and Unix-like operating systems (Windows uses 128; Cisco/BSD use 255). Since the target is on the same local VirtualBox network, no router hops decrement the TTL. This identifies the target as Linux/Unix, which matches Metasploitable 2 (Ubuntu 8.04, kernel 2.6.24).

**Limitation:**
TTL values can be modified or spoofed by firewalls, routers, or proxies between the attacker and the victim. If packets traverse multiple hops, the TTL would decrement and could cause misidentification (e.g., TTL=63 after one hop). In this lab, the host is on the same VirtualBox network, so no hops occurred.

### Challenge 6 — Anonymous LDAP Query

**Command:**
1. `nmap -Pn -p389 --script ldap-rootdse 192.168.56.106` (Windows)
2. `ldapsearch -x -H ldap://192.168.56.106 -b "dc=example,dc=com"` (Kali)

**Evidence:**

*Nmap port check showing 389/tcp closed:*
<img width="966" height="252" alt="image" src="https://github.com/user-attachments/assets/443120e3-e217-44e7-bf19-733f0b565a2c" />


*Kali ldapsearch failing to contact server:*
<img width="773" height="61" alt="image" src="https://github.com/user-attachments/assets/edab0bf6-c130-4ce0-b7ec-a613a60f54f9" />


**Findings:**
*   Port **389/tcp** is **closed**.
*   The `ldap-rootdse` Nmap script did not run because no LDAP service is listening.
*   Kali's `ldapsearch` returned `Can't contact LDAP server (-1)`.
*   No anonymous bind was possible, and no directory objects were returned.

**Interpretation/Analysis:**
The target (Metasploitable 2) does not run an LDAP server by default, so port 389 is closed. Therefore, anonymous LDAP enumeration is not applicable on this victim machine. This confirms that the target is not exposing directory services to the network. If a vulnerable LDAP server were present (e.g., OpenLDAP on another Linux VM or Active Directory on Windows Server), an attacker could attempt an anonymous bind to dump user objects and organizational structure.

**Limitations:**
- Metasploitable 2 has no LDAP service installed; thus this challenge cannot produce a valid anonymous-bind result on this target.
- Completing this challenge successfully would require an additional victim VM configured with OpenLDAP or Active Directory.

### Challenge 7 — SMTP VRFY / EXPN

**Command:**
```bash
nc 192.168.56.106 25
VRFY root
VRFY msfadmin
EXPN admin
```
**Evidence:**

<img width="612" height="172" alt="image" src="https://github.com/user-attachments/assets/ec5493ce-5cf7-4e99-8489-cc89b02bbc5b" />

**Findings:**

* SMTP Banner: 220 metasploitable.localdomain ESMTP Postfix (Ubuntu)

* VRFY root: 252 2.0.0 root — the server responds to VRFY requests.

* VRFY msfadmin: 252 2.0.0 msfadmin — confirms valid user msfadmin.

* EXPN admin: 502 5.5.2 Error: command not recognized, the EXPN command is disabled/hardened.

**Interpretation/Analysis:**
The SMTP server (Postfix) responds to VRFY commands, allowing an attacker to verify whether specific usernames exist on the system. This is a user enumeration vulnerability. By querying common usernames (e.g., root, msfadmin), an attacker can build a list of valid accounts to use in brute-force attacks against SSH, FTP, or other services. The EXPN command is properly disabled (502 error), which is a good security practice, but the VRFY exposure remains a weakness.

**Limitation:**
* The server returns 252 instead of 250, which under Postfix's default behavior means it cannot definitively verify the user but will accept the address. This makes confirmation less absolute than a 250 response.

* Modern hardened SMTP servers typically disable VRFY entirely, returning 252 or 502 for all users

### Challenge 8 — NTP Enumeration

**Command:**
```bash
ntpq -p 192.168.56.106
ntpdate -q 192.168.56.106
```

**Evidence:**

<img width="542" height="73" alt="image" src="https://github.com/user-attachments/assets/63d58fe6-ea6a-427e-858f-a6369da735c4" />

<img width="421" height="68" alt="image" src="https://github.com/user-attachments/assets/c072b5aa-fe7a-4603-a993-9146f7a9cd9e" />

**Findings:**

* ntpq -p 192.168.56.106 returned ***Socket error; probably ntpd is not running.

* ntpdate -q 192.168.56.106 returned ntpdig: no eligible servers.

* No NTP peers, stratum levels, or upstream time sources could be enumerated.

**Interpretation/Analysis:**
NTP runs on UDP port 123. ntpq requires a running NTP daemon to open a control socket, and ntpdate requires an eligible NTP server to respond. Because Metasploitable 2 does not run an NTP server daemon by default, both queries failed. In a real environment where an NTP server is exposed, ntpq -p would reveal time peers and stratum levels, which an attacker could use to map upstream time infrastructure or perform NTP spoofing.

**Limitation:**
* Metasploitable 2 does not enable an NTP server by default, so this challenge cannot produce peer/stratum output on this target.

* ntpq requires a running ntpd daemon on the target or attacker side; without it, the tool cannot query peers.

* Completing this challenge successfully would require a victim VM configured with an NTP server.

### Challenge 9 — FTP Banner

**Command:**
```bash
nc 192.168.56.106 21
```

**Evidence:**

<img width="347" height="77" alt="image" src="https://github.com/user-attachments/assets/c4b4c3e2-36a2-495a-ad14-cd503c65059a" />

**Findings:**

* FTP Banner: 220 (vsFTPd 2.3.4)

**Interpretation/Analysis:**
The FTP service is running vsFTPd 2.3.4, a notoriously vulnerable version. This specific release contains a malicious backdoor (CVE-2011-2523) triggered by a username ending in :), which opens a root shell on port 6200. Knowing the exact version banner allows an attacker to directly search Exploit-DB and attempt remote code execution.

**Limitation:**
Banner grabbing only reveals the version string; it does not confirm whether the backdoor is actually exploitable in this specific environment or if the service is running in a restricted jail. Additionally, some hardened FTP servers mask or omit their banner version to prevent this reconnaissance.

### Challenge 10 — Anonymous FTP Login

**Command:**
```bash
ftp 192.168.56.106

Login as anonymous with a blank password, then:

ls
pwd
```

**Evidence:**

<img width="511" height="305" alt="image" src="https://github.com/user-attachments/assets/7baaa5fa-97d3-4c85-b424-add70d9f843b" />

**Findings:**

* Login: 230 Login successful using username anonymous and a blank password.

* Remote System Type: UNIX.

* Remote Directory: / (confirmed via pwd).

* Data Channel: Passive mode entered, directory listing command returned 226 Directory send OK (no visible files returned in this session).

**Interpretation/Analysis:**
The FTP server allows anonymous authentication, meaning any unauthenticated user can access the FTP root (/). This is a critical exposure. An attacker can browse the file system, attempt to download sensitive files (configuration, backups, user data), and potentially upload files if write permissions are enabled. Combined with the vulnerable vsFTPd 2.3.4 banner from Challenge 9, this represents a high-risk service.

**Limitation:**
Anonymous FTP access is often restricted to a chroot jail with read-only permissions. The directory listing returned no visible files in this session (possibly due to passive mode data channel issues or an empty root), so actual file contents could not be verified. Some FTP servers require a valid email address as the password instead of a blank one.
