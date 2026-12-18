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

### Challenge 11 — SMB NSE Enumeration

**Command:**
```bash
nmap -e eth1 -Pn -p445 --script smb-os-discovery,smb-enum-users 192.168.56.106
```

**Evidence:**

<img width="805" height="811" alt="Screenshot 2026-12-18 095126" src="https://github.com/user-attachments/assets/c8350cf4-8a9a-40a6-b07c-1998d78a0fdb" />

**Findings:**

* **Port 445/tcp:** Open (microsoft-ds)

* **MAC Address:** 08:00:27:50:74:DB (Oracle VirtualBox virtual NIC)

  * Enumerated SMB Users (with RIDs):

  * METASPLOITABLE\backup (RID: 1068)

  * METASPLOITABLE\bin (RID: 1004)

  * METASPLOITABLE\daemon (RID: 1002)

  * METASPLOITABLE\dhcp (RID: 1202)

  * METASPLOITABLE\distccd (RID: 1222)

  * METASPLOITABLE\ftp (RID: 1214)

  * METASPLOITABLE\games (RID: 1010)

  * METASPLOITABLE\gnats (RID: 1082)

  * METASPLOITABLE\irc (RID: 1078)

  * METASPLOITABLE\klog (RID: 1206)

  * METASPLOITABLE\libuuid (RID: 1200)

  * METASPLOITABLE\list (RID: 1076)

  * METASPLOITABLE\lp (RID: 1014)

  * METASPLOITABLE\mail (RID: 1016)

* **Flags:** Normal user account, Account disabled (for most entries)

**Interpretation/Analysis:**
The Samba service on port 445 allows unauthenticated user enumeration via the smb-enum-users NSE script. RID cycling revealed numerous system accounts on the target. Although most are disabled service accounts, valid usernames like msfadmin or user can be used for brute-force attacks against SSH (port 22), FTP (port 21), or Telnet (port 23). This is a high-value finding for an attacker building a target user list.

**Limitation:**

* The script only displays the first portion of users before the terminal output was cut off; additional accounts (including msfadmin, root, user,) may appear further down.

* Samba must have restrict anonymous disabled for this enumeration to succeed; hardened SMB servers block RID cycling.

### Challenge 12 — Enum4linux

**Command:**
```bash
enum4linux -a 192.168.56.106
```

**Evidence:**

<img width="805" height="811" alt="Screenshot 2026-12-18 095126" src="https://github.com/user-attachments/assets/dbc7c95f-1b06-4384-89ba-4c48c810ae5d" />

**Findings:**

* **Target:** 192.168.56.106

* **Domain/Workgroup:** WORKGROUP

* **Known Usernames:** administrator, guest, krbtgt, domain admins, root, bin, none

* NetBIOS Name Table:

  * METASPLOITABLE <00> — Workstation Service

  * METASPLOITABLE <03> — Messenger Service

  * METASPLOITABLE <20> — File Server Service

  * WORKGROUP <00> — Domain/Workgroup Name

  * WORKGROUP <1d> — Master Browser

* **Session Check:** Server 192.168.56.106 allows sessions using username '', password '' (Null session allowed)

* **Domain SID:** NULL SID (cannot determine domain/part of workgroup)

**Interpretation/Analysis:**
enum4linux -a successfully extracted NetBIOS information, known usernames, and workgroup details. The most critical finding is that the server allows null sessions (anonymous session with empty username and password). This means an unauthenticated attacker can query SMB/RPC for user lists, group memberships, and shares. The METASPLOITABLE <20> entry confirms SMB file sharing is enabled. The extracted usernames (administrator, root, guest,) provide a target list for credential attacks against SSH, FTP, and Telnet.

**Limitation:**
* The output shown in the screenshot is the first portion of the scan; share and group enumeration sections may appear further down the output.

* The MAC address in the NetBIOS table shows 00-00-00-00-00-00 (possibly due to VirtualBox/NAT translation), whereas Nmap reported 08:00:27:50:74:DB.

### Challenge 13 — NFS Exports

**Command:**
```bash
showmount -e 192.168.56.106
```

**Evidence:**

<img width="521" height="87" alt="Screenshot 2026-12-18 102059" src="https://github.com/user-attachments/assets/dbe578f7-9c73-4ef3-9bae-7b1e9a8c19d7" />

**Findings:**

* **Export list for 192.168.56.106:** / *

* **Access Control:** Exported to all hosts (*).

**Interpretation/Analysis:**
The NFS server is exporting the entire root directory (/) to the entire network (*). This is a critical misconfiguration. An attacker can mount the exported directory from their own machine (mount -t nfs 192.168.56.106:/ /mnt/nfs) and read or modify files directly. If the root directory / is exported with no_root_squash, the attacker can upload a malicious SUID binary or edit /etc/passwd to gain root access on the victim. Even with root_squash, sensitive files (configuration, user data) could be read.

**Limitation:**
showmount only displays what the server is configured to export. It does not confirm whether the attacker's IP is allowed through the firewall or whether the export is mounted read-only (ro) or read-write (rw). To verify write access, an actual mount attempt and file creation test would be needed.

### Challenge 14 — SNMP NSE

**Command:**
```bash
nmap -sU -Pn -p161 --script=snmp-sysdescr,snmp-processes 192.168.56.106
```

**Evidence:**

<img width="777" height="197" alt="Screenshot 2026-12-18 102546" src="https://github.com/user-attachments/assets/531ce6d4-1570-469e-a2c7-11a1d8e44bf3" />

**Findings:**

* **Port 161/udp:** closed (snmp)

* **MAC Address:** 08:00:27:50:74:DB (Oracle VirtualBox virtual NIC)

* **sysDescr / Processes:** No data returned; the NSE scripts did not execute because the port is closed.

**Interpretation/Analysis:**
Nmap's SNMP NSE scripts (snmp-sysdescr, snmp-processes) query UDP port 161 using the default community string public. In this scan, the port is reported as closed, meaning no SNMP daemon is listening on that UDP port on the target. This is consistent with the timeout seen in Challenge 4. If SNMP were open, these scripts would return the OS description and a list of running processes, which could be used to identify vulnerable services and privilege escalation paths.

**Limitation:**
* Metasploitable 2's SNMP daemon (snmpd) is not running or not bound to an external interface by default, so the NSE scripts cannot extract OS or process information.

* UDP is connectionless; even if the daemon were running, VirtualBox networking could drop responses and produce a false "closed" or "open|filtered" result.

### Challenge 15 — DNS Zone Transfer

**Command:**
```bash
dig axfr @192.168.56.106 metasploitable.localdomain
```

**Evidence:**

<img width="791" height="127" alt="Screenshot 2026-12-18 103334" src="https://github.com/user-attachments/assets/0df2e2ef-425c-4c37-83f1-5a8bef0c4bd3" />

**Findings:**

* **Result:** ; Transfer failed.

* **Server:** 192.168.56.106 (BIND 9)

* No DNS zone records were returned.

**Interpretation/Analysis:**
DNS Zone Transfer (AXFR) is intended for legitimate replication between primary and secondary DNS servers. The BIND server on Metasploitable 2 rejected the AXFR request from an unauthorized host, indicating that zone transfers are properly restricted (allow-transfer { localhost; };). This prevents unauthorized enumeration of internal hostnames and IP addresses. If misconfigured to allow transfers from any host, an attacker could dump the entire zone file to map the internal network.

**Limitation:**
* The dnsrecon tool crashed due to a Python version incompatibility, so dig was used instead.

* Only one domain name (metasploitable.localdomain) was tested.

* A failed AXFR does not rule out other DNS enumeration techniques (e.g., subdomain brute-forcing or DNSSEC NSEC walking).

### Challenge 16 — Version Detection

**Command:**
```bash
nmap -sV 192.168.56.106
```

**Evidence:**

<img width="946" height="590" alt="Screenshot 2026-12-18 103826" src="https://github.com/user-attachments/assets/40231b6d-317e-40f0-8475-04a993c91ab5" />

**Findings:**
Nmap identified the following services and versions:

| Port | State | Service | Version |
| :--- | :--- | :--- | :--- |
| 21/tcp | open | ftp | vsftpd 2.3.4 |
| 22/tcp | open | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23/tcp | open | telnet | Linux telnetd |
| 25/tcp | open | smtp | Postfix smtpd |
| 53/tcp | open | domain | ISC BIND 9.4.2 |
| 80/tcp | open | http | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111/tcp | open | rpcbind | 2 (RPC #100000) |
| 139/tcp | open | netbios-ssn | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 445/tcp | open | microsoft-ds | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 513/tcp | open | login | OpenBSD or Solaris rlogind |
| 514/tcp | open | shell | Netkit rshd |
| 1099/tcp | open | java-rmi | GNU Classpath grmiregistry |
| 1524/tcp | open | bindshell | Metasploitable root shell |
| 2049/tcp | open | nfs | 2-4 (RPC #100003) |
| 2121/tcp | open | ftp | ProFTPD 1.3.1 |
| 3306/tcp | open | mysql | MySQL 5.0.51a-3ubuntu5 |
| 5432/tcp | open | postgresql | PostgreSQL DB 8.3.0 - 8.3.7 |
| 5900/tcp | open | vnc | VNC (protocol 3.3) |
| 6000/tcp | open | X11 | (access denied) |
| 6667/tcp | open | irc | UnrealIRCd |
| 8009/tcp | open | ajp13 | Apache Jserv (Protocol v1.3) |
| 8180/tcp | open | http | Apache Tomcat/Coyote JSP engine 1.1 |

*   **Service Info:** `Hosts: metasploitable.localdomain, irc.metasploitable.LAN; OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel`
*   **MAC Address:** `08:00:27:50:74:DB` (Oracle VirtualBox virtual NIC)

**Interpretation/Analysis:**
Version detection is the bridge between enumeration and exploitation. Nmap identified outdated and highly vulnerable versions across almost every service:
* `vsftpd 2.3.4` (port 21) contains a backdoor (CVE-2011-2523).
* `Samba 3.X - 4.X` (ports 139/445) is an outdated Samba release vulnerable to multiple remote code execution flaws (CVE-2007-2447).
* `ProFTPD 1.3.1` (port 2121) is another legacy FTP service with known exploits.
* `UnrealIRCd` (port 6667) is famously vulnerable to a backdoor (CVE-2010-2075).
* 'Apache 2.2.8`, `MySQL 5.0.51a`, and `PostgreSQL 8.3.0` are all ~2008-era versions with public exploits. Knowing these exact versions allows an attacker to search Exploit-DB or use Metasploit modules to gain initial access.

**Limitations:**
* Version detection relies on service banners and probe responses. Administrators can modify banners or use firewalls to disguise true versions.
  
* Some services (e.g., X11 on 6000) returned `access denied` and could not be fully fingerprinted.
  
* `-sV` is slower and more intrusive than a simple port scan; it may trigger IDS alerts.

### Challenge 17 — OS Detection

**Command:**
```bash
nmap -O 192.168.56.106
```

**Evidence:**

<img width="882" height="642" alt="Screenshot 2026-12-18 104616" src="https://github.com/user-attachments/assets/603912b8-1da3-4303-ac28-a2f5db4f3a70" />


**Findings:**
*   **OS Guess:** `Linux 2.6.X`
*   **OS Details:** `Linux 2.6.9 - 2.6.33`
*   **Device Type:** `general purpose`
*   **OS CPE:** `cpe:/o:linux:linux_kernel:2.6`
*   **Network Distance:** `1 hop`
*   **MAC Address:** `08:00:27:50:74:DB` (Oracle VirtualBox virtual NIC)
*   **Open Ports:** 21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 5432, 5900, 6000, 6667, 8009, 8180

**Interpretation/Analysis:**
Nmap's `-O` flag uses TCP/IP stack fingerprinting to identify the target OS. The result confirms the target is running a **Linux 2.6.x kernel** (consistent with Challenge 5's TTL=64 finding and the Debian/Ubuntu service versions from Challenge 16, such as OpenSSH 4.7p1 Debian and Apache 2.2.8 Ubuntu). Knowing the exact kernel range (`2.6.9 - 2.6.33`) allows an attacker to identify applicable privilege escalation exploits (e.g., Dirty COW / CVE-2016-5195 affects kernels before 4.8.3) and tailor post-exploitation payloads.

**Limitations:**
* Initial attempt failed because the number zero (`-0`) was typed instead of the capital letter `-O`.
* OS detection requires at least one open and one closed TCP port to be accurate; firewalls that drop packets can cause it to fail.
* Accuracy is not 100%; VirtualBox's virtual NIC may mask some fingerprint details compared to physical hardware.
* The scan requires root privileges to craft raw packets.

### Challenge 18 — Finger Enumeration

**Command:**
```bash
finger @192.168.56.106
```

**Evidence:**

<img width="445" height="60" alt="image" src="https://github.com/user-attachments/assets/b869d1a2-96b6-4507-aa88-2c0fa0d250c8" />


**Findings:**
*   **Result:** `finger: connect: connection refused`
*   **Port 79 (Finger):** Closed / no service listening.
*   No logged-in users were enumerated.

**Interpretation/Analysis:**
The Finger protocol (TCP port 79) is an obsolete service that historically allowed remote users to query who was logged into a system. The `connection refused` response confirms that no `fingerd` daemon is running on the target. This is a secure configuration, as the finger service is deprecated and often disabled due to information disclosure risks. If the service were active, an attacker could enumerate valid usernames and currently logged-in users, which could aid in brute-force attacks and targeting active sessions.

**Limitations:**
* Metasploitable 2 does not run a `fingerd` service by default, so this challenge cannot produce a user list on this target.

### Challenge 19 — RPC Info

**Command:**
```bash
rpcinfo -p 192.168.56.106
```

**Evidence:**

<img width="445" height="60" alt="Screenshot 2026-12-18 105212" src="https://github.com/user-attachments/assets/2fb80127-8916-42d0-92a6-1062e87e9cc7" />


**Findings:**
The `portmapper` on UDP/TCP port 111 returned the following registered RPC services:

| Program | Vers | Proto | Port | Service |
| :--- | :--- | :--- | :--- | :--- |
| 100000 | 2 | tcp | 111 | portmapper |
| 100000 | 2 | udp | 111 | portmapper |
| 100024 | 1 | udp | 35883 | status |
| 100024 | 1 | tcp | 56601 | status |
| 100003 | 2 | udp | 2049 | nfs |
| 100003 | 3 | udp | 2049 | nfs |
| 100003 | 4 | udp | 2049 | nfs |
| 100021 | 1 | udp | 38582 | nlockmgr |
| 100021 | 3 | udp | 38582 | nlockmgr |
| 100021 | 4 | udp | 38582 | nlockmgr |
| 100003 | 2 | tcp | 2049 | nfs |
| 100003 | 3 | tcp | 2049 | nfs |
| 100003 | 4 | tcp | 2049 | nfs |
| 100021 | 1 | tcp | 39250 | nlockmgr |
| 100021 | 3 | tcp | 39250 | nlockmgr |
| 100021 | 4 | tcp | 39250 | nlockmgr |
| 100005 | 1 | udp | 36065 | mountd |
| 100005 | 1 | tcp | 34807 | mountd |
| 100005 | 2 | udp | 36065 | mountd |
| 100005 | 2 | tcp | 34807 | mountd |
| 100005 | 3 | udp | 36065 | mountd |
| 100005 | 3 | tcp | 34807 | mountd |

**Interpretation/Analysis:**
* rpcinfo -p` queries the portmapper on port 111 and reveals all RPC services registered on the target. Key findings:
* **portmapper (100000)** on 111 — exposes the RPC mapping.
* **status (100024)** on random high ports (35883/udp, 56601/tcp) — used for remote status monitoring.
* **nfs (100003)** on 2049 — confirms the NFS service found in Challenge 13.
* **nlockmgr (100021)** on 38582/udp and 39250/tcp — NFS lock manager.
* **mountd (100005)** on 36065/udp and 34807/tcp — NFS mount daemon, used to process mount requests.

The presence of `mountd` and `nfs` corroborates the NFS export finding (`/ *`) from Challenge 13. An attacker can use these exposed RPC services to mount the remote filesystem and potentially gain root access.

**Limitations:**
* RPC enumeration only works on Unix/Linux targets that use portmapper; Windows targets use different protocols.
* `rpcinfo` depends on portmapper being reachable on port 111; a firewall blocking UDP/TCP 111 would prevent this enumeration.
* The high random ports for `mountd`, `nlockmgr`, and `status` change on service restart, so they must be discovered dynamically rather than hardcoded.

### Challenge 20 — DNSSEC Enumeration

**Command:**
```bash
nmap --script dns-nsec-enum --script-args dns-nsec-enum.domains=metasploitable.localdomain 192.168.56.106
```

**Evidence:**

<img width="911" height="575" alt="Screenshot 2026-12-18 105656" src="https://github.com/user-attachments/assets/beb67f1e-d57e-42b5-b949-3c9aef3dbfa4" />


**Findings:**
*   **Port 53/tcp:** Open (`domain`)
*   **NSEC Enumeration Result:** `No NSEC records found`
*   No NSEC chain disclosure or hidden DNS entries were returned.

**Interpretation/Analysis:**
DNSSEC uses NSEC/NSEC3 records to prove that a queried domain does not exist. However, NSEC records can be abused to "walk" the zone and enumerate all subdomains, even when a zone transfer (Challenge 15) is blocked. In this scan, the DNS server returned no NSEC records, indicating that DNSSEC is not configured on `metasploitable.localdomain` (consistent with Challenge 15's failed AXFR). Without DNSSEC, the server is less exposed to zone-walking attacks, but the absence of DNSSEC also means DNS responses could potentially be spoofed.

**Limitations:**
* Metasploitable 2's BIND server is not configured with DNSSEC, so the `dns-nsec-enum` script cannot demonstrate NSEC chain walking on this target.
* Completing this challenge successfully would require a DNS server configured with DNSSEC and NSEC (not NSEC3, which hashes names and prevents zone walking).













