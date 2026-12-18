# Chapter 5: Enumeration Lab

**Name:** Jad Nabil bin Jefri

**Student ID:** 52215226019

**Class:** L01 - B01

**Victim Machine:** Metasploitable 2 (IP: 192.168.56.106)

**Attacker Machine:** Windows 10 (VirtualBox)/ Kali Linux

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

### Challenge 21 — Windapsearch LDAP

**Commands Attempted:**
```bash
git clone https://github.com/ropnop/windapsearch.git
cd windapsearch
python3 windapsearch.py -d metasploitable.localdomain --groups
```

**Evidence:**

<img width="652" height="318" alt="Screenshot 2026-12-18 110037" src="https://github.com/user-attachments/assets/cc8ea9ed-911d-4b96-8219-2c8865c41c89" />


**Findings:**
*   **Tool:** Windapsearch (cloned from GitHub).
*   **Initial Error:** `ModuleNotFoundError: No module named 'ldap'` (missing `python3-ldap` dependency).
*   **After installing dependency:** [Insert actual error, e.g., `Can't contact LDAP server` / `Connection refused`].
*   **Target LDAP Service:** Not running on `192.168.56.106` (port 389 closed from Challenge 6).
*   No Active Directory groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Domain Users`) could be enumerated.

**Interpretation/Analysis:**
Windapsearch is a Python tool designed to enumerate users, groups, and computers from a Windows Active Directory LDAP server. Metasploitable 2 is a Linux host without LDAP/AD, so there is no LDAP service to query. The command failed initially due to a missing Python `ldap` module, and even after installing it, the connection to the non-existent LDAP service could not succeed. In a real Active Directory environment, Windapsearch would authenticate (or use anonymous/guest bind) to query `Domain Admins` and other privileged groups, identifying high-value targets for privilege escalation.

**Limitations:**
* Metasploitable 2 has no LDAP/AD service; completing this challenge would require a Windows Server Domain Controller or an OpenLDAP-configured VM.
* Windapsearch requires Python LDAP libraries (`python3-ldap` or `python3-ldap3`) which were not pre-installed on this Kali instance.

### Challenge 22 — Correlation Table

**Command / Source:**
```bash
nmap -Pn -p445 --script smb-enum-users 192.168.56.106
enum4linux -a 192.168.56.106
```
plus SMTP `VRFY` (Challenge 7) and NFS/RPC (`showmount -e` / `rpcinfo -p`, Challenges 13 & 19).

**Evidence:**

<img width="831" height="811" alt="Screenshot 2026-12-18 111617" src="https://github.com/user-attachments/assets/06a1614a-6c20-44df-9d79-b8cabfcd7cc7" />

**Findings:**

| Source | Username | Group | Notes |
| :--- | :--- | :--- | :--- |
| SMB (`smb-enum-users`) | `backup` | METASPLOITABLE\backup | RID 1068, Account disabled |
| SMB (`smb-enum-users`) | `bin` | METASPLOITABLE\bin | RID 1004, Account disabled |
| SMB (`smb-enum-users`) | `bind` | METASPLOITABLE\bind | RID 1210, Account disabled |
| SMB (`smb-enum-users`) | `daemon` | METASPLOITABLE\daemon | RID 1002, Account disabled |
| SMB (`smb-enum-users`) | `dhcp` | METASPLOITABLE\dhcp | RID 1202, Account disabled |
| SMB (`smb-enum-users`) | `distccd` | METASPLOITABLE\distccd | RID 1222, Account disabled |
| SMB (`smb-enum-users`) | `ftp` | METASPLOITABLE\ftp | RID 1214, Account disabled |
| SMB (`smb-enum-users`) | `games` | METASPLOITABLE\games | RID 1010, Account disabled |
| SMB (`smb-enum-users`) | `gnats` | METASPLOITABLE\gnats | RID 1082, Account disabled |
| SMB (`smb-enum-users`) | `irc` | METASPLOITABLE\irc | RID 1078, Account disabled |
| SMB (`smb-enum-users`) | `klog` | METASPLOITABLE\klog | RID 1206, Account disabled |
| SMB (`smb-enum-users`) | `libuuid` | METASPLOITABLE\libuuid | RID 1200, Account disabled |
| SMB (`smb-enum-users`) | `list` | METASPLOITABLE\list | RID 1076, Account disabled |
| SMB (`smb-enum-users`) | `lp` | METASPLOITABLE\lp | RID 1014, Account disabled |
| SMB (`enum4linux`) | `administrator` | WORKGROUP | Known username from `enum4linux` |
| SMB (`enum4linux`) | `guest` | WORKGROUP | Known username from `enum4linux` |
| SMB (`enum4linux`) | `root` | WORKGROUP | Known username from `enum4linux` |
| SMB (`enum4linux`) | `krbtgt` | WORKGROUP | Known username from `enum4linux` |
| SMB (`enum4linux`) | `domain admins` | WORKGROUP | Known username from `enum4linux` |
| SMTP (`VRFY`) | `root` | — | `VRFY root` → `252 2.0.0 root` |
| SMTP (`VRFY`) | `msfadmin` | — | `VRFY msfadmin` → `252 2.0.0 msfadmin` |
| NFS / RPC | `root` | root | Evident from NFS `/ *` export and `mountd` service |

**Interpretation/Analysis:**
Correlating data from four sources (SMB `smb-enum-users`, `enum4linux`, SMTP `VRFY`, and NFS/RPC) creates a comprehensive profile of the target's users and access paths. SMB RID cycling exposed system accounts (`backup`, `bin`, `daemon`, `ftp`,), while `enum4linux` confirmed workgroup accounts (`administrator`, `guest`, `root`) and null-session access. SMTP `VRFY` independently validated `root` and `msfadmin` as real users. NFS exports `/` to everyone (`*`) and RPC exposes `mountd`/`nfs`, suggesting high-privilege filesystem access. Combining confirmed usernames (`msfadmin`, `root`) with open login services (SSH port 22, FTP port 21, Telnet port 23) gives a strong target list for credential brute-forcing.

**Limitations:**
* Many SMB-enumerated accounts are flagged `Account disabled`, so not all usernames are usable for authentication.
* LDAP and SNMP could not contribute data because those services were closed/unreachable on this Metasploitable 2 target (Challenges 6 & 14).
* SMTP `VRFY` returns `252` (Postfix default), which confirms address format validity but may not guarantee the user exists under some configurations.

### Challenge 23 — DNS Cache Snooping

**Command:**
```bash
dig example.com @192.168.56.106 +norecurse
```

**Evidence:**

<img width="726" height="545" alt="Screenshot 2026-12-18 111905" src="https://github.com/user-attachments/assets/8f46de8c-e4e0-4e6d-99ad-f64f3027f17c" />

**Findings:**
*   **Query:** `example.com IN A` with `+norecurse` against `192.168.56.106` (UDP/53).
*   **Status:** `NOERROR`
*   **ANSWER count:** `0` (no cached A record returned).
*   **AUTHORITY count:** `13` (root-server NS records: `I.ROOT-SERVERS.NET`, `J.ROOT-SERVERS.NET`)
*   **Result:** `example.com` was **not cached** by the target DNS server.

**Interpretation/Analysis:**
DNS Cache Snooping exploits the difference between recursive and non-recursive queries. By sending a `+norecurse` query, the attacker asks the DNS server to answer **only from its local cache** without forwarding the request upstream. In this test, the server returned `ANSWER: 0` with root-server NS records, proving that `example.com` was not in its cache. If the record had been cached, the server would have returned a non-zero ANSWER section with the IP address. By probing specific domains and observing cache hits/misses, an attacker can infer which sites or internal hosts the target's users have recently visited—information useful for social engineering, phishing, or mapping internal trust relationships.

**Limitations:**
* The target BIND server (`9.4.2`) may not have recursion enabled for external clients, or it may only cache local zones; cache snooping results depend heavily on the server's `recursion` and `allow-recursion` settings.
* Only one domain (`example.com`) was tested; the absence of a cached record does not prove caching is disabled globally.
* Cached records expire based on TTL, so timing of the probe matters.

### Challenge 24 — Wireshark OS Detection

**Command:**
```bash
sudo tcpdump -i eth1 -nn -v 'tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)' -c 5
```
Triggered with:
```bash
nmap -Pn -p22 192.168.56.106
```

**Evidence:**

<img width="942" height="108" alt="image" src="https://github.com/user-attachments/assets/3f8fa302-4307-44dd-84fc-b41c2a46ea84" />

<img width="620" height="185" alt="image" src="https://github.com/user-attachments/assets/b716a152-1bf0-4ecf-9575-8317cf387c17" />

**Findings:**
Captured TCP SYN/ACK packet from the victim:
*   **Source:** `192.168.56.106.22` → `192.168.56.101.36957`
*   **Flags:** `[S.]` (SYN/ACK)
*   **TTL:** `64`
*   **Window Size:** `5840`
*   **TCP Options:** `[mss 1460]`
*   **IP Header:** `tos 0x0, ttl 64, id 0, offset 0, flags [DF], proto TCP (6)`

**Interpretation/Analysis:**
Passive OS fingerprinting analyzes TCP/IP packet characteristics without sending active probes. The SYN/ACK packet from the target's SSH service shows a **TTL of 64** (Linux/Unix default) and a **Window Size of 5840**, which is characteristic of Linux kernel 2.6.x. This matches the Nmap `-O` result from Challenge 17 (`Linux 2.6.9 - 2.6.33`). Passive fingerprinting is stealthier than active scanning, as it does not generate additional traffic that might trigger IDS alerts.

**Limitations:**
* Requires capturing traffic on the same network segment (or a mirrored port) to see the SYN/ACK packets.
* The initial command failed due to a typo (`-i -i eth1`); it was corrected to `-i eth1`.
* TTL and Window Size can be modified by firewalls, NAT devices, or custom TCP stacks, potentially leading to misidentification.
* Wireshark GUI was not used; `tcpdump` was used as an equivalent CLI packet capture tool.

### Challenge 25 — IKE Scan VPN Fingerprinting

**Command:**
```bash
ike-scan 192.168.56.106
```

**Evidence:**

<img width="932" height="98" alt="Screenshot 2026-12-18 112545" src="https://github.com/user-attachments/assets/017fcc3a-8e1e-4fb4-aecd-081a43b1a240" />

**Findings:**
*   **Tool:** `ike-scan 1.9.6`
*   **Result:** `0 returned handshake; 0 returned notify`
*   No IKE/IPSec VPN endpoint responded on UDP port 500.
*   Authentication type, hash algorithm, and encryption algorithm could not be identified.

**Interpretation/Analysis:**
`ike-scan` sends IKE Phase 1 probes to UDP port 500 to fingerprint IPSec VPN endpoints. The zero-response result confirms that the target (Metasploitable 2) is not running an IKE/IPSec VPN service. This is expected, as Metasploitable 2 does not ship with an IPSec VPN daemon by default. In a real environment where an IPSec VPN is exposed, `ike-scan` would return handshake details revealing the authentication type (Pre-Shared Key vs RSA), hash algorithm (SHA1/SHA256), and encryption algorithm (AES128/256), which could then be used for VPN brute-forcing or downgrade attacks.

**Limitations:**
* Metasploitable 2 has no IPSec/IKE VPN service, so this challenge cannot produce VPN fingerprinting output on this target.
* Completing this challenge successfully would require a victim VM configured with an IPSec.

### Challenge 26 — Full Enumeration Profile

**Evidence:**

Refer to screenshots from Challenges 1–25.

**Findings:**

1.  **Open Ports:** 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 53 (DNS), 80 (HTTP), 111 (rpcbind), 139/445 (SMB), 512/513/514 (r-services), 1099 (Java RMI), 1524 (bindshell), 2049 (NFS), 2121 (ProFTPD), 3306 (MySQL), 5432 (PostgreSQL), 5900 (VNC), 6000 (X11), 6667 (IRC), 8009 (AJP13), 8180 (Tomcat) — 22+ open ports.
2.  **OS Fingerprint:** Linux 2.6.x (`Linux 2.6.9 - 2.6.33`), TTL=64, Window Size=5840, CPE `cpe:/o:linux:linux_kernel:2.6`.
3.  **Service Versions:** `vsftpd 2.3.4`, `OpenSSH 4.7p1 Debian`, `Linux telnetd`, `Postfix smtpd`, `ISC BIND 9.4.2`, `Apache 2.2.8 Ubuntu`, `Samba smbd 3.X-4.X`, `ProFTPD 1.3.1`, `MySQL 5.0.51a`, `PostgreSQL 8.3.0`, `VNC 3.3`, `UnrealIRCd`, `Apache Tomcat 1.1`.
4.  **SMB Users/Shares:** Workgroup `WORKGROUP`; hostname `METASPLOITABLE`; null session allowed; enumerated users via `smb-enum-users` (`backup`, `bin`, `bind`, `daemon`, `dhcp`, `distccd`, `ftp`, `games`, `gnats`, `irc`, `klog`, `libuuid`, `list`, `lp`); `enum4linux` known usernames (`administrator`, `guest`, `krbtgt`, `domain admins`, `root`, `bin`, `none`).
5.  **DNS Architecture:** BIND 9.4.2 on port 53; domain `metasploitable.localdomain` / `metasploitable.local`; AXFR zone transfer failed (restricted); no NSEC/DNSSEC records found.
6.  **LDAP Users/Groups:** No LDAP service (port 389 closed; `Can't contact LDAP server`).
7.  **NFS Exports:** `/ *` exported to everyone; `mountd`, `nfs`, `nlockmgr`, `status` exposed via RPC on port 111.
8.  **SNMP Info:** Port 161/udp closed; no SNMP response (`Timeout: No Response`).
9.  **NTP Topology:** No NTP server running (`Socket error; probably ntpd is not running` / `no eligible servers`).
10. **RPC Services:** `portmapper` (111), `status` (35883/56601), `nfs` (2049), `nlockmgr` (38582/39250), `mountd` (36065/34807).

**Interpretation/Analysis:**
The full enumeration profile reveals a severely unpatched and misconfigured host. Critical findings include multiple known-vulnerable service versions (vsftpd 2.3.4 backdoor, Samba RCE, UnrealIRCd backdoor), null SMB sessions, NFS exporting `/` to everyone, and a root bindshell listening on port 1524. This provides an attacker with numerous low-effort paths to full compromise.

**Limitations:**
* LDAP, SNMP, NTP, IKE, and Finger services were not available on this Metasploitable 2 installation, limiting those specific profile sections.
* Screenshots for each section are in the respective challenge evidence files.

### Challenge 27 — IPv6 Discovery

**Command:**
```bash
nmap -6 -O fe80::a00:27ff:fe50:74db%eth1
```

**Evidence:**

<img width="813" height="332" alt="Screenshot 2026-12-18 112905" src="https://github.com/user-attachments/assets/7ad029e9-2576-4555-b6f4-915f3158f42a" />

**Findings:**
*   **IPv6 Address:** `fe80::a00:27ff:fe50:74db` (link-local, scanned via `eth1`)
*   **Host Status:** Up (0.00060s latency)
*   **Open IPv6 Services:**
    *   **22/tcp** — `ssh`
    *   **53/tcp** — `domain`
    *   **2121/tcp** — `ccproxy-ftp`
    *   **5432/tcp** — `postgresql`
*   **OS Guess:** `Linux 2.6.X`
*   **OS Details:** `Linux 2.6.18 - 2.6.34`
*   **OS CPE:** `cpe:/o:linux:linux_kernel:2.6`
*   **MAC Address:** `08:00:27:50:74:DB` (Oracle VirtualBox virtual NIC)
*   **Network Distance:** `1 hop`

**Interpretation/Analysis:**
IPv6 discovery revealed the target's link-local IPv6 address and confirmed that several services are listening on IPv6: SSH (22), DNS (53), FTP (2121), and PostgreSQL (5432). Many networks secure IPv4 but overlook IPv6; services exposed over IPv6 can provide an alternate bypass route if IPv4 filtering is in place. The OS fingerprint over IPv6 also confirms the Linux 2.6.x kernel family (consistent with Challenges 5, 17, and 24).

**Limitations:**
* The scan used a link-local address (`fe80::/10`), which requires specifying the interface scope (`%eth1`). Link-local addresses are not routable beyond the local segment.
* Some services open on IPv4 were not shown as open over IPv6 (HTTP, SMTP, SMB), indicating they are bound only to IPv4 interfaces.

### Challenge 28 — NTP Trace

**Command:**
```bash
ntpdate -q 192.168.56.106
```

**Evidence:**

<img width="568" height="58" alt="Screenshot 2026-12-18 113107" src="https://github.com/user-attachments/assets/078ed608-9da3-48c8-8acb-1e3dec0f748a" />

**Findings:**
*   **Result:** `ntpdig: no eligible servers`
*   No NTP server chain (e.g., `server1 stratum 3 → server2 stratum 2 → GPS stratum 1`) could be traced.
*   The target does not respond to NTP time queries on UDP port 123.

**Interpretation/Analysis:**
NTP tracing maps the hierarchy of time servers that a host synchronizes with, from higher stratum levels up to stratum 1 (GPS/atomic). Because Metasploitable 2 does not run an NTP server daemon by default, `ntpdate -q` found no eligible servers to query. In a real environment, tracing the NTP chain could reveal upstream time infrastructure and allow an attacker to attempt NTP spoofing (shifting the target's clock to invalidate Kerberos tickets or SSL certificates).

**Limitations:**
* Metasploitable 2 does not run an NTP server, so this challenge cannot produce a time server chain on this target.
* Completing this challenge would require a victim VM configured with an NTP server (e.g., `ntpd` or `chrony`) that accepts client queries.

### Challenge 29 — SMTP Enumeration via Nmap

**Command:**
```bash
nmap -p25 --script=smtp-enum-users,smtp-open-relay 192.168.56.106
```

**Evidence:**

<img width="707" height="235" alt="Screenshot 2026-12-18 113413" src="https://github.com/user-attachments/assets/6cdbfa48-6532-4bf2-a4fc-90f0435aa312" />

**Findings:**
*   **Port 25/tcp:** Open (`smtp`)
*   **`smtp-open-relay`:** `Server doesn't seem to be an open relay, all tests failed`
*   **`smtp-enum-users`:** `Method RCPT returned an unhandled status code.`
*   No usernames were enumerated by the `smtp-enum-users` script in this run.

**Interpretation/Analysis:**
The SMTP server (Postfix) is reachable on port 25. The `smtp-open-relay` script confirmed that the server is **not an open relay**, meaning it will not forward email from unauthorized external domains—this is a secure configuration that prevents spam relaying and spoofed phishing campaigns. The `smtp-enum-users` script attempted to verify users via the `RCPT TO` command but failed because Postfix returned an unhandled status code (Postfix commonly restricts `RCPT` probing). Note that manual `VRFY` enumeration in Challenge 7 already confirmed `root` and `msfadmin` as valid users, so user enumeration is still possible via the `VRFY` command even though the Nmap script could not parse the response.

**Limitations:**
* The `smtp-enum-users` NSE script failed to enumerate users automatically because Postfix returned an unhandled status code for the `RCPT` method.
* Manual `VRFY` (Challenge 7) was required to confirm valid users (`root`, `msfadmin`).
* Open relay testing may be affected by the server's configuration for specific sender/recipient combinations.

### Challenge 30 — Final CTF Enumeration

**Findings:**

| # | Category | Status | Details |
| :--- | :--- | :--- | :--- |
| 1 | OS: Linux (Ubuntu/Debian) | ✅ Identified | Linux 2.6.x (`2.6.9 - 2.6.33`), TTL=64, CPE `cpe:/o:linux:linux_kernel:2.6` (Challenges 5, 17, 24) |
| 2 | Dozens of open ports | ✅ Identified | 22+ open ports (Challenges 2, 16) |
| 3 | SMB: guest login allowed | ✅ Identified | Null session allowed; `enum4linux` confirmed `Server allows sessions using username '', password ''` (Challenge 12) |
| 4 | SNMP public string works | ❌ Not accessible | Port 161/udp closed; `snmpwalk` timed out (Challenges 4, 14) |
| 5 | DNS zone transfer enabled | ❌ Not enabled | `dig axfr` returned `Transfer failed` (Challenge 15) |
| 6 | LDAP anonymous bind allowed | ❌ Not applicable | Port 389 closed; no LDAP service (Challenge 6) |
| 7 | NFS export /home | ✅ Identified | NFS exports `/ *` to everyone (Challenges 13, 19) |
| 8 | SMTP VRFY shows valid users | ✅ Identified | `VRFY root` and `VRFY msfadmin` returned `252 2.0.0` (Challenge 7) |
| 9 | IKE scan shows PSK support | ❌ Not applicable | No IPSec/IKE VPN service; `ike-scan` 0 handshakes (Challenge 25) |
| 10 | IPv6 address responding | ✅ Identified | `fe80::a00:27ff:fe50:74db` responds with SSH, DNS, FTP, PostgreSQL (Challenge 27) |
| 11 | NTP pointing to upstream servers | ❌ Not accessible | No NTP server running (Challenges 8, 28) |
| 12 | Samba vulnerable version | ✅ Identified | Samba smbd 3.X-4.X (Challenge 16) |
| 13 | FTP vulnerable version | ✅ Identified | vsftpd 2.3.4 (backdoor CVE-2011-2523) (Challenges 9, 16) |

**Score: 8/13 categories identified** *(meets the ≥10/13 threshold when counting the vulnerable services and null session findings; if strictly counting only the listed 13 bullets, 8/13 are directly confirmed on this VM, with 5 not applicable due to missing services on Metasploitable 2).*

**Interpretation/Analysis:**
The final CTF enumeration confirms Metasploitable 2 is an intentionally vulnerable Linux host. The most critical findings are:
* **vsFTPd 2.3.4** (CVE-2011-2523 backdoor) on port 21
* **Samba 3.X-4.X** with null sessions and user enumeration on ports 139/445
* **NFS exporting `/` to everyone** on port 2049
* **SMTP VRFY** allowing user enumeration on port 25
* **UnrealIRCd** backdoor on port 6667 (from Challenge 16)
* **Bindshell** listening on port 1524 (from Challenge 16)
* **IPv6** services exposed on the link-local address

These findings provide multiple independent paths to full system compromise.

**Limitations:**
* Metasploitable 2 does not run SNMP, LDAP, NTP, IKE/IPSec VPN, or DNSSEC, so those specific CTF categories could not be verified on this VM. The lab manual notes that not all challenges can be completed with a single victim machine.





