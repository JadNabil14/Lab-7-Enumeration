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
**OS:** Unix (Samba 3.0.20-Debian)

**Computer name:** metasploitable

**Domain name:** localdomain

**QDN:** metasploitable.localdomain

**System time:** 2026-12-12T22:37:39-05:00

**Interpretation/Analysis:**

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
