Reusable master checklist for authorized web, API and network penetration testing. Create a separate copy for each engagement; keep this master blank. Complete checkboxes as work is performed and record outcomes in the status tables. Examples are for loopback labs, reserved example addresses or local files only; adapt only within written authorization.

# 1. Engagement scope and rules of engagement

| Field | Value |
| - | - |
| Assessment ID / project | — |
| Tester / owner | — |
| Authorization reference | — |
| Approved IPs, domains, applications | — |
| Exclusions | — |
| Testing window and timezone | — |
| Approved rate and concurrency | — |
| Test accounts and roles (no passwords) | — |
| Emergency contact / stop conditions | — |
| Evidence storage and retention | — |
| Overall status | Not started |

- [ ] Obtain written authorization and verify target ownership and boundaries.

- [ ] Confirm allowed techniques, testing windows, rate limits and escalation contact.

- [ ] Agree on disposable test data, accounts and rollback arrangements.

- [ ] Obtain separate approval for any state-changing validation or post-exploitation activity.

# 2. Assessment phase tracker

Status values: Not started / In progress / Blocked / Complete / N/A. Record a reason for blocked or N/A items. A completed phase does not imply that all tests passed.

| Phase | Status | Evidence / notes |
| - | - | - |
| Scope and authorization | Not started | — |
| Reconnaissance | Not started | — |
| Host and service discovery | Not started | — |
| Network and TLS review | Not started | — |
| Web and API mapping | Not started | — |
| Manual security assessment | Not started | — |
| Vulnerability research and validation | Not started | — |
| Evidence and reporting | Not started | — |
| Remediation and retesting | Not started | — |
| Closure | Not started | — |

# 3. Reconnaissance and connectivity

Tools: Whois, dig, Shodan, Censys, Amass, Subfinder, DNSx, ip, ping, traceroute, Netcat.

- [ ] Record local interfaces, routing and approved source IP.

- [ ] Review DNS and asset ownership; reconcile discovered assets with scope.

- [ ] Confirm connectivity using approved low-impact checks.

- [ ] Record unreachable assets and restrictions without assuming they are down.

## Safe example commands

```bash
ip -br addr
ip route
dig example.com A +short
dig -x 192.0.2.10 +short
ping -c 3 127.0.0.1
nc -vz -w 3 127.0.0.1 3000
```

# 4. Network discovery and service review

Tools: Nmap, Naabu, RustScan, ss, tcpdump. Use only approved scan profiles and ports. Default ports are clues, not proof of service identity.

- [ ] Identify approved hosts and TCP/UDP services.

- [ ] Confirm service names, versions and configurations.

- [ ] Review exposure against intended access controls.

- [ ] Record filtered, closed and open results separately.

- [ ] Review TLS certificates, supported protocols and configuration using OpenSSL, SSLyze or testssl.sh.

```bash
nmap -sT -p 22,80,443,3000 127.0.0.1
nmap -sT -sV -p 3000 127.0.0.1
ss -lntup
sudo tcpdump -i lo -nn -c 20 port 3000
openssl s_client -connect example.com:443 </dev/null
```

## Common service reference

| Ports | Service | Review tools |
| - | - | - |
| 21 / 22 | FTP / SSH | FTP client, ssh-audit |
| 25 / 465 / 587 | SMTP | Swaks, OpenSSL |
| 53 | DNS | dig, DNSRecon |
| 80 / 443 / 8080 / 8443 | HTTP(S) | curl, httpx, WhatWeb, Burp |
| 110 / 143 / 993 / 995 | Mail | OpenSSL |
| 111 / 2049 | RPC / NFS | rpcinfo, showmount |
| 139 / 445 | SMB | smbclient, enum4linux-ng |
| 161 | SNMP | snmpwalk (approved credentials) |
| 389 / 636 | LDAP | ldapsearch |
| 1433 / 3306 / 5432 | SQL databases | sqlcmd, mysql, psql |
| 3389 | RDP | FreeRDP, Nmap |
| 6379 / 9200 / 27017 | Redis / Elastic / MongoDB | redis-cli, curl, mongosh |

## Asset inventory

| Asset ID / IP | Port / protocol | Service / version | Exposure / notes | Evidence ID |
| - | - | - | - | - |
| A-001 | — | — | — | — |

# 5. Web and API mapping

Tools: httpx, WhatWeb, Wappalyzer, Burp Suite, OWASP ZAP, browser DevTools, Katana, gau, Waybackurls, ffuf, Gobuster, Feroxbuster, Postman, OpenAPI/Swagger, curl and jq. Content discovery requires approved rate limits.

- [ ] Inventory URLs, technologies, endpoints and HTTP methods.

- [ ] Inspect requests, responses, redirects and public metadata.

- [ ] Review API schema and map authentication requirements.

- [ ] Record endpoints and associated roles; exclude out-of-scope hosts.

```bash
URL=http://127.0.0.1:3000
curl --max-time 10 -I "$URL"
curl --max-time 10 -i "$URL"
curl --max-time 10 -s -o /dev/null -w "%{http_code}\n" "$URL"
whatweb "$URL"
curl --max-time 10 -s "$URL/robots.txt"
curl --max-time 10 -s "$URL/openapi.json" | jq .
```

# 6. Manual web and API security assessment

Use approved test accounts and harmless markers. Record expected versus actual behavior. Status code alone is not proof of vulnerability.

| Test area | Review focus | Status |
| - | - | - |
| Transport and headers | TLS, redirects, CSP, HSTS, CORS, framing | Not started |
| Cookies and sessions | Secure, HttpOnly, SameSite, expiry, logout | Not started |
| Authentication | Login, reset, MFA, agreed low-volume rate checks | Not started |
| Authorization | Object and function access across approved roles | Not started |
| API tokens | Expiry, audience, permissions, server-side enforcement | Not started |
| Input handling | SQL injection, XSS, SSRF, traversal, file handling, command injection; lab validation only for risky tests | Not started |
| Information exposure | Debug pages, source maps, verbose errors, public docs | Not started |
| Business logic | Workflow rules, state changes, role and resource limits | Not started |
| Client-side security | Storage and exposed client metadata | Not started |

- [ ] Establish a baseline with approved roles.

- [ ] Record each test case, outcome and evidence ID.

- [ ] Distinguish confirmed issues from observations and untested cases.

| Test ID | Asset / endpoint | Role | Expected / actual | Outcome | Evidence ID |
| - | - | - | - | - | - |
| T-001 | — | — | — | Not tested | — |

Outcomes: Pass / Fail / Inconclusive / Not tested / N/A.

# 7. Vulnerability assessment and controlled validation

Tools: Nessus, Greenbone/OpenVAS, Nuclei, Nikto, Trivy, CVE.org, NVD, vendor advisories, SearchSploit. SQLmap, Dalfox and Metasploit are reserved here for isolated lab research and controlled validation.

- [ ] Review scanner profiles and disable disruptive checks.

- [ ] Correlate observations with advisories, affected versions and prerequisites; account for backported fixes.

- [ ] Reproduce suspected issues in an isolated replica or approved lab, with snapshots when appropriate.

- [ ] Collect the smallest agreed proof of impact; avoid production changes and sensitive data access.

- [ ] Stop on unexpected instability or sensitive data; notify the owner.

- [ ] Remove test artifacts and verify recovery.

```bash
nuclei -h
searchsploit --help
nmap --script-help ssl-cert
sqlmap -h
dpkg-query -W openssl curl
docker ps
trivy fs --scanners vuln .
```

# 8. Findings register

Severity: Critical / High / Medium / Low / Informational; assess using CVSS where appropriate and business context. Finding status: Candidate / Confirmed / False positive / Open / In remediation / Ready for retest / Closed / Risk accepted.

| Finding ID | Title / asset | Severity | Status | Owner | Evidence ID |
| - | - | - | - | - | - |
| F-001 | — | Unrated | Candidate | — | — |

## Finding record template

Copy for each finding.

**Finding ID / title:** —

**Affected asset, endpoint, service and version:** —

**Prerequisites and affected roles:** —

**Expected versus observed behavior:** —

**Safe reproduction steps and evidence IDs:** —

**Impact (confidentiality, integrity, availability and business impact):** —

**Severity / CVSS rationale:** —

**Recommended remediation:** —

**Owner / due date / status:** —

**Retest date, outcome and evidence:** —

# 9. Evidence collection

- [ ] Record UTC timestamp, asset, test ID, role, tool/version and approved test conditions.

- [ ] Capture minimum necessary request/response excerpts, screenshots or logs.

- [ ] Redact credentials, tokens and personal data before sharing; protect restricted originals.

- [ ] Store evidence in the approved restricted repository and record integrity hashes where appropriate.

- [ ] Associate every confirmed finding with evidence and expected/actual behavior.

```bash
date -u +%FT%TZ
curl --max-time 10 -sD - -o /dev/null "$URL"
sha256sum evidence.txt
```

| Evidence ID | UTC time | Test / finding ID | Description | Restricted location / hash |
| - | - | - | - | - |
| E-001 | — | — | — | — |

# 10. Reporting, remediation and retesting

Tools: Dradis, Faraday, SysReptor, CVSS, Flameshot.

- [ ] Review findings for accuracy, duplicates and false positives.

- [ ] Prepare executive summary, scope, limitations, technical findings and prioritized fixes.

- [ ] Assign remediation owners and target dates.

- [ ] Confirm deployment and approval for retest.

- [ ] Repeat the minimum safe original test; check relevant regressions.

- [ ] Record residual risk and obtain owner acceptance for exceptions.

- [ ] Close only after verified remediation or documented risk acceptance.

| Finding ID | Fix / owner | Due date | Retest date | Result | Evidence ID |
| - | - | - | - | - | - |
| F-001 | — | — | — | Pending | — |

Retest results: Pending / Fixed / Partially fixed / Not fixed / Inconclusive / Risk accepted.

# 11. Closure

- [ ] Confirm test cleanup and revoke temporary access.

- [ ] Deliver report through the approved channel.

- [ ] Record remaining limitations and accepted risks.

- [ ] Confirm evidence retention/disposal requirements and final sign-off.

**Final sign-off / date:** —

# 12. Source notes and references

Based on the supplied pentesting_cheat_sheet_commands.docx (network, web/API commands, validation and reporting, pages 1–3) and pentesting_a4_notes.pdf (network tools and ports on page 1; web/API tests and reporting on page 2). Tracking tables, status vocabulary and engagement fields are reusable workflow additions.

References listed in the source sheets: [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/), [OWASP API Security](https://owasp.org/www-project-api-security/), [NVD](https://nvd.nist.gov/), NIST SP 800-115, PTES and vendor advisories. Practice environments: OWASP Juice Shop, DVWA, Metasploitable, PortSwigger Web Security Academy, TryHackMe and Hack The Box.
