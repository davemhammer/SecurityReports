# Security Analysis Report
## CWGE24MODMS Managed Switch — Firmware Vulnerability Assessment

**Manufacturer:** Communication Networks, LLC (Comnet)  
**Device:** CWGE24MODMS 24-Port Managed Gigabit Switch  
**Management IP:** 192.168.16.1  
**Firmware Date:** October 2010  
**Analysis Method:** Static binary analysis (ARM disassembly) of firmware flash dump  
**Report Author:** Dave Hammer / Hammer360 Consulting  
**Report Date:** April 2026  
**Report Version:** 1.0

### Firmware Image Identification

| Hash | Value |
|---|---|
| SHA-256 | `374b3dc5e66713b44f3296428b24ae2ab6a9051539dee896d07cff059c3abb2d` |
| MD5 | `8c6b327925f7ca24d0d5c7a842216e7f` |
| Size | 8,388,608 bytes (8.00 MiB) |
| Filename | `switchdump.BIN` |

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Device Overview](#device-overview)
3. [Methodology](#methodology)
4. [Flash Dump Composition](#flash-dump-composition)
5. [Credentials Recovered from Flash](#credentials-recovered-from-flash)
6. [Deployment Context](#deployment-context)
7. [Attack Surface Analysis](#attack-surface-analysis)
8. [Findings](#findings)
9. [Surfaces Confirmed Safe](#surfaces-confirmed-safe)
10. [Risk Summary](#risk-summary)
11. [Recommendations](#recommendations)
12. [Known VxWorks Platform CVEs](#known-vxworks-platform-cves)
13. [Technical Reference](#technical-reference)
14. [Appendix A — Binwalk Output](#appendix-a--binwalk-output)
15. [Appendix B — Network Services](#appendix-b--network-services)
16. [Appendix C — CGI Handler List](#appendix-c--cgi-handler-list)
17. [Appendix D — Named Function Symbol Table](#appendix-d--named-function-symbol-table)

---

## Executive Summary

This report documents the results of a static firmware analysis performed on the Comnet CWGE24MODMS managed switch. The firmware was extracted via chip-off — physical desoldering and external reading of the NAND flash — and analysed using custom ARM disassembly tooling against the decompressed VxWorks 5.5.1 image. No live device was available at any point.

**Two stack overflow vulnerabilities were confirmed, both requiring authentication.** Every other examined surface — LLDP, SNMP, EAPOL/802.1X, LACP, GVRP/GARP, ARP, Telnet auth input — was found to be clean at the instruction level. The vulnerabilities affect the HTTP CGI framework (60 handlers, any of which can be exploited) and the TFTP firmware update string handler (reachable via HTTP, Telnet, and SNMP). VxWorks 5.5.1 provides no stack canaries, no ASLR, and no NX enforcement, so either finding leads directly to arbitrary code execution on the management processor.

The device also stores its administrative password and SNMP community strings in plaintext in flash, recovered during the chip-off process. Obtaining these requires physical possession and rework equipment, so this is a supply chain and decommissioning concern rather than a network attack path.

The overall network-facing risk is **medium**. Reaching either vulnerability requires valid management credentials, which the device transmits in cleartext on every session — HTTP Basic Auth, Telnet, and SNMPv1/v2c all expose credentials to any passive observer on the management segment. A device on an adequately isolated management VLAN presents limited network risk; one on a flat or poorly segmented network does not.

---

## Device Overview

| Attribute | Value |
|---|---|
| Model | CWGE24MODMS |
| Switching ASIC | Marvell Prestera "Salsa" |
| Ports | 24 × Gigabit Ethernet |
| Operating System | VxWorks 5.5.1 |
| Architecture | ARM (32-bit, little-endian) |
| Firmware Date | October 2010 |
| Flash Size | 8 MB |
| Code Image | ~5.3 MB (~11,000 functions) |

---

## Methodology

### Acquisition

The firmware image was acquired via chip-off extraction. The NAND flash IC (TSOP48 package) was physically desoldered from the PCB under hot air, read externally using a compatible NAND flash programmer, and saved as a raw binary image. No live device access was available at any point during this assessment.

### Static Analysis Pipeline

```
Raw flash dump (8 MB)
  └── binwalk — partition identification and entropy mapping
        └── zlib decompress @ 0x53571 — 5.3 MB decompressed firmware image
              └── ARM disassembly — custom Python disassembler
                    ├── Attack surface enumeration (strings, MACs, ethertypes, task names)
                    ├── Entry point tracing per protocol (L2 dispatcher → handler → parser)
                    ├── Unsafe function scan (strcpy calls, memcpy length sources)
                    └── Data flow analysis (frame pointer → copy destination → bounds)
```

### Scope

All externally reachable network-facing surfaces were examined at the instruction level:

- L2 parsers dispatched from the main frame receive loop: LLDP, EAPOL/802.1X, LACP, GVRP/GARP, ARP
- Application-layer services: HTTP CGI, SNMP (BER parser + community validation), Telnet auth
- Firmware update path: TFTP client string handler, reachable via HTTP/Telnet/SNMP

No dynamic analysis, fuzzing, or live device testing was performed. CVSSv3 scores are calculated from static analysis findings and are not empirically verified.

---

## Flash Dump Composition

The flash dump is 8 MB (8,388,608 bytes). Entropy analysis and hex inspection reveal the following partition layout:

| Region | Offset | Size | Content |
|---|---|---|---|
| Configuration / NVRAM | `0x000000` | 256 KB | Bootloader environment variables and device configuration (plaintext, null-delimited) |
| Padding / erased | `0x01FFFA` | 192 KB | 0xFF — erased |
| Bootloader / pre-image | `0x040000` | 64 KB | Erased / transitional |
| Firmware image | `0x050000` | ~2.2 MB | VxWorks 5.5.1 code image; contains zlib-compressed data segment from `0x53571` |
| Erased | `0x233A60` | ~5 MB | 0xFF — unallocated |
| Trailer / metadata | `0x7C0000` | 256 KB | Low-entropy structured data including CRC32 table at `0x7FBC18` |

### Configuration Partition (`0x000000–0x040000`)

The first 256 KB has entropy of 0.90 — dominated by `0xFF` (73.5%) and `0x00` (26.0%) bytes, consistent with a sparsely populated NVRAM region. The first bytes are a null-delimited bootloader environment block containing device configuration in plaintext:

```
bootdelay=3
baudrate=38400
ethaddr=[REDACTED — MAC address]
netmask=255.255.255.000
bootfile=rom_arm.bin
sdramImgAddr=0x00100000
flashAddr=0xFF850000
serverip=192.168.16.77
ipaddr=192.168.16.1
bootSource=flash
```

This region contains the device MAC address and management network addresses. The MAC address has been redacted from this report. The TFTP server IP (`serverip=192.168.16.77`) and device IP (`ipaddr=192.168.16.1`) are RFC 1918 private addresses reflecting the network configuration at the time the flash was read.

The administrative password and SNMP community strings were recovered from a separate configuration structure later in this region.

### Firmware Image (`0x050000–0x233A60`)

Entropy of 6.74–7.97 across the region confirms a mix of ARM code (lower entropy, ~6.7) and compressed data segments (near-maximum entropy, ~7.96). Binwalk confirms:

- `0x50390`: VxWorks 5.5.1 version string — `"Oct 20 2010, 17:46:07"`
- `0x53571`: zlib-compressed data (default compression) — this is the decompressed application binary analysed in this report, 5.3 MB decompressed, approximately 11,000 functions

The firmware image ends abruptly at approximately `0x233A60`, after which the flash is entirely erased. The device uses less than 28% of available flash capacity.

### Trailer Region (`0x7C0000–0x800000`)

The final 256 KB has entropy of 2.62 — low but non-zero, consistent with sparse structured data. Binwalk identifies a CRC32 polynomial table (little-endian) at `0x7FBC18`. This region likely contains a firmware integrity check value or secondary bootloader metadata.

### Erased Space

Approximately 5.8 MB of the 8 MB flash is erased (`0xFF`), split across two regions: `0x01FFFA–0x050000` (192 KB) and `0x233A60–0x7C0000` (~5 MB). No secondary firmware image, no file system, and no residual data were found in the erased regions.

---

## Credentials Recovered from Flash

### Extraction Method

Credentials were recovered via **chip-off flash extraction**: the NAND flash IC (TSOP48 package) was physically desoldered from the PCB and read externally. The flash is soldered directly to the board with no socket. This procedure requires physical possession of the device, specialised rework equipment, and a compatible NAND flash programmer. It is not achievable remotely or without significant physical access that already constitutes full device compromise.

The configuration partition of the flash dump contained the following credentials in plaintext. **These values have been redacted from this report.**

| Credential | Value |
|---|---|
| HTTP/Telnet admin password | *[REDACTED]* |
| SNMP read community | `public` |
| SNMP write community | *[REDACTED]* |
| SNMP community 2 | *[REDACTED]* |
| SNMP community 3 | *[REDACTED]* |

### Risk Assessment

The plaintext storage of credentials is a defence-in-depth weakness. In a scenario where an attacker has already performed chip-off extraction, they have unrestricted access to the device regardless of credential knowledge. The primary residual risk is:

- Credential reuse — if the recovered password is used on other devices or systems
- Supply chain or decommissioning scenarios — a device that passes through untrusted hands (repair, resale, disposal) exposes credentials to any party who reads the flash

---

## Deployment Context

The CWGE24MODMS is part of Comnet's **ValueLine** — the company's commercial-grade product tier, distinct from their environmentally hardened `CNGE`-series switches. It is designed for installation in benign environments (0°C to +45°C operating temperature) and was marketed primarily for **commercial physical security applications** — IP camera networks and access control infrastructure — as well as the broader security and intelligent transportation system market that Comnet serves.

Several characteristics of this deployment context bear on the risk assessment.

Physical security networks are routinely treated as implicitly trusted and separate from IT infrastructure. This tends to produce weaker credential hygiene, less rigorous access control on management interfaces, and longer intervals between security reviews — all of which lower the practical barrier to reaching the authenticated attack surface documented here.

Devices in this category also stay in service long past their vendor support window. A switch installed in 2011 may still be running the same firmware in 2026 with no update path available. There is no indication Comnet has issued or intends to issue a firmware update for this product, which is consistent with its age and EOL status.

Comnet's ITS market adds a physical access dimension. Equipment deployed in roadside cabinets, transit infrastructure, or remote utility sites often has limited physical security. In those settings the chip-off credential recovery finding carries more operational weight than it would for a device in a locked rack.

---

## Attack Surface Analysis

All reachable network surfaces were examined. The following table summarises findings. **All memory corruption findings require authentication.**

| Surface | Protocol | Auth Required | Result |
|---|---|---|---|
| HTTP management interface | TCP/80 | Yes — credentials | Post-auth `strcpy` overflows — 60 handlers, all affected |
| SNMP v1/v2c | UDP/161 | Community string | Parser safe; community validation safe; post-auth overflow reachable via write community |
| Telnet | TCP/23 | Yes — credentials | Auth input safe; post-auth CLI handlers confirmed vulnerable — same `strcpy` pattern as HTTP CGI |
| TFTP client | UDP (client) | Via calling surface | Post-auth string handler overflow |
| LLDP | Ethertype 0x88CC | None | Parser clean — all bounded copies |
| EAPOL / 802.1X | Ethertype 0x888E | None | Parser clean — port state writes bounded |
| ARP | Ethertype 0x0806 | None | Fixed-format protocol; no parser attack surface |
| LACP | Ethertype 0x8809 | None | Parser clean — fixed-format PDU, bounded `memcpy` only |
| GVRP/GARP | GARP multicast MAC `01:80:C2:00:00:21` | None | Parser clean — fixed-size field reads, VLAN count bounded at 24 |
| STP/RSTP | `01:80:C2:00:00:00` | None | Parser clean — all three memcpy calls use hardcoded 6-byte lengths |

### Scope and Limitations

This assessment was conducted via **static analysis only** — no live device was available and no dynamic testing was performed. The following limitations apply:

- **Post-authentication CLI handlers were verified at instruction level.** The CLI dispatch handler at `0x20BDF4` calls `0x20BCD8` with user-supplied command argument strings. That handler opens with `PUSH {0x4030}` / `SUB sp,#0xC01` / `MOV r4,r13` / `BL strcpy` — identical pattern to the HTTP CGI handlers. Confirmed vulnerable; covered by Finding 1 scope.
- **No working exploit was produced.** The report concludes that confirmed overflows lead to arbitrary code execution based on the absence of mitigations (no canaries, ASLR, or NX on VxWorks 5.5.1). Runtime stack layout and calling convention edge cases were not verified dynamically.
- **Only one firmware image was analysed.** It is unknown whether other firmware versions exist or whether the vulnerabilities are present across all of them.
- **CVSSv3 scores are estimates** based on static analysis findings and do not reflect dynamic verification.
- **RADIUS response parsing was not examined.**
- **SNMP GET response path was examined for strcpy in the SNMP handler area (`0x300000–0x3C0000`).** 133 strcpy calls were found; all traced to the RADIUS client initialization path, dead/unreachable code, or byte-at-a-time copy loops within large local frames. No attacker-controlled GET request data reaches an unbounded copy destination.
- **SNMP SET string handlers beyond the TFTP path were not examined for injection paths.**

---

## Findings

### Finding 1 — Post-Authentication Stack Overflow via HTTP CGI Handlers
**Severity:** High (post-authentication)  
**Authentication Required:** Yes — valid HTTP management credentials  
**CVE:** Not assigned  
**CVSSv3.1 Base Score:** 8.8 (High)  
**Vector:** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`  
*Network-accessible, low complexity, low privilege (valid credentials required), no user interaction, full confidentiality/integrity/availability impact.*  
*Analyst note: The PR:L (low privilege) assumption is further weakened by the exclusive use of cleartext management protocols — credentials can be captured passively from the network, reducing the effective barrier below what PR:L typically implies.*

#### Credential Exposure via Cleartext Protocols

Every management protocol on this device transmits credentials in the clear. HTTP Basic Auth base64-encodes the password but does not encrypt it — decoding takes one step. Telnet sends the full login exchange, including username and password, as plaintext characters on the wire. SNMPv1/v2c includes the community string in every packet with no protection.

Any host that can see management traffic on the segment can collect valid credentials without touching the device and without generating any log entries. The practical precondition for exploitation is not "know the password" but "be on the management network."

#### Description

The HTTP management interface exposes 60 CGI handler functions that process HTML form POST submissions. All examined handlers copy user-supplied POST body parameters into fixed-size stack buffers using `strcpy` (`0x2F7D84`) with no length checking. The HTML `maxlength` attributes present in the web interface are client-side only and provide no server-side protection.

The Telnet CLI shares the same vulnerability pattern. The CLI dispatch handler at `0x20BDF4` passes user-supplied command argument strings to handler functions. The handler at `0x20BCD8` is representative: it opens with `PUSH {0x4030}` / `SUB sp,#0xC01` / `MOV r4,r13` / `BL strcpy` — copying the CLI argument string directly into the base of a 3073-byte local stack frame with no length check. The frame size and saved register layout are identical to the HTTP CGI handlers, giving the same overflow threshold and saved LR offset.

VxWorks 5.5.1 has no stack canaries, no ASLR, and no NX bit enforcement. A stack overflow overwrites the saved link register and redirects execution to attacker-controlled code on the next function return.

**This vulnerability requires authentication.** Valid credentials are required to reach either the HTTP CGI handlers or the Telnet CLI handlers.

#### Affected Functions (representative sample)

| Handler | Stack Frame | Interface |
|---|---|---|
| `CGISys_iSysSecur` | `0xB01` bytes | HTTP |
| `CGISys_iIPCfg` | `0xB01` bytes | HTTP |
| `CGISnmp_iOptionCfg` | `0xB01` bytes | HTTP |
| `0x20BCD8` (CLI handler) | `0xC01` bytes | Telnet |

#### Stack Frame Layout

Confirmed for handlers with `0xB01`-byte frames (e.g. `CGISys_iSysSecur`, `CGISys_iIPCfg`):

```
sp+0x000  ← strcpy destination (local buffer, attacker-controlled content)
  ...       (2817 bytes of local variables)
sp+0xB01  ← saved r4  (pushed by PUSH {r4,r5,r14} at function entry)
sp+0xB05  ← saved r5
sp+0xB09  ← saved LR  ← overwrite target — redirects execution on return
```

A POST parameter value of `0xB0A` bytes or more (2826+) reaches and overwrites the saved link register. On function return, the processor branches to the attacker-supplied address.

#### VxWorks 5.5.1 Exploitation Context

VxWorks 5.5.1 provides no memory safety mitigations:

- **No ASLR** — the firmware image loads at a fixed address on every boot. The code segment base is deterministic and known from static analysis.
- **No stack canaries** — the overflow is not detected before the function returns.
- **No NX/XN** — the stack is executable. Shellcode placed in the overflow buffer can be executed directly, or alternatively the saved LR can redirect to existing code (return-oriented programming is not required).
- **Single flat address space** — VxWorks 5.x runs all tasks in a single address space with no memory protection between them. Code execution in the HTTP task context has access to all device memory including credentials, routing tables, and port configuration.

The practical exploitation path is: authenticate → POST oversized parameter → shellcode executes in `tHttpd` task context → full device control.

#### Proof of Concept (Conceptual)

1. Authenticate to the HTTP management interface
2. POST to any CGI endpoint (e.g. `/cgi-bin/CGISys_iSysSecur`) with a parameter value of 2826+ bytes
3. Bytes 0–2816 fill the local buffer; bytes 2817–2824 overwrite saved r4/r5; bytes 2825–2828 overwrite saved LR
4. On handler return, execution transfers to attacker-controlled address
5. With no NX, shellcode embedded in the overflow buffer executes directly

#### Impact

Full code execution on the switch management processor, with the ability to modify routing tables, disable port security, mirror traffic, exfiltrate the configuration, or install a persistent backdoor in flash.

---

### Finding 2 — Post-Authentication Stack Overflow in TFTP Firmware Update Handler
**Severity:** High (post-authentication)  
**Authentication Required:** Yes — HTTP/Telnet credentials, or valid SNMP write community string  
**CVE:** Not assigned  
**CVSSv3.1 Base Score:** 8.8 (High)  
**Vector:** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`  
*Network-accessible, low complexity, low privilege (valid credentials required), no user interaction, full confidentiality/integrity/availability impact.*  
*Analyst note: Same scoring as Finding 1. The SNMP write community string is treated as a low-privilege credential. Cleartext transmission of all three credential types (HTTP Basic Auth, Telnet, SNMPv1/v2c) further reduces the effective barrier to the PR:L assumption.*

#### Credential Exposure via Cleartext Protocols

The authentication precondition for this finding is subject to the same cleartext exposure risk as Finding 1. SNMP write community strings travel in plaintext in every SNMPv1/v2c packet; HTTP and Telnet credentials are no different. See Finding 1 for the full detail.

#### Description

The function at address `0x1F10EC` handles TFTP server address and filename strings for the firmware upgrade path. It copies both strings using `strcpy` into a 120-byte stack frame (`0x78`) with no bounds checking:

```
strcpy(sp+0x00, server_addr)   ; buffer ~32 bytes before next field
strcpy(sp+0x20, filename)      ; buffer ~88 bytes before frame end
```

This function is reachable from four call sites:

| Call Site | Surface | Auth Required |
|---|---|---|
| `0x226370` | HTTP CGI firmware update form | HTTP credentials |
| `0x212F6C` | Telnet/CLI firmware command handler | Telnet credentials |
| `0x2131B4` | Telnet/CLI firmware command handler | Telnet credentials |
| `0x357050` | SNMP `DownloadMgt_set` MIB handler | SNMP write community string |

The SNMP call site is reachable using only the SNMP write community string, without HTTP or Telnet login. This is still an authenticated path — the SNMP community string functions as a credential. It does not represent a pre-authentication vulnerability.

#### Impact

Arbitrary code execution on the management processor for any authenticated user (HTTP, Telnet, or SNMP write access).

#### Firmware Update Validation — Not Present

The firmware update path performs no cryptographic or structural validation of the downloaded image before writing it to flash. The post-download handler at `0x1E7000` calls the flash write function (`0x34592C`) immediately after a successful TFTP transfer with no intervening checksum, hash, or signature check. SHA256 and CRC32 functions exist in the firmware image but are not called from the update path.

The practical consequence is that any authenticated user can flash arbitrary firmware. This is a simpler path to persistent device compromise than exploiting a memory corruption vulnerability — it requires only valid credentials and network access to a TFTP server, both of which are reachable given the cleartext credential exposure documented in Finding 1.

---

### Finding 3 — Stored Cross-Site Scripting via Unencoded Web Output
**Severity:** Low (post-authentication, limited practical impact)  
**Authentication Required:** Yes — writing configuration requires valid credentials  
**CVE:** Not assigned  
**CVSSv3.1 Base Score:** 4.8 (Medium)  
**Vector:** `AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N`  
*Network-accessible, low complexity, high privilege (admin credentials required to write), requires user interaction (victim must visit affected page), limited cross-boundary impact.*  
*Analyst note: Scored as Medium by CVSS but practically Low on a single-admin device where the person writing the payload and the victim are typically the same person. More relevant in any multi-user or shared management deployment.*

#### Description

The web interface generates JavaScript by substituting device configuration strings directly into `<script>` blocks using `sprintf`-style format strings, with no HTML encoding anywhere in the firmware. There are no HTML escaping functions — no `htmlEncode`, no `&amp;` entity substitution, nothing.

The SSI display handler `SSISys_iIPChged` (`0x34CDA0`) illustrates the pattern. It reads a device configuration string from the global config struct and calls the HTTP output writer (`0x249108`) with it raw, using the format:

```
<script>ShowCfg(%d, '%s', %d, %d);</script>
```

The `%s` is single-quote delimited inside the JavaScript string literal. Any device configuration string field that contains a single quote breaks out of the JS string context. Setting the value to `'; alert(document.cookie);//` would execute the payload in any browser session that loads the affected page.

String fields writable by an authenticated user that flow into this output include system name, VLAN names, port labels, and SNMP contact/location strings. The same pattern appears across multiple SSI display handlers in the `0x340000–0x360000` range.

#### Why No HTML Encoding Exists

A scan of the entire firmware image for HTML encoding patterns — `htmlEncode`, `&amp;`, `&lt;`, `encodeURI`, and equivalents — returned no results. This is consistent with a 2010-era embedded web interface where the developer treated device configuration values as trusted internal data, never considering that those values could be set to script payloads.

#### Practical Impact

On a single-administrator device — which describes most deployments — the attacker who writes the payload and the victim who triggers it are the same person. This limits the real-world impact considerably. The finding becomes more relevant in:

- Multi-user deployments where one authenticated account can set configuration strings and a second authenticated account browses the affected pages
- Scenarios where an attacker has write access via SNMP (using the write community string) but not HTTP credentials — the SNMP SET for sysName, sysContact, or sysLocation would plant a payload that executes when the administrator next opens the web interface

The second scenario is the more operationally interesting case: SNMP write access is a lower credential barrier than HTTP management login, and the community strings travel in cleartext, making them easy to capture passively. An attacker with passive visibility into the management segment could capture the write community string and set a configuration string to a JavaScript payload without ever logging into the HTTP interface — then wait for the administrator to open the web UI.

#### Surfaces Affected

All SSI display handlers that substitute user-writable configuration strings into JavaScript output. Confirmed in `SSISys_iIPChged` (`0x34CDA0`); the pattern is consistent throughout the `0x340000–0x360000` handler region given the absence of any HTML encoding anywhere in the firmware.

---

## Surfaces Confirmed Safe

The following surfaces were examined at the instruction level. None contain exploitable memory corruption.

### HTTP Parser
The auth handler at `0x24A8AC` uses `strcmp` against stored credentials — no unbounded copy, no overflow. It is called from the main request dispatch function at `0x248B80` on every inbound request, before any URL or CGI handler is reached. On failure, the server returns a `WWW-Authenticate: Basic realm` 401 response. There is no pre-authentication URL surface — no request reaches a handler without first passing the auth check. Header parsing and the Content-Length field are capped at 104 bytes before auth is even checked.

### SNMP BER Parser (`0x32C2AC`)
TLV values are handled with `malloc(BER_length)` then `memcpy(dest, src, BER_length)`. Allocation and copy use the same length field, so there is no way to write past the allocation. No heap overflow is possible.

### SNMP Community String Validation (`0x38D2B4`)
Community strings are stored and compared using a binary search tree keyed on `(length, content)` tuples. Validation logic:

1. Packet-supplied length and stored length must match exactly before content comparison proceeds
2. Content comparison uses the stored length as the iteration bound, not the packet-supplied value
3. No `strcmp` is used; the comparison is a word-aligned memory loop with no null-terminator sensitivity

No prefix-match bypass, null-truncation attack, or length manipulation is possible. The implementation is correct.

### LLDP TLV Parser (`0x1E2100` and handlers)
All TLV type handlers (types 1–8 and org-specific type `0x7F`) copy received data using `memcpy` with hardcoded length bounds ranging from 69 to 108 bytes. The TLV length field from the packet drives only loop advancement, not copy size. No overflow possible.

### Telnet Authentication Input
The username and password collection functions (`0x1FCB18`, `0x1FCB98`) both cap their copies at 70 bytes via the same bounded `memcpy` pattern seen throughout the safe surfaces. Line accumulation for the interactive shell goes through a VxWorks pipe, not a local fixed buffer, so there is no unbounded write path at the authentication stage.

### EAPOL / 802.1X PAE State Machine
The 802.1X implementation processes received EAPOL frames through a state machine with a global per-port state struct of 86 bytes. All writes into the port state use hardcoded constant lengths at every call site — none derive from attacker-controlled fields in the received frame. The `strcpy` calls observed in function `0x1EF170` copy from offsets within an 86-byte struct copy, bounding source length to 32 and 16 bytes respectively. No pre-authentication overflow path exists.

### ARP
ARP is a fixed-format protocol with no variable-length payload fields. The `arpUpdMac` handler processes only fixed 4-byte IP and 6-byte MAC fields. No string operations or variable-length copies are performed on received ARP data.

### LACP / 802.3ad Slow Protocol (Ethertype `0x8809`)

The LACPDU receiver (`0x1FD558`, frame `0xF5F` = 3935 bytes) processes received frames through the same port state struct mechanism as 802.1X — reading 95 bytes of port state via bounded `memcpy(0x5F)` from `0x1FB470`, then copying actor/partner TLV data out with `memcpy(dest, src+0x34, 13)`. All lengths are compile-time constants. The LACP PDU is fixed-format per IEEE 802.3ad (actor TLV, partner TLV, collector TLV, terminator — all fixed sizes), and the implementation correctly treats fields as fixed-size. No strcpy, no variable-length copy, no overflow possible.

### DHCP Client Option String Handling

Two functions in the DHCP client area contain `strcpy` calls that initially appeared suspicious. Both were traced to safe patterns.

`0x274914` (9× `strcpy`) copies string fields between two DHCP lease structs — from a VxWorks `dhcpcLib` lease object (with malloc'd per-field string buffers sized from the received packet) into a destination struct whose char pointer fields are populated by the same mechanism. Both source and destination buffers are correctly sized to their content before the copy runs.

`0x27CB80` (7× `strcpy`, `0xf42`-byte frame) copies fields from a local stack buffer (`sp+4`, within a 3906-byte frame) into a caller-supplied destination struct. The local buffer is populated from the inbound DHCP packet by `0x27F540` before any strcpy runs. The 3906-byte frame provides far more headroom than any valid DHCP option (maximum option length is 255 bytes per RFC 2131). No overflow path exists.

`0x27BBC8` (19× `strcpy`, `0xe0`-byte frame) copies hardcoded firmware string constants into local stack buffers. All 19 strcpy source arguments are loaded from a literal pool (`LDR r1,[PC]->...`) pointing to fixed strings compiled into the firmware — no attacker-controlled data is involved. This is an initialisation routine, not a receive path.

None of the three functions lead to an overflow. Neither function is reachable without a DHCP server response, which requires either network adjacency or a rogue server.

### GVRP / GARP (GARP Multicast MAC `01:80:C2:00:00:21`)

The GVRP receive handler (`0x1D8474`, frame `0x28` = 40 bytes) is a minimal dispatch function. It reads the per-port VLAN entry count from the frame and immediately bounds it: `CMP r0,#0x18` limits processing to a maximum of 24 VLAN entries. The main loop calls the GARP registrar state machine (`0x1D9C90`) once per entry, reading only 2-byte VLAN IDs via `LDRB` at fixed offsets. No string operations, no memcpy from frame data, no unbounded write path. The 40-byte stack frame and complete absence of strcpy in the entire LACP/GVRP code region (`0x1D6000–0x1DB000`) confirm this surface is clean.

### STP / RSTP BPDU (`01:80:C2:00:00:00`)

The BPDU receive handler at `0x1D2FA8` was examined at instruction level. Frame size is `0xB0D` bytes (2829 bytes, 7 registers saved). The function contains three `memcpy` calls and zero `strcpy` calls:

- `0x1D3060`: `memcpy(sp+0x18, frame+0xe, 6)` — copies source MAC from BPDU, length hardcoded to 6
- `0x1D3098`: `memcpy(sp+0x24, frame+0x1a, 6)` — copies bridge ID field, length hardcoded to 6
- `0x1D311C`: `memcpy(r8, STP_MAC, 6)` — copies the STP multicast MAC constant, length hardcoded to 6

All three copy exactly 6 bytes using compile-time constants. No length field from the received BPDU drives any copy size. The large stack frame is used as a scratch buffer for BPDU assembly and is never populated by unbounded copies from frame data. This surface is clean.

---

## Risk Summary

| Finding | Severity | Auth Required | Notes |
|---|---|---|---|
| HTTP CGI `strcpy` overflows | High (post-auth) | HTTP credentials | Privilege escalation for any authenticated user |
| TFTP string handler overflow | High (post-auth) | HTTP/Telnet credentials or SNMP write community | Reachable from all three management interfaces |
| Plaintext credentials in flash | Medium | Physical chip-off (desoldering required) | Defence-in-depth concern; not a network attack |
| SNMPv1/v2c cleartext | Medium | Network adjacency | Community strings transmitted in cleartext |
| HTTP Basic Auth cleartext | Medium | Network adjacency | Admin password exposed in every management request |
| Telnet cleartext | Medium | Network adjacency | Full login exchange including password transmitted in plaintext |
| Stored XSS via unencoded web output | Low/Medium (post-auth) | HTTP/SNMP credentials | No HTML encoding anywhere in firmware; SNMP write path is more operationally relevant |
| No firmware image validation | High (post-auth) | HTTP/Telnet credentials or SNMP write community | Arbitrary firmware can be flashed; simpler persistent compromise path than memory corruption |
| No account lockout (HTTP/Telnet) | Low | N/A | Brute force possible against management interface |

---

## Recommendations

**Immediate:**

Management interface isolation is the single most effective control. Restrict TCP/80, TCP/23, and UDP/161 to a dedicated out-of-band VLAN with ACLs limiting access to named management hosts. Both the overflow findings and the cleartext credential exposure require network access to the management segment — removing that access neutralises both.

Treat the management VLAN itself as untrusted for credential purposes. Any host that can observe traffic on that segment can capture the admin password from HTTP Basic Auth or Telnet sessions, or read SNMP community strings from any passing packet. This requires no active interaction with the device and produces no log entries. Isolation must be at the switch or VLAN level, not just firewall policy.

Restrict SNMP write access to a single authorised NMS host. Rotate community strings away from any values in service at the time of this assessment. SNMPv3 with authentication and encryption should be used where supported.

The firmware update path accepts any image without validation — there is no checksum, hash, or signature check before flashing. Management interface isolation is therefore doubly important: an attacker with credentials and TFTP server access can flash persistent backdoor firmware without exploiting any memory corruption vulnerability.

Physical access to the device should be restricted. The chip-off extraction requires hands-on access; that access also constitutes full device compromise regardless of credentials.

**Short-term:**

Audit who holds management credentials and whether they still need them. Given that credentials traverse the network in cleartext, the exposure surface grows with the number of sessions.

Begin planning for replacement. Firmware from 2010 running on VxWorks 5.5.1 with no memory safety mitigations is not a defensible long-term posture for infrastructure where device compromise has physical security consequences.

**Long-term:**

Replace with a device running actively maintained firmware and a modern security baseline — stack canaries, ASLR, NX, and encrypted management interfaces as a minimum.

**Decommissioning:**

Perform a factory reset before disposing of, redeploying, or transferring any CWGE24MODMS. The factory reset overwrites the configuration partition containing credentials. If a reset is not possible — device failure, lost credentials — physical destruction of the flash IC is the only reliable alternative. Credentials recovered from flash are a reuse risk if the device passes through untrusted hands during repair, resale, or disposal.

---

## Known VxWorks Platform CVEs

VxWorks 5.5.1 predates the major publicly disclosed VxWorks vulnerability sets. The following CVEs affecting VxWorks 5.5.x were reviewed against this firmware image. Each was assessed by searching for the relevant component strings and code patterns in the decompressed binary.

### CVE-2010-2965 — WDB Target Agent Debug Service
**Verdict: Not present in this build**

The WDB target agent (`wdbTaskInit`, `tWdbTask`) is the most significant known VxWorks vulnerability for this era. The service listens on UDP/17185 with no authentication and allows arbitrary memory read/write and function calls — effectively full device compromise with no credentials required. The VxWorks symbol table in this firmware contains the strings `wdbTaskInit` and `tWdbTask`, but neither is followed by a function body (no PUSH instruction at the expected entry point). The `wdbCommDevCreate`, `wdbRpcLib`, and `wdbUdpInit` functions that initialise the UDP-based service are absent entirely. Port 17185 does not appear as a data constant anywhere in the image. The WDB agent component was not included in this build.

### CVE-2013-0716 — Web Server Crash via Crafted URL
**Verdict: Not applicable — authentication required for all requests**

A crafted URL sent to the VxWorks web server can cause a crash in VxWorks 5.5 through 6.9. The specific vulnerable component (`httpRpmFs`) is absent from this firmware, indicating a vendor-customised HTTP implementation. More critically, the HTTP server in this firmware applies the `WWW-Authenticate: Basic realm` challenge on every inbound request before any URL or CGI handler is reached — the auth check at `0x24A8AC` is called from the main request dispatch function at `0x248B80`, and dispatch to any URL handler occurs only after that check returns success. There is no pre-authentication URL surface. Any crash-via-URL variant of this vulnerability would require valid credentials to reach.

### CVE-2013-0715 — CLI Session Crash by Authenticated User
**Verdict: Plausibly applicable**

An authenticated user can crash the CLI session in VxWorks 5.5 through 6.9. The Telnet CLI is present (`tTelnetd` confirmed by task symbol). This is a denial-of-service condition requiring valid credentials and is of lower practical concern given the post-authentication overflow findings that already provide code execution to any authenticated user.

### RPC Integer Overflow (CVE affecting VxWorks 5.5–6.9.4.1)
**Verdict: Not applicable — RPC not present**

An integer overflow in `svc_auth.c`'s `_authenticate` function when RPC is enabled allows remote code execution. The `_authenticate` string appears in the VxWorks symbol table in this firmware, but no RPC-related strings (`portmap`, `sunrpc`, `rpc_init`, `rpcbind`, `svc_auth`) are present anywhere in the image. RPC was not compiled into this build.

### httpRpmFs Web Root Escape (CVE affecting VxWorks 5.5 through 7)
**Verdict: Not applicable — httpRpmFs not present**

The `httpRpmFs` component has no check for path traversal escaping the web root. This string is absent from the firmware image, confirming the custom HTTP implementation does not use the standard Wind River file-serving component.

### CVE-2010 — Weak Password Hash (loginDefaultEncrypt)
**Verdict: Not applicable — standard auth not used**

The VxWorks `loginDefaultEncrypt` algorithm produces collisions, making password recovery easier. This device uses a custom credential storage and comparison mechanism (`FIiSys_GetRootUsr` at `0x1FCB18`, `strcmp`-based auth at `0x24A8AC`) rather than the standard VxWorks `loginLib`. None of the `loginDefaultEncrypt`, `loginUserAdd`, or `LOGIN_USER_NAME` symbols are present.

### URGENT/11 (CVE-2019-12255 through CVE-2019-12264) — IPnet TCP/IP Stack
**Verdict: Not applicable — wrong VxWorks version**

The URGENT/11 vulnerabilities affect VxWorks 6.5 and later, which use the IPnet TCP/IP stack acquired from InterNiche. VxWorks 5.5.1 uses an older TCP/IP stack. Wind River explicitly stated that VxWorks 5.3 through 6.4 are not affected by URGENT/11.

---

## Technical Reference

### Key Function Addresses

| Address | Name | Notes |
|---|---|---|
| `0x2F7D84` | `strcpy` | Unsafe — used throughout all vulnerable handlers |
| `0x2F7B08` | `memcpy` | Safe bounded copy |
| `0x2F7B80` | `memset` | |
| `0x2F7EE8` | `strlen` | |
| `0x24A8AC` | HTTP auth handler | `strcmp`-based credential check, no lockout |
| `0x32C2AC` | SNMP BER parser | `malloc`+`memcpy`, safe |
| `0x38D2B4` | SNMP community comparator | BST comparison, safe |
| `0x1E2100` | LLDP TLV dispatcher | All handlers use bounded `memcpy` |
| `0x1DB5A8` | EAPOL frame receiver | Event dispatcher only, no data copy |
| `0x1F10EC` | TFTP string handler | **Vulnerable** — `strcpy` into 120-byte frame |
| `0x1FB4F4` | Port state writer | Fixed-length writes only |

### Analysis Environment

The firmware image was obtained via chip-off extraction: physical desoldering of the NAND flash IC (TSOP48 package) from the PCB and external reading with a compatible flash programmer. Analysis was performed using static disassembly of the decompressed firmware image. No dynamic analysis or live device testing was performed. All function addresses are relative to the firmware load base as observed in the image.

---

## Appendix A — Binwalk Output

```
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
328592        0x50390         VxWorks operating system version "5.5.1" , compiled: "Oct 20 2010, 17:46:07"
341361        0x53571         Zlib compressed data, default compression
8371224       0x7FBC18        CRC32 polynomial table, little endian
```

---

## Appendix B — Network Services

Services confirmed present in the firmware by task name and string evidence. This is a static analysis finding — services marked "configurable" may be disabled by default.

| Service | Protocol | Port | Task Name | Notes |
|---|---|---|---|---|
| HTTP management | TCP | 80 | `httpd` (string, not task symbol) | Confirmed — CGI framework and HTTP string present |
| Telnet | TCP | 23 | `tTelnetd` | Confirmed — task symbol present |
| SNMP v1/v2c | UDP | 161 | `tSnmpd`, `tStartSnmpd` | Confirmed — full MIB implementation |
| SNMP traps | UDP | 162 | `tSnmpd` | Confirmed — trap community configurable |
| TFTP client | UDP | ephemeral | `tTftpTask` | Confirmed — firmware upgrade path |
| DHCP client | UDP | 68 | `tDhcpcReadTask` | Confirmed — strcpy paths traced, destination buffers correctly sized |
| DHCP server | UDP | 67 | `tDhcpsTask` | Present — may be disabled by default |
| NTP client | UDP | 123 | `ntpClient` | Present — SNTP sync function present |
| SMTP client | TCP | 25 | (outbound only) | Present — alert email via `SifSMTP_*` |
| Syslog client | UDP | 514 | (outbound only) | Present — remote log functions present |
| RADIUS client | UDP | 1812/1813 | `tRADIUSAuthRead`, `tRADIUSAcctRead` | Present — 802.1X backend |
| RIP | UDP | 520 | (symbol present) | Present — `rip_attach` / `rip_detach` symbols |

Services not found: SSH, HTTPS, FTP server. Port 22 and 443 appear in the image as data constants only, not as bound service ports.

---

## Appendix C — CGI Handler List

All 60 CGI handler names recovered from the firmware. All are POST-authenticated and all are subject to Finding 1 (`strcpy` into fixed stack buffers).

| Handler | Function Group |
|---|---|
| `CGIAcl_iAclPrtCfg` | Access Control List |
| `CGIDhcp_iCfg` | DHCP |
| `CGIDot1x_iMiscSet` | 802.1X |
| `CGIDot1x_iPortInfo` | 802.1X |
| `CGIDot1x_iPortSet` | 802.1X |
| `CGIDot1x_iRadiSet` | 802.1X / RADIUS |
| `CGIIgmp_iCfg` | IGMP Snooping |
| `CGIIgmp_iCfgSta` | IGMP Snooping |
| `CGILacp_iCfg` | LACP |
| `CGILacp_iCounter` | LACP |
| `CGILldp_iPortInfo` | LLDP |
| `CGILldp_iPortSet` | LLDP |
| `CGIMacTb_iAgeTime` | MAC Address Table |
| `CGIMacTb_iDyncLst` | MAC Address Table |
| `CGIMacTb_iFltrLst` | MAC Address Table |
| `CGIMacTb_iSttcLst` | MAC Address Table |
| `CGIPort_iMirrSet` | Port Mirroring |
| `CGIPort_iPortInfo` | Port Configuration |
| `CGIPort_iPortSet` | Port Configuration |
| `CGIPort_iRateInfo` | Rate Limiting |
| `CGIPort_iRateSet` | Rate Limiting |
| `CGIPort_iStatistic` | Port Statistics |
| `CGIPort_iTrkGrpCfg` | Trunk / LAG |
| `CGIPort_iTrkGrpKeyCfg` | Trunk / LAG |
| `CGIPort_iTrkPortActCfg` | Trunk / LAG |
| `CGIPort_iTrkPortActInfo` | Trunk / LAG |
| `CGIQos_iCosCfg` | QoS |
| `CGIQos_iDscpCfg` | QoS |
| `CGIQos_iPortbaseSet` | QoS |
| `CGIQos_iQosInfo` | QoS |
| `CGIQos_iQosSet` | QoS |
| `CGISlog_iCfg` | Syslog |
| `CGISlog_iLogMapCfg` | Syslog |
| `CGISlog_iLogRamTbl` | Syslog |
| `CGISlog_iLogRomTbl` | Syslog |
| `CGISnmp_iCfg` | SNMP |
| `CGISnmp_iOptionCfg` | SNMP |
| `CGISntp_iCfg` | SNTP / NTP |
| `CGIStp_iPortInfo` | STP / RSTP |
| `CGIStp_iPortSet` | STP / RSTP |
| `CGIStp_iStpCfgSet` | STP / RSTP |
| `CGISys_iIPCfg` | System / IP |
| `CGISys_iSecuIP` | System / Security |
| `CGISys_iSysInfo` | System |
| `CGISys_iSysSecur` | System / Security |
| `CGITftp_iCfgDn` | TFTP — config download |
| `CGITftp_iCfgUp` | TFTP — config upload |
| `CGITftp_iFirmDn` | TFTP — firmware download |
| `CGITftp_iFirmUpdate` | TFTP — firmware update |
| `CGITftp_iReboot` | System — reboot |
| `CGITftp_iSaveFlash` | System — save to flash |
| `CGITftp_iWriteDflt` | System — factory default |
| `CGIVlan_iEntryTag` | VLAN |
| `CGIVlan_iPrtBTbl` | VLAN |
| `CGIVlan_iPvidInfo` | VLAN |
| `CGIVlan_iSetEntry` | VLAN |
| `CGIVlan_iSetPrtBEntry` | VLAN |
| `CGIVlan_iSetPvid` | VLAN |
| `CGIVlan_iSttcTbl` | VLAN |
| `CGIVlan_iVlanMode` | VLAN |

---

## Appendix D — Named Function Symbol Table

358 named functions recovered from the firmware image using the VxWorks name-before-PUSH pattern. Addresses are relative to the decompressed firmware image base. A representative selection covering the main subsystems is shown below; the full set is available in the analysis working files.

**Network stack tasks**

| Address | Symbol |
|---|---|
| `0x28A2F0` | `tTelnetd` |
| `0x32D784` | `tSnmpd` |
| `0x32D3C4` | `tStartSnmpd` |
| `0x275B10` | `tDhcpcReadTask` |
| `0x285140` | `tDhcpsTask` |
| `0x260CB0` | `tDot1xTask` |
| `0x31CFD0` | `tRADIUSAuthRead` |
| `0x31D078` | `tRADIUSAcctRead` |

**TFTP / firmware update**

| Address | Symbol |
|---|---|
| `0x1F0D8C` | `tftpGet2` |
| `0x1F0B38` | `tftpPut2` |
| `0x1F1004` | `octet` (TFTP transfer handler) |

**System interface layer (SIF)**

| Address | Symbol |
|---|---|
| `0x1FCB98` | `FIiSys_GetConsole` |
| `0x1FCB18` | `FIiSys_GetRootUsr` |
| `0x1FC838` | `FIiSys_GetInfo` |
| `0x1FC938` | `FIiSys_GetVer` |
| `0x1FCCAC` | `FIiSys_GetConsoleTimeout` |
| `0x1FCD2C` | `FIiSys_SetConsoleTimeout` |
| `0x1FCDE0` | `FIiSys_SetRebootFlag` |
| `0x1FCC18` | `FIiSys_SetRootUsr` |
| `0x1FC8B4` | `FIiSys_SetInfo` |

**SNMP**

| Address | Symbol |
|---|---|
| `0x1F6028` | `SIFSnmp_uDelCommunity` |
| `0x1F6110` | `SIFSnmp_uDelCommunityByIndex` |
| `0x1F65CC` | `SIFSnmp_vGetContact` |
| `0x1F6814` | `SIFSnmp_vGetDescr` |
| `0x1F66F0` | `SIFSnmp_vGetLocation` |
| `0x1F648C` | `SIFSnmp_vGetName` |
| `0x202528` | `FIFSnmp_uAddTrapComm` |
| `0x2027BC` | `FIFSnmp_uSetAuth` |

**802.1X / EAPOL**

| Address | Symbol |
|---|---|
| `0x260CB0` | `tDot1xTask` |
| `0x1DC240` | `AUTHENTICATION` (PAE SM init) |
| `0x1DB5A8` | (EAPOL receive entry) |

**GVRP / IGMP / LACP**

| Address | Symbol |
|---|---|
| `0x1FE2F8` | `FIiGvrp_GetGvrp` |
| `0x1FE3CC` | `FIiGvrp_SetPvid` |
| `0x200134` | `FIiGvrp_SetVlanMode` |
| `0x1DA9F4` | `PIiLACP_AddPort2LacpGroup` |
| `0x1DAAB8` | `PIiLACP_DeletePortFromLacpGroup` |
| `0x1DD078` | `PIvIgmp_Init` |
| `0x201050` | `FIiIgmp_CreateEntry` |

**Logging / SMTP**

| Address | Symbol |
|---|---|
| `0x1F4A30` | `SIFLOG_vSysLog` |
| `0x1F23D0` | `SifSMTP_SMTPInit` |
| `0x1F2929` | `SifSMTP_uAddRecpTo` |
| `0x1F27A4` | `SifSMTP_uSetServer` |
| `0x1F2DA0` | `SifSMTP_uSetAuth` |

**ARP / IP**

| Address | Symbol |
|---|---|
| `0x29F3AC` | `ARP` |
| `0x2AE140` | `gratuitous_arp` |
| `0x2B5CCC` | `ip_init` |
| `0x2E75F0` | `tcp_init` |
| `0x2B57E4` | `ICMP` |
