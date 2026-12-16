# Email Phishing Forensic Investigation

**Case ID:** PHISH-2026-1216-001  
**Investigation date:** December 16, 2026  
**Report version:** 1.0 | Sanitized portfolio edition  
**Analyst role:** Independent cybersecurity investigation (SOC Level 1 methodology)  
**Status:** Static analysis complete; remediation not independently verified

## Supporting Documentation

- [PDF Forensic Investigation Report](PHISH-2026-1216-001.pdf)
- [Sanitized PowerShell Analysis Transcript](documentation/02-powershell-transcript-sanitized.md)
- [Kali Linux Forensic Verification](documentation/01-final-forensic-verification-redacted.png)

## 1. Executive summary & scope

An unsolicited email containing a generic financial complaint and an unusual binary attachment reached a personal mailbox on 16 December 2026. The investigation examined message routing, authentication, DNS, registration data, third-party reputation, and decoded attachment bytes. Evidence integrity was maintained across a Windows host, read-only ISO transfer and isolated Kali Linux virtual machine.

**Disposition:** Suspicious unsolicited email, consistent with automated spam and possible phishing. No executable malware, credential-harvesting mechanism, or compromise was identified in the material examined. The attacker’s objective and attribution remain undetermined. Recommended severity: **Low**, provided there was no harmful recipient interaction or other impact; reassess if new evidence emerges.

### Key results

| Evidence | Result |
|---|---|
| Delivery | Inbox; Microsoft SCL 1, BCL 0 |
| Authentication | SPF and DKIM pass; DMARC bestguesspass |
| Submission | Gmail API / HTTPREST in routing header |
| Obfuscation | U+202E in subject; seven repeated byte sequences in attachment |
| Attachment | 114 decoded bytes; SHA-256 matched across platforms |
| Reputation | No domain detections reported; attachment hash not found |

### Scope and handling

- Static analysis only: no attachment execution, direct browsing to suspect domains, or reply to the sender.
- Windows PowerShell 5.1; VMware Workstation; isolated Kali Linux; Python standard library; Linux forensic utilities.
- Three guest network interfaces disconnected; IPv4 and IPv6 external routing checked. Clipboard sharing disabled; remaining host-integration settings were not independently verified. Snapshot intentionally skipped by analyst.
- This report is based on the provided message source, console output and screenshots. The report preparer did not independently acquire the original mailbox artifact or inspect the endpoint.
- Personal mailbox, local usernames, recipient local part, sender display name, message identifiers, tracking metadata and screenshots are omitted. Raw MIME content and attachment bytes are not distributed.

## 2. Timeline & evidence register

### Incident timeline (UTC)

| Date / time | Observed event |
|---|---|
| 2020-07-14 00:53:47 | Sender domain registered (RDAP) |
| 2026-12-16 12:58:40 | Registration record last changed (RDAP) |
| 2026-12-16 17:47:11 | Gmail API submission recorded |
| 2026-12-16 17:47:13 | Google relay to Microsoft EOP over TLS 1.3 |
| 2026-12-16 17:47:17 | Microsoft internal transport |
| 2026-12-16 17:47:19 | Final Microsoft delivery |
| 2026-12-16 19:15:36 | Local EML file creation (11:15:36 PST) |
| 2026-12-16 19:18 onward | Staging, ISO transfer, guest parsing and logging |

The RDAP modification occurred 4 h 48 min 31 s before recorded submission. Its nature and relevance are unknown. The domain was approximately 6 years and 5 months old, not newly registered.

### Evidence inventory

| ID | Artifact | Size | Handling |
|---|---|---:|---|
| E-001 | PHISH-2026-1216-001.eml | 15,522 B | Export, stage, read-only ISO and local read-only copy |
| E-002 | PHISH_EVIDENCE.iso | 67,584 B | IMAPI2-generated transfer image |
| E-003 | analysis/payload.bin | 114 B | MIME-decoded working artifact, read-only |

**Recorded SHA-256 fingerprints**

- E-001: `33d0d940838d9e7b6d9c592ce7d4fd0d9828c430fe9ce716c3c668efe5069a27`
- E-002: `27ec0b4a0f8b9428f9303f648cf41d76a1b0e6fe63dcdeac50d29cae0f0990a1`
- E-003: `56cb415ea6fe1dc9c817db50adc2f016cdf921f8c54ed8099fcd40bd97e5d252`

E-001 hashes matched on Windows, the staged copy, mounted ISO and preserved Kali copy. E-003 matched manual Base64 decoding in PowerShell, independent Python MIME parsing and the extracted file. Both local artifacts returned OK with the recorded hash manifest. E-002 was hashed on Windows only. These checks establish consistency of the exported evidence, not its authenticity before export.

## 3. Message routing & infrastructure

### Email header analysis

| Header / property | Observed value / interpretation |
|---|---|
| From / Return-Path | gc[@]babuguo[.]net; aligned sender domain |
| To / BCC | Unrelated visible domain; personal recipient in BCC |
| Submission | gmailapi[.]google[.]com via HTTPREST |
| Outbound relay | mail-pg1-f177[.]google[.]com / 209.85.215.177 |
| Receiving service | Microsoft Exchange Online Protection |
| SPF | pass; Google relay authorized |
| DKIM | pass; signing domain babuguo[.]net; selector google |
| DMARC | bestguesspass; action none |
| ARC / composite auth | pass / pass (reason 109) |
| Filter outcome | SCL 1; BCL 0; dest:I (inbox) |

The supplied routing headers attribute submission to the Gmail API. This is compatible with automation but not proof of it. The mobile-device signature is not reliable evidence of originating hardware. The Google relay is shared infrastructure, not an identified attacker endpoint. Successful authentication supports authorized use of the domain infrastructure rather than simple From-domain forgery; legitimate accounts can still be misused.

### DNS / RDAP findings

| Query | Result |
|---|---|
| Sender MX | smtp[.]google[.]com, preference 1 |
| Sender TXT | v=spf1 include:_spf.google.com ~all; Google verification token present |
| Sender DMARC TXT | NXDOMAIN at query time |
| Sender DKIM TXT | RSA public key for selector google |
| Sender NS | sara[.]ns[.]cloudflare[.]com; santino[.]ns[.]cloudflare[.]com |
| Sender A | No A answer; SOA returned |
| Sender IP PTR | mail-pg1-f177[.]google[.]com |
| Visible recipient MX | mail[.]fullbeans[.]com (preference 0) |
| Recipient MX A | 107.180.25.236 |
| Domain expiration | 2027-07-14 00:53:47 UTC |

The DMARC lookup is consistent with an inferred alignment verdict rather than a published enforcement policy. A missing root A response does not prove there is no website. Cloudflare, Google and the recipient MX are not malicious merely by association. Delivery to the visible To address is not independently confirmed.

## 4. Attachment & threat intelligence

### MIME and static findings

The exported RFC 822 email parsed as multipart/mixed, containing multipart/alternative (plain text and HTML) and one application/octet-stream attachment. The financial complaint was vague and lacked transaction details. Neither body contained an identified URL; supplied HTML showed no external resources, scripts or credential form.

| Property | Observed result |
|---|---|
| Attachment name | cardav-ultimate.XBOSXV0001.bin |
| Content transfer encoding | Base64 |
| Reported UI size / decoded bytes | 506 B / 114 B |
| File utility result | Generic data |
| Common signatures | No matching PE, ELF, ZIP, PDF or LNK header |
| Shannon entropy | 4.967 bits/byte |
| Recurring sequence | C2 A8 1E; seven occurrences |
| Subject code points | U+202E (right-to-left override), U+002E (period) |

The sequence consists of a UTF-8 diaeresis followed by ASCII record separator. Removing it from an analytical copy restored ordinary words (e.g., Texas), but the original bytes were preserved. This is compatible with inserted noise or malformed structured text; intent is not established. No visible embedded URL or recognizable executable signature was identified. Low-to-moderate entropy in a tiny sample does not rule out malicious or encoded content.

The 392-byte difference between the reported UI size and decoded payload remains unexplained. Two independent decoding methods returned the same 114 bytes and hash; no explicit MIME size declaration or extra attachment was identified. The difference does not itself imply hidden data.

### Threat intelligence observations (16 December 2026)

| Source / observable | Result |
|---|---|
| VirusTotal / sender domain | No detections reported by analyst |
| VirusTotal / visible recipient domain | 0/92 detections; some vendors unrated |
| VirusTotal / E-003 SHA-256 | Item not found |
| AbuseIPDB / recipient MX IP | 0% confidence, no reports shown |
| crt.sh / sender domain | HTTP 502; no usable result |

Results are point-in-time observations, not live rechecks or guarantees of safety. No raw artifact was uploaded for reputation scanning.

## 5. Methodology & reproducible commands

Commands are representative of the completed workflow; adapt paths and placeholders to an authorized local evidence set. The raw Base64 is intentionally excluded. Never execute the attachment or render the message as HTML.

### Windows: passive DNS and registration

```powershell
Resolve-DnsName babuguo.net -Type MX
Resolve-DnsName babuguo.net -Type TXT
Resolve-DnsName _dmarc.babuguo.net -Type TXT
Resolve-DnsName babuguo.net -Type NS
Resolve-DnsName babuguo.net -Type A
Resolve-DnsName google._domainkey.babuguo.net -Type TXT
Resolve-DnsName 209.85.215.177 -Type PTR
Resolve-DnsName fullbeans.com -Type MX
Resolve-DnsName mail.fullbeans.com -Type A
$r = Invoke-RestMethod "https://rdap.verisign.com/net/v1/domain/babuguo.net"
$r.events | Format-Table eventAction,eventDate
```

### PowerShell: decoded bytes and analysis

```powershell
# Populate $b64 privately from the original MIME part.
$bytes = [Convert]::FromBase64String($b64)
$bytes.Length
Format-Hex -InputObject $bytes
$text = [Text.Encoding]::UTF8.GetString($bytes)
$sha = [Security.Cryptography.SHA256]::Create()
[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-","").ToLower()
$entropy = 0.0
$bytes | Group-Object | ForEach-Object {
    $p = $_.Count / $bytes.Length
    $entropy -= $p * [Math]::Log($p,2)
}
[Math]::Round($entropy,4)
($bytes | Where-Object { $_ -eq 0x1E }).Count
$pattern = ([string][char]0x00A8) + ([string][char]0x001E)
$normalized = $text.Replace($pattern,"")
```

### Acquisition and transfer

Outlook exported the EML; Windows recorded its size and SHA-256 using Get-Item and Get-FileHash. A stage copy was hash-verified. IMAPI2FS.MsftFileSystemImage produced ISO9660/Joliet media; a local C# stream helper saved it to a writable directory after a root-directory permission error. The ISO was attached to the Kali virtual optical drive without enabling network or clipboard access.

## 6. Reproducibility & evidence preservation

### Kali: isolation, mounting and local preservation

```bash
ip -br link
ip route
ip -6 route
mkdir -p ~/Forensics/PHISH-2026-1216-001/{evidence,analysis,reports}
cd ~/Forensics/PHISH-2026-1216-001
lsblk
sudo mkdir -p /mnt/evidence
sudo mount -o ro /dev/sr0 /mnt/evidence
sha256sum /mnt/evidence/*.eml
cp /mnt/evidence/*.eml evidence/
chmod 444 evidence/*.eml
sha256sum evidence/*.eml > reports/sha256.txt
sha256sum -c reports/sha256.txt
file evidence/*.eml
```

### Python: independently parse and decode (no execution)

```python
import email, hashlib
from email import policy
from pathlib import Path
p = next(Path("evidence").glob("*.eml"))
m = email.message_from_bytes(p.read_bytes(), policy=policy.default)
for x in m.walk():
    print(x.get_content_type())
a = list(m.iter_attachments())[0]
print(repr(a.get_filename()), a["Content-Transfer-Encoding"])
b = a.get_payload(decode=True)
print(len(b), hashlib.sha256(b).hexdigest())
Path("analysis/payload.bin").write_bytes(b)
```

### Linux: inspection, logs and integrity verification

```bash
chmod 444 analysis/payload.bin
file analysis/payload.bin
xxd analysis/payload.bin > reports/hex.txt
strings -a -t x analysis/payload.bin > reports/strings.txt
sha256sum analysis/payload.bin >> reports/sha256.txt
sha256sum -c reports/sha256.txt
grep -in -A 10 'filename=' evidence/*.eml
grep -in 'size=' evidence/*.eml
ls -lR
```

The final hash manifest returned OK for both local artifacts. Read-only permissions reduce accidental modification; they are not immutable storage or a formal chain of custody. Closing steps recommended, not yet verified: protect report files, unmount the ISO, disconnect virtual optical media, retain artifacts privately.

## 7. Assessment, indicators & disposition

### Observable indicators (not confirmed IOCs)

| Observable (defanged where applicable) | Classification |
|---|---|
| gc[@]babuguo[.]net | Suspicious sender address |
| babuguo[.]net | Sender domain; review in context |
| 209.85.215.177 | Shared Google relay; do not block on this alone |
| fullbeans[.]com / 107.180.25.236 | Visible recipient association only |
| cardav-ultimate.XBOSXV0001.bin / E-003 SHA-256 | Attachment observable; maliciousness unconfirmed |
| U+202E / C2 A8 1E | Content anomalies; not standalone IOCs |

### Hypotheses and ATT&CK context

| Hypothesis | Confidence / basis |
|---|---|
| Automated unsolicited spam | Moderate to high; API, BCC, generic text |
| Filter evasion / inserted noise | Moderate; unusual subject and repeated sequence |
| Reply-based phishing | Possible; financial pretext, no direct instruction |
| Malware or credential theft | Unconfirmed; no identified execution or collection mechanism |
| Account compromise / actor ownership | Undetermined; authenticated mail alone cannot establish either |

MITRE ATT&CK T1566 (Phishing) and T1566.001 (Spearphishing Attachment) are candidate mappings only: malicious intent and targeting are not established. T1036.002 (Right-to-Left Override) is relevant to the observed character, but malicious masquerading is not proven; it does not disguise an executable filename here. T1204.002 (Malicious File) is not observed because no user execution occurred during analysis.

### Recommended disposition

- Report through the mail provider's spam/phishing reporting workflow; do not reply, open, execute or upload the attachment.
- Retain original evidence privately under the case identifier; use only sanitized documentation in a public repository.
- No broad IP block or attribution is justified. Search for matching indicators if authorized to investigate other mailboxes.
- Escalate if delivery is followed by user interaction, suspicious authentication, endpoint alerts, or related messages; otherwise close as suspicious spam / possible phishing after reporting.
- No compromise was identified in the examined message. Endpoint telemetry and account sign-in logs were not collected; absence of compromise is not established.

## 8. Limitations & references

### Investigation limitations

- The evidence set is an Outlook export and analyst-supplied outputs, not a provider-side transport capture. Header authentication results were interpreted as reported; DKIM was not independently cryptographically revalidated.
- Registration changes are time-correlated only; their content, ownership changes and attacker relevance are unknown.
- Reputation coverage is incomplete, a certificate-transparency query failed, and the attachment hash was unknown. No dynamic analysis or endpoint telemetry was collected.
- The UI size discrepancy is unresolved; the supplied exported attachment consistently decodes to 114 bytes. A deliberately evasive payload remains a hypothesis.
- No snapshot was created; full guest-integration isolation was not independently verified. Investigation commands were restricted to static parsing and inspection.

### References

Primary case evidence: analyst-provided raw message source, PowerShell output, VMware/Kali screenshots and reputation lookup screenshots, 16 December 2026. Raw evidence and screenshots are excluded from this public edition.

- Microsoft Learn, *Troubleshoot email authentication in Microsoft 365*: https://learn.microsoft.com/en-us/defender-office-365/email-authentication-troubleshoot
- MITRE ATT&CK, *Phishing (T1566)*: https://attack.mitre.org/techniques/T1566/
- MITRE ATT&CK, *Malicious File (T1204.002)*: https://attack.mitre.org/techniques/T1204/002/
- MITRE ATT&CK, *Right-to-Left Override (T1036.002)*: https://attack.mitre.org/techniques/T1036/002/
- Python documentation, *email.message*: https://docs.python.org/3.11/library/email.message.html
- Investigation services: Verisign RDAP, VirusTotal, AbuseIPDB and crt.sh (case observations, not independently refreshed for this report).

**Portfolio publication note:** This sanitized report is suitable for a GitHub repository as a case-study README or supporting document. Keep .eml, .bin, .iso, raw headers and unredacted screenshots out of version control. No repository has been created or published.
