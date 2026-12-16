# PHISH-2026-1216-001 — Sanitized PowerShell Transcript

**Date:** December 16, 2026  |  **Environment:** Windows PowerShell 5.1

Public portfolio excerpt of the original analyst transcript. Personal Windows paths and nonessential DNS token/key values are redacted. Full Base64, decoded text, hex output, and the ISO stream helper source are omitted. Explicit omission markers identify edited sections; retained results are not recomputed. Preserve the original transcript privately. The commands shown are a historical record, not a standalone executable script.

## 1. DNS and RDAP reconnaissance

```text
PS C:\Users\[REDACTED]> Resolve-DnsName babuguo.net -Type MX

Name                                     Type   TTL   Section    NameExchange                              Preference
----                                     ----   ---   -------    ------------                              ----------
babuguo.net                              MX     300   Answer     smtp.google.com                           1


PS C:\Users\[REDACTED]> Resolve-DnsName babuguo.net -Type TXT

Name                                     Type   TTL   Section    Strings
----                                     ----   ---   -------    -------
babuguo.net                              TXT    300   Answer     {google-site-verification=[REDACTED]}
babuguo.net                              TXT    300   Answer     {v=spf1 include:_spf.google.com ~all}


PS C:\Users\[REDACTED]> Resolve-DnsName _dmarc.babuguo.net -Type TXT
Resolve-DnsName : _dmarc.babuguo.net : DNS name does not exist
At line:1 char:1
+ Resolve-DnsName _dmarc.babuguo.net -Type TXT
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : ResourceUnavailable: (_dmarc.babuguo.net:String) [Resolve-DnsName], Win32Exception
    + FullyQualifiedErrorId : DNS_ERROR_RCODE_NAME_ERROR,Microsoft.DnsClient.Commands.ResolveDnsName

PS C:\Users\[REDACTED]> Resolve-DnsName fullbeans.com -Type MX

Name                                     Type   TTL   Section    NameExchange                              Preference
----                                     ----   ---   -------    ------------                              ----------
fullbeans.com                            MX     3600  Answer     mail.fullbeans.com                        0


PS C:\Users\[REDACTED]> Resolve-DnsName babuguo.net -Type NS

Name                           Type   TTL   Section    NameHost
----                           ----   ---   -------    --------
babuguo.net                    NS     86400 Answer     sara.ns.cloudflare.com
babuguo.net                    NS     86400 Answer     santino.ns.cloudflare.com


PS C:\Users\[REDACTED]> Resolve-DnsName babuguo.net -Type A

Name                        Type TTL   Section    PrimaryServer               NameAdministrator           SerialNumber
----                        ---- ---   -------    -------------               -----------------           ------------
babuguo.net                 SOA  1800  Authority  santino.ns.cloudflare.com   dns.cloudflare.com          2422919869


PS C:\Users\[REDACTED]> Resolve-DnsName google._domainkey.babuguo.net -Type TXT

Name                                     Type   TTL   Section    Strings
----                                     ----   ---   -------    -------
google._domainkey.babuguo.net            TXT    300   Answer     {v=DKIM1;k=rsa;p=[PUBLIC KEY OMITTED]}

PS C:\Users\[REDACTED]> Resolve-DnsName 209.85.215.177 -Type PTR

Name                           Type   TTL   Section    NameHost
----                           ----   ---   -------    --------
177.215.85.209.in-addr.arpa    PTR    86400 Answer     mail-pg1-f177.google.com


PS C:\Users\[REDACTED]> Resolve-DnsName mail.fullbeans.com -Type A

Name                                           Type   TTL   Section    IPAddress
----                                           ----   ---   -------    ---------
mail.fullbeans.com                             A      10800 Answer     107.180.25.236


PS C:\Users\[REDACTED]> $r = Invoke-RestMethod -Uri "https://rdap.verisign.com/net/v1/domain/babuguo.net"
PS C:\Users\[REDACTED]> $r.events | Format-Table eventAction,eventDate

eventAction                  eventDate
-----------                  ---------
registration                 2020-07-14T00:53:47Z
expiration                   2027-07-14T00:53:47Z
last changed                 2026-12-16T12:58:40Z
last update of RDAP database 2026-12-16T18:46:15Z
```

## 2. In-memory static attachment analysis

```text
[OMITTED: original Base64 assignment; retain privately.]
PS C:\Users\[REDACTED]> $bytes = [Convert]::FromBase64String($b64)
PS C:\Users\[REDACTED]> $bytes.Length
114
PS C:\Users\[REDACTED]> Format-Hex -InputObject $bytes
[OMITTED: complete hexadecimal dump.]

PS C:\Users\[REDACTED]> [System.Text.Encoding]::UTF8.GetString($bytes)
[OMITTED: decoded attachment text.]

PS C:\Users\[REDACTED]> $sha = [System.Security.Cryptography.SHA256]::Create()
PS C:\Users\[REDACTED]>
PS C:\Users\[REDACTED]> [BitConverter]::ToString(
>>     $sha.ComputeHash($bytes)
>> ).Replace("-","").ToLower()
56cb415ea6fe1dc9c817db50adc2f016cdf921f8c54ed8099fcd40bd97e5d252
PS C:\Users\[REDACTED]> $entropy = 0.0
PS C:\Users\[REDACTED]>
PS C:\Users\[REDACTED]> $bytes | Group-Object | ForEach-Object {
>>     $p = $_.Count / $bytes.Length
>>     $entropy -= $p * [Math]::Log($p, 2)
>> }
PS C:\Users\[REDACTED]>
PS C:\Users\[REDACTED]> [Math]::Round($entropy, 4)
4.967
PS C:\Users\[REDACTED]> $text = [System.Text.Encoding]::UTF8.GetString($bytes)
PS C:\Users\[REDACTED]>
PS C:\Users\[REDACTED]> $text.Replace(
>>     [string][char]0x1E,
>>     '[RS]'
>> )
[OMITTED: decoded text displaying record separators.]

PS C:\Users\[REDACTED]> ($bytes | Where-Object { $_ -eq 0x1E }).Count
7
PS C:\Users\[REDACTED]> $pattern = ([string][char]0x00A8) + ([string][char]0x001E)
PS C:\Users\[REDACTED]>
PS C:\Users\[REDACTED]> $normalized = $text.Replace($pattern, "")
PS C:\Users\[REDACTED]>
PS C:\Users\[REDACTED]> $normalized
[OMITTED: normalized attachment text.]
```

## 3. Original export and staged evidence integrity

```text
PS C:\Users\[REDACTED]> cd ([Environment]::GetFolderPath("Desktop"))
PS C:\Users\[REDACTED]\Desktop> Get-Item .\PHISH-2026-1216-001.eml | Select Name,Length,CreationTime,LastWriteTime

Name                    Length CreationTime           LastWriteTime
----                    ------ ------------           -------------
PHISH-2026-1216-001.eml  15522 12/16/2026 11:15:36 AM 12/16/2026 11:15:37 AM


PS C:\Users\[REDACTED]\Desktop> Get-FileHash .\PHISH-2026-1216-001.eml -Algorithm SHA256

Algorithm       Hash                                                                   Path
---------       ----                                                                   ----
SHA256          33D0D940838D9E7B6D9C592CE7D4FD0D9828C430FE9CE716C3C668EFE5069A27       C:\Users\[REDACTED]\Desktop\PHI...


PS C:\Users\[REDACTED]\Desktop> New-Item -ItemType Directory -Path C:\ForensicEvidence -Force


    Directory: C:\


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----        12/16/2026  11:18 AM                ForensicEvidence


PS C:\Users\[REDACTED]\Desktop> Copy-Item .\PHISH-2026-1216-001.eml C:\ForensicEvidence\
PS C:\Users\[REDACTED]\Desktop> Get-Command oscdimg.exe -ErrorAction SilentlyContinue
PS C:\Users\[REDACTED]\Desktop> Get-FileHash C:\ForensicEvidence\PHISH-2026-1216-001.eml

Algorithm       Hash                                                                   Path
---------       ----                                                                   ----
SHA256          33D0D940838D9E7B6D9C592CE7D4FD0D9828C430FE9CE716C3C668EFE5069A27       C:\ForensicEvidence\PHISH-202...


PS C:\Users\[REDACTED]\Desktop> $iso = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
PS C:\Users\[REDACTED]\Desktop> $iso | Select-Object VolumeName,FileSystemsToCreate,FreeMediaBlocks

VolumeName FileSystemsToCreate FreeMediaBlocks
---------- ------------------- ---------------
                             7          332800
```

## 4. Read-only ISO creation and verification

```text
PS C:\Users\[REDACTED]\Desktop> $iso.VolumeName = "PHISH_EVIDENCE"
PS C:\Users\[REDACTED]\Desktop> $iso.FileSystemsToCreate = 3
PS C:\Users\[REDACTED]\Desktop> $iso.Root.AddTree("C:\ForensicEvidence", $false)
PS C:\Users\[REDACTED]\Desktop> $result = $iso.CreateResultImage()
[OMITTED: C# IMAPI2 stream helper and initial root-directory permission error. The first attempted write to C:\PHISH_EVIDENCE.iso failed; the image was then saved to the desktop.]

PS C:\Users\[REDACTED]\Desktop> [EvidenceISO]::Save($result.ImageStream, "$HOME\Desktop\PHISH_EVIDENCE.iso")
PS C:\Users\[REDACTED]\Desktop> Get-Item .\PHISH_EVIDENCE.iso | Select Name,Length

Name               Length
----               ------
PHISH_EVIDENCE.iso  67584


PS C:\Users\[REDACTED]\Desktop> Get-FileHash .\PHISH_EVIDENCE.iso

Algorithm       Hash                                                                   Path
---------       ----                                                                   ----
SHA256          27EC0B4A0F8B9428F9303F648CF41D76A1B0E6FE63DCDEAC50D29CAE0F0990A1       C:\Users\[REDACTED]\Desktop\PHI...
```

## 5. Verification summary

| Observable | Recorded result |
|---|---|
| Exported EML | 15,522 bytes |
| Staged EML | Matching SHA-256 |
| ISO | 67,584 bytes |
| Decoded attachment | 114 bytes |
| Shannon entropy | 4.967 bits/byte |
| ASCII record separator (0x1E) count | 7 |

These outputs record observation and evidence integrity, not proof of maliciousness. The original exported email, ISO, binary and raw payload contents are not included.
