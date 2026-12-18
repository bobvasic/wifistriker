# Managed wordlists

WiFiStriker provides a curated catalog of five useful password candidate
lists for authorized WPA/WPA2-Personal offline audits. The catalog is a
practical default set rather than an objective global ranking.

| Catalog entry | Candidates | Download | Expanded | Upstream terms |
|---|---:|---:|---:|---|
| Probable WPA 204K | 204K | 2 MiB | 2 MiB | CC BY-SA 4.0 repository |
| SecLists Xato 10M | about 10M | 46 MiB | 46 MiB | MIT repository |
| Ignis 10M | 10M | 90 MiB | 90 MiB | MIT repository |
| Kali RockYou | 14.3M | 51 MiB | 133 MiB | Kali package redistribution |
| CrackStation Human Only | about 64M | 246 MiB | 684 MiB | CC BY-SA 3.0 |

The application downloads only the selected entry, over HTTPS. A `.part` file
makes the download resumable: a download that was stopped, or that stalled
below 1 KiB per second for a minute, continues from where it ended the next
time. What was received is discarded only when the server refuses to continue
it; the download then starts over. A `.part` file that is already complete is
verified and used without asking the server again. Before the file becomes
available to the audit workflow, WiFiStriker calculates SHA-256 and compares it
with the pinned digest below.

The engagement record holds the SHA-256 of the dictionary file that an audit
used. It names a managed list only when that file matches the pinned digest;
any other file is recorded under its own file name.
Cached files live in `~/.local/share/wifistriker/wordlists` by default. The
directory uses mode `0700` and downloaded files use mode `0600`.

## Pinned sources

### Probable WPA 204K

- Source: `berzerk0/Probable-Wordlists`
- Revision: `2df55facf06c7742f2038a8f6607ea9071596128`
- File: `Real-Passwords/WPA-Length/Top204Thousand-WPA-probable-v2.txt`
- SHA-256: `e416890a4742481971ba6d85039e0072111c92cb46c8cb7f3f8f22b865f48bf4`

### SecLists Xato 10M

- Source: `danielmiessler/SecLists`
- Revision: `71e15663e90f800cfe7b48dd321387537316fb6a`
- File: `Passwords/Common-Credentials/xato-net-10-million-passwords.txt`
- SHA-256: `c95989fecfae9c91aa9f5c730344d5cabd6335bb094c9c60aba16bf1742a72fe`

### Ignis 10M

- Source: `ignis-sec/Pwdb-Public`
- Revision: `9b53917431ed5cd57cd6cbec8c3a19cf9a5cd8dd`
- File: `wordlists/ignis-10M.txt`
- SHA-256: `18dc49ca32b62455a61e3398f4ab9f93eb700ff142fa0d4b9fd11a727f3b80e4`

### Kali RockYou

- Source: Kali Linux `wordlists` package
- Revision: `18e28f9053a2449451e39a15210d168224a703d1`
- File: `rockyou.txt.gz`
- SHA-256: `ded2d962815e1256df8f3a0d25173c4b21b6eee636117c36999246725a6d8f9f`

### CrackStation Human Only

- Source: CrackStation Human Only wordlist
- File: `crackstation-human-only.txt.gz`
- SHA-256: `201f8815c71a47d39775304aa422a505fc4cca18493cfaf5a76e608a72920267`

WiFiStriker writes the same source URLs, digests, and attribution notes to
`SOURCES.txt` beside the cached lists.

## Dictionary audits and rainbow tables

WPA/WPA2 derives its pairwise master key from both a candidate passphrase and
the SSID. This makes a precomputed PMK table specific to that SSID. A generic
rainbow table cannot be reused across arbitrary fresh targets. The managed
catalog uses direct offline dictionary testing, which works with any captured
authorized target. A future SSID-specific precomputation cache can accelerate
repeat assessments of the same approved SSID, but it would contain the same
candidate search rather than a universal table.

Only use lists within the authorization and evidence retention terms of the
engagement. Review each upstream project's current terms before redistributing
its data.
