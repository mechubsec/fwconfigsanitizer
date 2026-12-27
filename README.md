<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">fwconfigsanitizer</h1>

<p align="center">a mechub project — firewall config sanitizer, browser-based and 100% client-side</p>

A portable, browser-based tool that sanitizes firewall configurations by replacing sensitive and identifiable information with safe placeholders. Runs 100% client-side — no data leaves your machine.

> **Unofficial / community project.** Not affiliated with, endorsed by, or supported by Juniper Networks, Palo Alto Networks, Fortinet, Cisco, or Check Point. See [License and Provenance](#license-and-provenance) for the full notice and the trademark disclaimer.

![The sanitizer — paste or upload a config, toggle categories, one Sanitize action](docs/assets/app-sanitize.png)

![What gets sanitized — the category cards and the risk disclaimer](docs/assets/app-categories.png)

## How to redact IPs, passwords, and hostnames from a Junos or PAN-OS config offline

Download one HTML file, open it in a browser, paste the config and click
**Sanitize**. Nothing is uploaded: the page's own security policy blocks all
network connections, and a `.mapping.json` file lets you restore the original
values later.

1. Download `index.html` and open it in a browser. It needs no server, install or
   network access.
2. Accept the risk disclaimer, then paste or drop the config. The vendor is
   detected automatically; see [Supported Vendors](#supported-vendors).
3. Click **Sanitize**. Every category except interface names is on by default; the options are in
   [Usage](#usage).
4. Read the validation warnings, then download the sanitized config and the
   mapping file.
5. To get the original values back, use the **Restore** tab; see
   [Restoring a Config](#restoring-a-config).

What it replaces (full table: [What Gets Sanitized](#what-gets-sanitized)):

- IPv4 and IPv6 addresses, device and server hostnames, and domain names.
- Password hashes (including `$1$`, `$5$`, `$6$`), Junos `$9$` secrets, PAN-OS
  `phash` values and private-key XML, and FortiGate `ENC` values.
- Pre-shared and API keys, SNMP communities, certificates, usernames and
  descriptions.

Vendors: Juniper SRX (Junos), PAN-OS / Panorama, FortiGate, Cisco ASA / FTD, and
Check Point Gaia R80.x / R81.x.

Limits:

- **Keep the mapping file private.** It holds the original secrets; see
  [Mapping File](#mapping-file).
- Redaction is best effort and pattern-based. Review the sanitized output before
  sharing it; the validation warnings flag some misses but not all.
- The built-in `admin` username is kept, and interface names are only replaced if
  you enable that option.
- The no-network guarantee comes from the page's Content-Security-Policy
  (`default-src 'none'`, `connect-src 'none'`), which the browser enforces. See
  [CONTRIBUTING.md](CONTRIBUTING.md#the-invariant-this-tool-exists-to-guarantee).

**Or use Netconan.** [Netconan](https://github.com/intentionet/netconan) is a Python
command-line tool that reads files, directories or stdin, so it suits CI pipelines.
It anonymizes passwords, SNMP communities and IPs, and can reverse the IPs with the
same salt. Its docs do not list hostnames as a category; you supply sensitive words
yourself.

## Usage

1. Download `index.html`
2. Open it in any modern browser
3. Accept the risk disclaimer
4. Paste, upload, or drag-and-drop a firewall config
5. Toggle sanitization categories on/off as needed
6. Optionally set a **salt** for deterministic output and/or add **custom sensitive words**
7. Click **Sanitize**
8. Review the **validation warnings** for any potentially missed items
9. Use the **Diff** view to compare original vs sanitized side-by-side
10. Download the **sanitized config** (review before sharing) and the **mapping file** (to restore later)

For multiple files, use the **Batch** tab to sanitize several configs at once and download a zip.

## What Gets Sanitized

Each category can be individually enabled or disabled via checkboxes before sanitizing.

| Category | Replacement |
|----------|-------------|
| Public IPs | RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) |
| Private IPs | Prefix-preserving `10.x.x.x` addresses |
| IPv6 addresses | RFC 3849 documentation prefix (`2001:db8::`) |
| Zone names | `zone-0`, `zone-1`, ... |
| Object / group names | `obj-0`, `obj-1`, ... |
| Passwords & hashes | `REDACTED_HASH_N` |
| Pre-shared / API keys | `REDACTED_KEY_N` |
| Usernames | `user-0`, `user-1`, ... |
| SNMP communities | `REDACTED_COMMUNITY_N` |
| Certificates | `REDACTED_CERT_N` |
| BGP AS numbers | `REDACTED_BGP_N` |
| Server hostnames | `host-N.example.net` |
| Device hostname | `sanitized-fw` |
| Domain names (FQDNs) | `example-N.net` |
| Email addresses | `user-N@example.net` |
| URLs | Domain replaced with `example-N.net`, path preserved |
| Interface names (opt-in) | `intf-0`, `intf-1`, ... (structural names like port1, ge-0/0/0 preserved) |
| Descriptions & comments | `SANITIZED_DESC_N` |
| Custom words | `REDACTED_WORD_N` |

CIDR prefix lengths (e.g. `/24`, `/32`) are preserved alongside their replaced IP addresses.

## Features

- **Prefix-preserving IP anonymization** — IPs sharing a subnet stay in the same subnet after anonymization (e.g. two hosts on the same /24 remain on the same /24)
- **Deterministic salt** — provide an optional salt so the same config always produces the same output; enables processing HA pairs separately with compatible results
- **Custom sensitive word list** — add comma-separated org-specific terms (company name, city codes, project names) to redact globally
- **Batch mode** — sanitize multiple config files at once with the same salt and options; downloads a zip with all sanitized files and a combined mapping. Auto-generated salts are displayed in the stats bar for recording
- **Interface name sanitization** — opt-in category to replace topology-leaking interface names (WAN-MPLS-NYC) while preserving structural ones (port1, ge-0/0/0)
- **Drag-and-drop upload** — drop a config file directly onto the text area
- **URL sanitization** — HTTP/HTTPS/LDAP/FTP URLs have their domain replaced while preserving path and port
- **Selective sanitization** — toggle each category on/off via checkboxes
- **Save/load presets** — save your checkbox settings, salt, and custom words to localStorage for reuse
- **Diff view** — side-by-side comparison of original vs sanitized config with changed lines highlighted
- **Validation warnings** — post-sanitize scan flags potential missed items (IPs, emails, FQDNs, URLs, password hashes, IPv6)
- **Copy mapping as CSV** — export the mapping table in spreadsheet-friendly format
- **Config size indicator** — shows line/size count, warns if config appears incomplete
- **Light/dark mode** — follows your system until you use the toggle in the upper right, then remembers your choice
- **Mobile responsive** — works on tablets and phones
- **Restore** — upload a sanitized config + mapping file to reconstruct the original

## Supported Vendors

Vendor is auto-detected and only the relevant sanitization rules are applied, reducing false positives and improving performance. Unrecognized configs run all rules in best-effort mode.

- Cisco ASA / FTD
- Fortinet FortiGate (FortiOS)
- Palo Alto PAN-OS / Panorama
- Juniper SRX (Junos)
- Check Point Gaia (R80.x / R81.x) — dbedit (objects_5_0.C), Gaia clish, SmartConsole export

## Restoring a Config

1. Switch to the **Restore** tab
2. Upload the sanitized config and its `.mapping.json` file
3. Click **Restore Original Config**
4. Download the restored config

## Mapping File

The mapping file is a JSON document containing every replacement made during sanitization. Keep it secure — it contains the original sensitive values needed to reverse the sanitization. If a salt was used, it is recorded in the mapping file metadata.

## License and Provenance

### Community Project Notice

> **Unofficial / community project.** Not affiliated with, endorsed by, or supported by Juniper Networks, Palo Alto Networks, Fortinet, Cisco, or Check Point Software Technologies.

### Trademark Disclaimer

This repository is an independent, community-driven project. It is not affiliated with, endorsed by, sponsored by, or supported by Juniper Networks, Palo Alto Networks, Fortinet, Cisco, or Check Point Software Technologies. The terms "Juniper," "Junos," "SRX," "PAN-OS," "Palo Alto Networks," "FortiGate," "FortiOS," "Fortinet," "Cisco," and "Check Point" are trademarks of their respective owners and are used here only to describe what this software interoperates with. Please direct support and licensing questions about those products to the respective vendors.

### License

Licensed under [MIT](LICENSE).

The embedded [Geist](https://github.com/vercel/geist-font) fonts are licensed under the SIL Open Font License 1.1. The full notice is in the stylesheet at the top of `index.html`.

---

<p align="center">
  <img src="docs/assets/mechub-mark.svg" width="28" alt=""><br>
  <sub><code>a mechub project</code><br>
  <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub>
</p>
