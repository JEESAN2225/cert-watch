# cert-watch

TLS certificate check for **files, directories and live hosts**. It reads the certificate, tells you how many days are left, and catches name mismatches, untrusted chains and weak keys before your visitors do.

![Tests](https://github.com/JEESAN2225/cert-watch/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-16A34A)
![License](https://img.shields.io/badge/License-MIT-16A34A)

- **Read-only.** It reads files, or makes one TLS handshake per host. Nothing is sent after the handshake.
- **No dependencies.** Python standard library only (3.8+). It parses X.509 itself, so it does not need `openssl` installed.
- **Built for cron.** Text, JSON or HTML output, `--quiet`, `--ignore`, and an exit code that turns 1 at the warning window and 2 at the failure window.

## Install

```bash
pip install git+https://github.com/JEESAN2225/cert-watch.git
cert-watch --help
```

Or run it from a clone without installing:

```bash
git clone https://github.com/JEESAN2225/cert-watch.git && cd cert-watch
PYTHONPATH=src python3 -m certwatch --help
```

## Use

```bash
cert-watch example.com                       # live host, port 443
cert-watch mail.example.com:993 smtp.example.com:465
cert-watch /etc/letsencrypt/live             # every certificate there
cert-watch fullchain.pem --warn-days 30
cert-watch 203.0.113.10 --sni example.com    # IP address, name sent for SNI
```

A cron line that only speaks up when something needs attention:

```cron
0 7 * * *  cert-watch /etc/letsencrypt/live example.com --quiet || mail -s "certificate problem" you@example.com
```

## Example

Real output against the public test hosts at badssl.com:

```text
$ cert-watch expired.badssl.com wrong.host.badssl.com self-signed.badssl.com --quiet
cert-watch 1.0.0  expired.badssl.com, wrong.host.badssl.com, self-signed.badssl.com  2026-12-05 12:00:00

expired.badssl.com:443
  FAIL [CERT-001] expired.badssl.com:443 expired 4255 day(s) ago (2015-04-12)
       Browsers and clients refuse it. Names: *.badssl.com, badssl.com
       fix: Renew now. For Let's Encrypt: certbot renew --force-renewal, then reload the web server.
  FAIL [CERT-005] expired.badssl.com:443 is not trusted: certificate has expired
       A normal client would show a security error.
       fix: Serve the full chain (intermediate certificates included) from a public CA.
wrong.host.badssl.com:443
  FAIL [CERT-003] wrong.host.badssl.com:443 does not cover the name wrong.host.badssl.com
       It is issued for: *.badssl.com, badssl.com. Visitors get a name-mismatch error.
       fix: Issue a certificate that includes wrong.host.badssl.com.
self-signed.badssl.com:443
  WARN [CERT-004] self-signed.badssl.com:443 is self-signed
       Clients will not trust it unless they are set up to.
       fix: Use a certificate from a public CA (Let's Encrypt is free) for anything public.
  FAIL [CERT-005] self-signed.badssl.com:443 is not trusted: self-signed certificate
       A normal client would show a security error.
       fix: Serve the full chain (intermediate certificates included) from a public CA.

2 ok, 0 info, 1 warnings, 4 failures  (5.4s)
```

## Options

| Option | Meaning |
|---|---|
| `TARGET...` | a PEM file, a directory of PEM files, or `host[:port]`. Several allowed |
| `--warn-days N` | warn when a certificate expires within N days (default 21) |
| `--fail-days N` | fail when it expires within N days (default 7) |
| `--timeout SEC` | connect timeout for hosts (default 6) |
| `--sni NAME` | server name to send when the target is an IP address |
| Option | Meaning |
|---|---|
| `--json` | print the report as JSON |
| `--html FILE` | also write a standalone HTML report |
| `--quiet` | show only warnings and failures |
| `--ignore IDS` | hide findings by id, for example `--ignore SPF-004,DKIM-001` |
| `--color auto\|always\|never` | colour in text output |

### Exit code

| Code | Meaning |
|---|---|
| 0 | no warnings or failures |
| 1 | one or more warnings |
| 2 | one or more failures |
| 64 | bad command line |

## What it checks

Every finding has a stable id, shown in brackets, so you can `--ignore` it.

- **Expiry** (`CERT-001`, `CERT-002`): expired, expiring inside the fail or warn window, not valid yet (clock wrong).
- **Name** (`CERT-003`): the certificate does not cover the host name, with correct wildcard rules (`*.x.com` covers one label only).
- **Trust** (`CERT-004`, `CERT-005`): self-signed, or not accepted by this machine's trust store (untrusted root, missing intermediate, expired chain). The message is the real reason from the TLS library.
- **Strength** (`CERT-006`, `CERT-007`, `CERT-008`): RSA under 2048 bits, MD5 or SHA-1 signature, validity over 398 days.
- **Reading** (`CERT-009`, `CERT-010`, `CERT-011`): host unreachable or not TLS, unreadable file or empty directory, expired intermediate in a chain file.

For a directory such as `/etc/letsencrypt/live` it checks `fullchain.pem` once per site and skips the duplicate `cert.pem` and `chain.pem`.

## What it does not do

- It does not check revocation (OCSP or CRL).
- Trust is judged by the machine it runs on. A private CA that your servers trust will show as untrusted here unless it is in this machine's store.
- For hosts it checks the one certificate the server presents for that name. A server with several certificates (for example RSA and ECDSA) shows whichever it picks.
- It does not test TLS versions or ciphers. Use [website-guard](https://github.com/JEESAN2225/website-guard) for the TLS 1.0/1.1 check.

## Tested how

`python -m unittest discover -s tests` uses real certificates made with `openssl` (RSA 1024/2048/3072, ECDSA, SHA-1, wildcard and IP names) and checks every parsed field against what was asked for. Live checks run against a real TLS server started on `127.0.0.1`, covering untrusted, name-mismatch and closed ports. Expiry thresholds are tested by moving the clock. It was also run for real against the Let's Encrypt certificates on a server and against badssl.com, and the dates and names matched `openssl s_client`.

## Related tools

Same author, same output format and exit codes:
[dns-doctor](https://github.com/JEESAN2225/dns-doctor) (DNS health of a domain),
[mail-guard](https://github.com/JEESAN2225/mail-guard) (SPF, DKIM, DMARC, MTA-STS),
[website-guard](https://github.com/JEESAN2225/website-guard) (live website security audit),
[cpanel-guard](https://github.com/JEESAN2225/cpanel-guard) (one cPanel account),
[whm-guard](https://github.com/JEESAN2225/whm-guard) (cPanel/WHM server),
[proxmox-guard](https://github.com/JEESAN2225/proxmox-guard) (Proxmox VE node).

## License

MIT
