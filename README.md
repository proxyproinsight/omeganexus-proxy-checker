# OmegaNexus Proxy Checker

Grade a list of proxies locally: alive/dead, latency, anonymity
(elite / anonymous / transparent), HTTPS tunnel support, TLS certificate
verification (catches interception), and exit IP.

Self-contained: one Python 3 script, standard library only. No API keys,
no accounts, no creator-run service. The script connects to each proxy
directly and, through it, to two well-known public test endpoints —
`httpbin.org/headers` (anonymity) and `api.ipify.org` (exit IP over a
TLS-verified tunnel). Optional `--geo` adds exit-IP country/ASN from the
free ip-api.com endpoint.

## Usage

```bash
python3 scripts/check_proxies.py 203.0.113.10:8080 socks5://198.51.100.23:1080
python3 scripts/check_proxies.py --file proxies.txt --json
python3 scripts/check_proxies.py --file proxies.txt --geo --timeout 6 --workers 40
```

Input: `ip:port` or `scheme://ip:port` (`http`, `https`, `socks5`;
bare `ip:port` = HTTP proxy). `user:pass@` credentials supported.
Private/loopback/reserved addresses are refused.

Output: a table with an A–F grade and reasons per proxy, or JSON with
`--json`.

## Honest warnings

- Elite anonymity does not mean safe. Never route logins, passwords or
  banking through an untrusted proxy. A proxy that fails TLS verification
  may be intercepting encrypted traffic — do not use it.
- Free proxies churn; a grade is a snapshot. Re-check before relying on one.
- This checks proxies you bring; it does not supply proxies or do
  reputation/fraud scoring.
