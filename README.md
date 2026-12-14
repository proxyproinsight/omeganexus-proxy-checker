# OmegaNexus Proxy Checker

**Grade a proxy list before you trust it — locally, in one command.**

```
python3 check_proxies.py --file proxies.txt
```

A free proxy list passes a liveness check and still fails an hour later: it refuses `CONNECT` to port 443, it rewrites the certificate, or it forwards your real IP in a header. This script checks those things, prints an A–F grade with the reason, and leaves the list on your machine.

One Python 3 file, standard library only. No API keys, no accounts, no service behind it, MIT.

## Quickstart

```
git clone https://github.com/proxyproinsight/omeganexus-proxy-checker.git
cd omeganexus-proxy-checker

# two proxies given directly
python3 check_proxies.py 203.0.113.10:8080 socks5://198.51.100.23:1080

# a file, one proxy per line, as JSON
python3 check_proxies.py --file proxies.txt --json

# slower targets, more workers, with country and ASN
python3 check_proxies.py --file proxies.txt --geo --timeout 6 --workers 40
```

Requires Python 3 and nothing else — no `pip install`, no virtualenv, no config file. Run it from the repository root, where `check_proxies.py` lives.

## What it checks

| Check | How | What a failure means |
|-------|-----|----------------------|
| TCP reachability | direct connect | Nothing is listening. Grade F. |
| Latency | time to establish TCP | Measured, and penalised above 800 ms and above 2 s. |
| Anonymity (HTTP/HTTPS) | `http://httpbin.org/headers` through the proxy | Which headers arrive: none leaked (elite), proxy visible but your IP hidden (anonymous), your real IP forwarded (transparent). |
| HTTPS tunnel | `CONNECT api.ipify.org:443` through the proxy | No tunnel means no TLS target at all. |
| TLS verification | full certificate check through the tunnel | A certificate that does not verify through the proxy means something is intercepting. Grade F, and the README says do not use it. |
| Exit IP | `https://api.ipify.org` through the tunnel | The address the target actually sees, which is not always the one advertised. |
| Country and ASN | optional `--geo` | Looked up directly on ip-api.com's free endpoint. Off by default, and a failure never fails the check. |
| SOCKS5 | SOCKS5 handshake, then TLS to ipify | Tunnel and TLS are checked; header-based anonymity does not apply and is reported as n/a. |

Input: `ip:port` or `scheme://ip:port` for `http`, `https` and `socks5`. Bare `ip:port` is treated as HTTP. `user:pass@` credentials work for all three. Private, loopback, link-local, multicast and reserved addresses are refused before any connection is made, and duplicate lines are dropped while order is kept. In `--file`, blank lines and lines starting with `#` are skipped, and only the first token of each line is read.

## Grades

Start at 100 and deduct; `F` is returned outright for a dead proxy, an unreachable port, or a certificate that fails verification.

| Outcome | Effect |
|---------|--------|
| TLS interception | F, no score |
| Dead or TCP failure | F, no score |
| No HTTPS tunnel | −35 |
| Transparent (forwards your real IP) | −35 |
| No exit IP confirmed | −15 |
| Slow, over 2000 ms connect | −15 |
| Anonymous but not elite | −10 |
| Anonymity not confirmed | −10 |
| Slow, over 800 ms connect | −5 |

Every row also prints its reasons, so a grade is never bare.

## Output

The table header is fixed:

```
PROXY                                  GRADE  ALIVE  MS      ANON         HTTPS  EXIT IP
```

One row per proxy follows, then its reasons indented underneath, then a geo line when `--geo` found something, and a closing line with the alive count and the churn warning. Real reason strings include `HTTPS tunnel works, TLS certificate verified`, `elite: no proxy headers leaked`, `transparent: forwards your real IP — no anonymity` and `no working HTTPS tunnel (CONNECT/SOCKS to :443 failed)`.

`--json` prints an object with `checked_at`, `your_ip` and `results`. Each result carries `proxy`, `scheme`, `alive`, `latency_ms`, `anonymity`, `https_tunnel`, `tls_verified`, `tls_interception`, `exit_ip`, `geo`, `error`, `grade` and `reasons`, plus `leak_headers` when the anonymity check ran.


## Need a fresh list?

This checker grades proxies you already have; it does not supply them, and it needs no account or key. If you need a fresh list to grade, [OmegaNexus Fresh Proxy Feed](https://rapidapi.com/proxyproinsight/api/omeganexus-fresh-proxy-feed) on RapidAPI is the companion feed: the BASIC plan is free, PRO is $12 and ULTRA is $29. Get a list there, then grade it here before you trust it — a feed is a source, not a guarantee.

## Options

| Flag | Default | Meaning |
|------|---------|---------|
| `proxies` (positional) | — | One or more proxies. |
| `--file` | — | File with one proxy per line. |
| `--json` | off | JSON instead of a table. |
| `--timeout` | 8.0 | Per-check timeout, seconds. |
| `--workers` | 20 | Concurrent checks. |
| `--geo` | off | Country and ASN from ip-api.com. |
| `--no-my-ip` | off | Skip learning your own public IP; transparent-proxy detection gets weaker. |

Exit status is 0 on a completed run, including when every proxy fails, so a cron job does not treat a bad list as a crash. Bad arguments exit 2.

## What leaves your machine

- Your proxy list is never uploaded anywhere.
- Each proxy is connected to directly, and through it to `httpbin.org` (plain HTTP, for headers) and `api.ipify.org` (HTTPS, for the exit IP).
- One direct call to `api.ipify.org` learns your own public IP, so transparent proxies can be spotted. `--no-my-ip` removes it.
- `--geo` sends each exit IP to ip-api.com, directly, not through the proxy.
- Nothing else, and no telemetry.

Note one real limitation: the header check runs over plain HTTP, so a proxy could behave differently for TLS traffic. The tunnel and certificate checks do run over TLS, which is why they are graded separately.

## What it does not do

- No exit-IP stability check across time. A grade is a snapshot; free proxies churn within the hour.
- No scheduled re-checks or alerts. `docs/watch.md` has a cron recipe.
- No SOCKS4, no hosted UI, no API service.
- No reputation, fraud or blocklist scoring, and no proxy supply. It checks what you bring.
- Nothing here is benchmarked against other tools. No accuracy claim is made.

## Compared with hosted checkers

| Tool | Runs | Cost | Limit | Trade-off |
|------|------|------|-------|-----------|
| ProxyScrape checker | in browser | free | up to 5,000 per run | sells proxy pools, so the checker qualifies leads |
| proxycheck.io | their API | paid, tiered by daily queries | plan quotas | full API and custom rules; your list leaves your machine |
| ProxyCheck.app | their site | free tier, API on request | account for schedules | scheduled re-checks and alerts |
| This | your machine | free, MIT | your machine's limit | CLI only, no alerts, no UI |

The difference is not accuracy. It is that this runs locally, takes any list size, emits JSON you can diff, and sells no proxies.

## Troubleshooting

- **Everything grades F at once.** Your network probably blocks `httpbin.org` or `api.ipify.org`. Test one known-good proxy first.
- **A proxy you trust is refused.** It is in a private, loopback or reserved range; the script refuses those deliberately.
- **Slow and unreliable results.** Raise `--timeout`, lower `--workers`, or both; a home connection saturates before a VPS does.
- **A proxy is elite but dead an hour later.** That is the normal lifecycle of a free list, not a bug.

## Contributing

Issues are most useful when they include the proxy type, the exact command, and the row or JSON object for the proxy that graded wrongly, with credentials removed. There is an issue template for this. Pull requests that add a check should say what the check detects and what it does not.

## License

MIT. See LICENSE.
