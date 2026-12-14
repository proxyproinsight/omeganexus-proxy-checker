# Re-checking a proxy list on a schedule

A grade is a snapshot — free proxies churn within the hour. The checker
itself does not schedule anything, but it exits 0 on a completed run
(even when every proxy fails), so cron can run it safely and you can
diff the JSON between runs.

## Hourly re-check with cron

```cron
0 * * * * cd /path/to/omeganexus-proxy-checker && python3 check_proxies.py --file proxies.txt --json > "results-$(date +\%Y\%m\%d-\%H).json"
```

## What to look for in the diff

- A proxy that was alive and is now dead — normal churn, drop it.
- A proxy newly graded F for TLS interception — do not use it, even if
  it still answers.
- A changed `exit_ip` for the same entry — the address your traffic
  would appear from has moved; treat earlier grades as stale.

Keep credentials out of `proxies.txt` copies you share: entries may
contain `user:pass@`, and the JSON output echoes the proxy string.
