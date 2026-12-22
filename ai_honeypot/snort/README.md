# Snort — signature-based detection arm

Signature rules (`rules.rules`) written for each honeypot attack class,
for the **signature-vs-ML comparison** in the report (same technique as the
Login-Bruteforce PCAP assignment, applied to our own traffic).

## Run on Kali

```bash
# against a pcap (e.g. one of our reference captures):
snort -r ../data/pcaps/brute_force_ssh.pcap -c rules.rules -A alert

# live, while attacking the honeypot:
snort -i eth0 -c rules.rules -A alert -l /var/log/snort
```

Set `HONEYPOT_IP` in `snort.conf` (or pass `-S HONEYPOT_IP=<ip>`).

## Rule → class map

| sid | Detects | ML class |
|---|---|---|
| 1000001 | SSH auth-failure burst | `brute_force_ssh` |
| 1000002 | FTP 530 failures | `brute_force_ftp` |
| 1000003 | POST /login flood | `brute_force_http` |
| 1000004/5 | juicy-path / wp-* scans | `web_recon` |
| 1000006 | Slowloris partial headers | `dos_attempt` |
| 1000007/8 | wget/curl payload fetch | `malware_delivery` |

## Report angle

Signatures need a known pattern per attack — they miss low-and-slow variants
and novel tooling. The ML classifier scores *behavior* (credential volume,
command diversity, keystroke rhythm, request rates) and generalizes — the
report compares detection rates on identical traffic.
