# VPS Wild Arm — deployment & collection runbook

Goal: expose the honeypot to the **real internet** for ~48h, collect genuine
attacker sessions, then compare lab-trained classifier performance on wild
data (`ml.train` already does the wild-vs-lab eval).

## Safety checklist (do ALL of these)

- [ ] **Low-interaction only** — SSH/FTP/HTTP fake services, no real shell,
      no real filesystem. The canned shell never executes commands.
- [ ] **Restricted outbound** — firewall egress to ports 80/443 only (or
      none). The honeypot never needs to initiate connections.
- [ ] **No real secrets** — fake banners, fake creds, quarantine is inert
      (files saved, never executed, never served back).
- [ ] **Defined teardown** — destroy the VPS after collection; export logs first.
- [ ] **Rate sanity** — the response engine tar-pits flagged IPs; keep
      `tarpit` enabled so we don't amplify anything.

## Deploy (Ubuntu VPS)

```bash
# 1. copy the project
scp -r ai_honeypot user@VPS_IP:~/
ssh user@VPS_IP

# 2. on the VPS
cd ~/ai_honeypot
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3. config for public exposure — edit config.yaml:
#    host: "0.0.0.0"          (already)
#    ports: ssh 22, ftp 21, http 80   (real ports — needs sudo or high ports)
#    llm.enabled: false       (REQUIRED — no Ollama on the VPS)

# 4. open only the honeypot ports
sudo ufw allow 22,21,80/tcp
sudo ufw enable

# 5. run detached so SSH logout doesn't kill it
nohup python run_demo.py up > honeypot.log 2>&1 &
```

## Collect (~48h)

```bash
# sessions accumulate in data/logs/sessions.jsonl — tail anytime:
tail -f data/logs/sessions.jsonl

# when done: pull everything back
scp -r user@VPS_IP:~/ai_honeypot/data ./wild_data
scp user@VPS_IP:~/ai_honeypot/data/logs/sessions.jsonl \
    ../ai_honeypot/data/wild/sessions.jsonl
```

## Evaluate (back on dev machine)

```bash
cd ai_honeypot
python -m ml.train --logs data/logs/sessions.jsonl \
                   --wild data/wild/sessions.jsonl
# → artifacts/metrics.json gets wild_eval: prediction distribution on REAL
#   attacker traffic + rule-agreement score
```

## Destroy

```bash
ssh user@VPS_IP 'pkill -f run_demo.py'
# then destroy the VPS instance in your provider's panel — verify it's gone
```
