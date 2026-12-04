# SIEM: Wazuh (D-022)

Wazuh 4.14.10 **manager only** (no indexer/dashboard, so no `vm.max_map_count` change). The manager has no network at all; it
reads the platform's JSON logs from read-only volume mounts and writes alerts to `/var/ossec/logs/alerts/alerts.json`.

| File | Purpose |
|---|---|
| `wazuh/ossec.conf` | Vendor default with indexer/vulnerability detection off, FIM on `/var/claims-fim`, 3 live log sources and 1 synthetic (Suricata) |
| `wazuh/local_rules.xml` | 23 custom rules (IDs 100100-100142): Claims API, AI proxy, WAF, ransomware (FIM), Shadow AI (Suricata) |
| `attack_traffic.py` | Live attacks with real tokens through WAF → gateway (BOLA enumeration, SQLi burst, jailbreaks) |
| `simulate.py` | Harmless ransomware simulator (sandbox folder only) and **synthetic** Suricata events for Shadow AI |

```bash
docker compose --profile siem up -d wazuh-manager
docker compose --profile test run --rm -v ./siem:/siem:ro api-tests python /siem/attack_traffic.py
python3 siem/simulate.py ransomware && python3 siem/simulate.py shadow-ai
docker compose exec wazuh-manager tail -n 20 /var/ossec/logs/alerts/alerts.json
docker compose exec -T wazuh-manager /var/ossec/bin/wazuh-logtest < evidence/day3-siem/logtest-input.jsonl
```

Suricata is a **documented design**: no sensor is deployed; every synthetic event carries `"lab_note": "SYNTHETIC"`.
Evidence: `evidence/day3-siem/`. Limitations: F-037.
