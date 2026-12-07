# Aegis-Net-System

**Aegis-Net-System** is a modular, zero-dependency Linux Intrusion Detection and Prevention System (IDPS) written in Python. It captures live or simulated network packets, tracks stateful 5-tuple flow telemetry across sliding time windows, scores anomalies with a hybrid heuristic + logistic regression engine, and enforces automated host mitigation via Linux `nftables` with strict safety guardrails.

---

## Architecture & Pipeline

```text
[Raw Frames / Simulated Stream]
              |
              v
   1. Ingestion & Flow Telemetry  -->  src/ingestion/flow_aggregator.py
      (5-tuple sliding windows,         - Short & long window packet rates
       SYN/ACK/RST flag ratios,         - Byte asymmetry & inter-arrival times
       idle flow eviction)              - Automatic idle flow pruning
              |
              v
   2. Hybrid Threat Scoring       -->  src/ml/
      (Rule-based guardrails +          - Deterministic threshold heuristics
       LogisticFlowModel)               - 6-feature logistic regression model
                                        - JSON weight persistence (save/load)
              |
              v
   3. Safe Firewall Mitigation    -->  src/mitigation/firewall_enforcer.py
      (nftables inet aegis_net)         - Dry-run default (requires --enforce-live)
                                        - Loopback/trusted IP allowlist
                                        - Automatic block TTL expiration
                                        - Clean table teardown on exit
                                        - JSONL threat audit logging
              |
              v
   4. Control Loop & ANSI UI      -->  src/control/
      (CLI, JSON config, live HUD)      - Live metrics: packets, alerts, blocks,
                                          active blocks, evicted flows, top offender
Aegis-Net-System/
|-- main.py                         # CLI entrypoint
|-- config/
|   `-- aegis_config.json           # Tunable windows, thresholds, ML weight, TTL & allowlist
|-- scripts/
|   `-- train_model.py              # Trains and exports LogisticFlowModel JSON weights
|-- src/
|   |-- ingestion/                  # PacketEvent, FlowAggregator, FlowFeatures
|   |-- ml/                         # ThreatScorer, LogisticFlowModel, HybridThreatScorer
|   |-- mitigation/                 # FirewallEnforcer (nftables + JSONL audit logger)
|   `-- control/                    # AegisConfig, AegisController, CLI & ANSI dashboard
|-- tests/                          # Unit & end-to-end integration test suites
`-- DOCS.md                         # Detailed engineering log, problems fixed & lessons learned
PYTHONPATH=. python3 scripts/train_model.py --output models/aegis_model.json
PYTHONPATH=. python3 main.py \
  --config config/aegis_config.json \
  --ml-model models/aegis_model.json \
  --interval 0.1 \
  --max-packets 30 \
  --audit-log logs/aegis_audit.jsonl
ip -br a
sudo PYTHONPATH=. python3 main.py --live -i wlan0 --enforce-live --block-ttl 60.0 --audit-log logs/aegis_audit.jsonl
PYTHONPATH=. python3 - << 'EOF'
import tempfile
from pathlib import Path

import tests.test_flow_aggregator as t1
import tests.test_threat_scorer as t2
import tests.test_firewall_enforcer as t3
import tests.test_controller as t4
import tests.test_cli_and_audit as t5
import tests.test_update1 as t6
import tests.test_update2 as t7
import tests.test_update3 as t8

t1.test_single_packet_and_syn_ratio()
t1.test_window_pruning_and_idle_eviction()
t1.test_bidirectional_asymmetry_and_iat()
t2.test_benign_flow_allowed()
t2.test_syn_flood_burst_flagged_or_blocked()
t3.test_dry_run_allow_and_block_lifecycle()
t4.test_controller_end_to_end_cycle()

with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    t5.test_audit_log_writes_only_threats_when_configured(tmp_path)
    t6.test_hybrid_scorer_fit_save_load_and_predict(tmp_path)
    t7.test_cli_ml_model_block_ttl_and_audit_log(tmp_path)
    t8.test_config_loading_and_cli_override(tmp_path)

t5.test_parse_ipv4_icmp_and_ipv6_tcp()
t5.test_render_dashboard_empty_state()
t6.test_allowlist_and_block_ttl_expiry()
t8.test_syn_burst_and_port_scan_detection()
t8.test_allowlist_protection_and_ttl_expiry_cycle()
t8.test_dashboard_renders_threat_and_offender_metrics()

print("ALL TESTS PASSED CLEANLY")
