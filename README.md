# A E G I S N E T  S Y S T E M

**AegisNet System** is a modular, zero-dependency Linux Intrusion Detection and Prevention System (IDPS) built in Python. It captures live or simulated network packets, tracks stateful 5-tuple flow telemetry across sliding time windows, scores anomalies using a hybrid heuristic and logistic regression engine, and enforces automated host mitigation via Linux `nftables` with built-in safety guardrails.

---

## A R C H I T E C T U R E   A N D   P I P E L I N E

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

[200~W H A T   I T   D O E S
C O R E   F U N C T I O N A L I T Y

    Continuous Flow Monitoring: Observes incoming network traffic across short and long time windows to catch sudden spikes, SYN bursts, and scanning patterns that isolated single-packet checks miss.

    Hybrid Threat Classification: Evaluates traffic using transparent rule thresholds paired with a learned logistic regression score, producing clear verdicts (allow, alert, or block) and human-readable reasons.

    Automated & Safe Mitigation: Blocks high-risk sources when enabled, protects trusted/allowlisted addresses, automatically expires temporary blocks after a configured TTL, and writes structured threat records to an audit log.

    Real-Time Operator Visibility: Renders an ANSI terminal dashboard showing total packets processed, alerts, blocks, active blocks, evicted idle flows, and top offending sources.

T E C H N I C A L   F U N C T I O N A L I T Y

    Packet & Flow Telemetry (src/ingestion/): Parses IPv4 and IPv6 frames (TCP, UDP, ICMP, ICMPv6) from raw AF_PACKET sockets or deterministic traffic simulation, tracking per-flow packet counts, byte totals, flag ratios (SYN, ACK, RST), bidirectional byte asymmetry, inter-arrival times, and idle flow eviction.

    Hybrid Scoring Engine (src/ml/ + scripts/train_model.py): Combines ThreatScorer rules with LogisticFlowModel (6-feature extraction, gradient-descent training, and JSON weight serialization) inside HybridThreatScorer.

    Firewall & Audit Enforcement (src/mitigation/): Manages a dedicated nftables inet aegis_net table and input_guard chain, defaults to non-destructive dry_run=True, supports --enforce-live, enforces block TTL expiration via expire_blocks(), cleans up firewall state via cleanup(), and appends JSONL audit entries.

    Configuration & Control (src/control/): Loads JSON configuration via AegisConfig, applies CLI overrides, runs bounded or continuous packet loops via AegisController, and drives the live CLI dashboard.

S U P P O R T E D   P L A T F O R M S

    Operating Systems: Linux (designed and tested on Kali Linux and standard Linux environments with Python 3 and nftables support).

    Python Runtime: Python 3.x using the Python standard library (zero external third-party runtime dependencies required).

    Networking Modes: Simulated traffic mode on standard user permissions, and live raw-socket packet capture / nftables enforcement on Linux with root or CAP_NET_RAW / firewall privileges.

I N S T A L L A T I O N   A N D   S E T U P
1. Clone the Repository~
git clone [https://github.com/Ariixyyn2004/Aegis-Net-System.git](https://github.com/Ariixyyn2004/Aegis-Net-System.git)
cd Aegis-Net-System

2. Verify Environment & Train the ML Model
python3 --version
nft --version
ip -br a
PYTHONPATH=. python3 scripts/train_model.py --output models/aegis_model.json

P R O J E C T   S T R U C T U R E

Aegis-Net-System/
|-- main.py                         # CLI entrypoint
|-- config/
|   `-- aegis_config.json           # Default windows, thresholds, ML weight, TTL & allowlist
|-- scripts/
|   `-- train_model.py              # Trains and exports LogisticFlowModel JSON weights
|-- src/
|   |-- ingestion/                  # PacketEvent, FlowAggregator, FlowFeatures
|   |-- ml/                         # ThreatScorer, LogisticFlowModel, HybridThreatScorer
|   |-- mitigation/                 # FirewallEnforcer (nftables + JSONL audit logger)
|   `-- control/                    # AegisConfig, AegisController, CLI & ANSI dashboard
|-- tests/                          # Unit and integration test suites
`-- DOCS.md                         # Engineering notes, bug fixes, and lessons learned

K E Y   S E R V I C E S   E X P L A I N E D

    Flow Ingestion Service (FlowAggregator): Maintains sliding short and long time windows per 5-tuple flow, prunes expired window entries, calculates flag ratios and inter-arrival metrics, and evicts idle flows.

    Threat Scoring Service (ThreatScorer, LogisticFlowModel, HybridThreatScorer): Scores flow feature vectors using deterministic rules, logistic regression inference, or a configurable weighted blend of both.

    Firewall & Audit Service (FirewallEnforcer): Translates block verdicts into controlled mitigation actions, enforces allowlists and TTL timers, records JSONL threat logs, and tears down its nftables table on exit.

    Control & Dashboard Service (AegisController, AegisConfig, CLI): Coordinates packet ingestion, scoring, enforcement, configuration overrides, and live terminal status rendering.

G E T T I N G   S T A R T E D   G U I D E
1. Run a Safe Dry-Run Simulation with Audit Logging

PYTHONPATH=. python3 main.py \
  --config config/aegis_config.json \
  --ml-model models/aegis_model.json \
  --interval 0.1 \
  --max-packets 30 \
  --audit-log logs/aegis_audit.jsonl
2. Run Live Interface Monitoring & Enforcement

Replace wlan0 with your active interface name from ip -br a:
sudo PYTHONPATH=. python3 main.py --live -i wlan0 --enforce-live --block-ttl 60.0 --audit-log logs/aegis_audit.jsonl
3. Run the Verification Test Suite

PYTHONPATH=. python3 - << 'PYEOF'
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
PYEOF

[200~PYTHONPATH=. python3 - << 'PYEOF'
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
cd ~/Aegis-Net-System && grep -n "^## " README.md && git status && git add README.md && (git diff --cached --quiet || git commit -m "Update README.md with full sections and spacing") && git push && git status
A D M I N   F E A T U R E S

    JSON Configuration Profiles: Tune window lengths, rate thresholds, ML blending weight, block TTLs, and allowlists via config/aegis_config.json and --config.

    Command-Line Overrides: Adjust runtime behavior on the fly (--block-ttl, --interval, --max-packets, --ml-model, --audit-log, --enforce-live).

    Structured JSONL Audit Logs: Inspect timestamped threat events, scores, verdicts, and enforcement actions for post-incident review.

    Live Telemetry HUD: Monitor flow activity, block counts, idle flow evictions, and top offending source IPs in real time.

S E C U R I T Y   F E A T U R E S

    Dry-Run by Default: Prevents accidental host lockouts during testing and tuning unless --enforce-live is explicitly passed.

    Allowlist Protection: Exempts loopback and trusted addresses from automated blocking actions.

    Time-Bounded Blocks (TTL): Automatically expires blocks after a set duration so transient or misclassified traffic does not remain blocked indefinitely.

    Deterministic Teardown: Cleans up the dedicated nftables table on shutdown so firewall rules are not left behind when the process exits.

A U T H O R

Katlego Veronica Bosele — System design, implementation, testing, and Linux integration.
A C K N O W L E D G M E N T S

Built through iterative hands-on development, specification planning, Linux environment testing, and systematic debugging across packet telemetry, anomaly scoring, and host firewall integration.
S U P P O R T S

    Issues & Bug Reports: Open an issue in the Aegis-Net-System GitHub repository with reproduction steps, command flags, and relevant test or log output.

    Configuration & Usage: Refer to config/aegis_config.json, DOCS.md, and the CLI help (python3 main.py --help) for runtime options.

R O A D M A P

    Expand feature engineering and evaluate trained models against richer labeled network capture datasets.

    Add deeper protocol-specific inspection and richer operator reporting/export options.

    Continue hardening live Linux test coverage, documentation, and portfolio presentation.

At its core, the AegisNet motto is vigilance with restraint: watch network behavior continuously, detect anomalies early with clear signal and explainable scoring, and respond with disciplined, reversible defenses that protect the system without breaking legitimate access.
