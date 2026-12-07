# Aegis-Net-System — Complete Build, Verification & Engineering Guide

## Authors & Credits
* **Primary Creator & Builder:** **Katlego Veronica Bosele** — led the architecture, hands-on implementation, Linux/Python testing, debugging, and verification of `Aegis-Net-System`.
* **AI Collaborator:** **Gemini** — collaborated on module design, test scaffolding, debugging workflows, and technical documentation.

---

## 1. System Overview & Architecture
`Aegis-Net-System` (`Ariixyyn2004/Aegis-Net-System` on `main`) is a modular Linux Intrusion Detection and Prevention System (IDPS) written in pure Python with zero external runtime dependencies.

* **Safe-by-Default Guardrails:** Runs in dry-run preview mode (`dry_run=True`) unless `--enforce-live` is passed, protects allowlisted IPs (`127.0.0.1`, `::1` by default), expires blocks automatically after `--block-ttl` seconds (`expire_blocks()`), and cleans up live `nftables` rules on exit (`cleanup()`).
* **Core Modules & Scripts:**
  * `src/ingestion/`: `PacketEvent`, `FlowAggregator`, and `FlowFeatures` (5-tuple sliding short/long windows, TCP flag ratios, byte asymmetry, inter-arrival timing, and idle flow eviction).
  * `src/ml/`: `ThreatScorer`, `HybridThreatScorer`, and `LogisticFlowModel` (6-feature extraction, gradient-descent `fit()`, JSON `save()`/`load()`, and blended heuristic + ML scoring).
  * `src/mitigation/`: `FirewallEnforcer` (`nftables` table `inet aegis_net` / chain `input_guard`, allowlisting, block TTL expiry, `cleanup()`, and JSONL threat audit logging).
  * `src/control/`: `AegisConfig`, `AegisController`, `PipelineCycleResult`, and `run_cli()` (`--config`, `--live`, `-i`, `--interval`, `--max-packets`, `--audit-log`, `--enforce-live`, `--ml-model`, `--block-ttl`).
  * `scripts/train_model.py`: Trains `LogisticFlowModel` on labeled benign and bursty SYN/port-probe flow samples and exports weights to `models/aegis_model.json`.
  * `tests/`: Verification suite covering ingestion, scoring, enforcement, controller cycles, CLI/audit logging, Update 1, Update 2, and Update 3 (`test_update3.py`).

### Architecture Diagram (`draw.io`) & Spec (`aegisnet_spec.tex`) Alignment
Keep your six `draw.io` architecture diagrams and `aegisnet_spec.tex` aligned with the current pipeline:
1. **Config & CLI Entry (`main.py` / `src/control/cli.py` / `src/control/config.py`)** feeds `AegisConfig` into `FlowAggregator`, `HybridThreatScorer`, and `FirewallEnforcer`.
2. **Ingestion (`FlowAggregator`)** outputs `FlowFeatures` and `evicted_flows`.
3. **Hybrid Scoring (`HybridThreatScorer`)** blends `ThreatScorer` heuristics with `LogisticFlowModel` probability into `ThreatAssessment`.
4. **Mitigation (`FirewallEnforcer`)** runs `expire_blocks(now=pkt.timestamp)` per cycle, enforces allowlists + block TTLs against `inet aegis_net` (`input_guard`), writes JSONL threat logs, and runs `cleanup()` on `--enforce-live` exit.

---

## 2. Languages & Technologies Used — and Why

| Language / Tool | Where Used | Why It Was Chosen |
| :--- | :--- | :--- |
| **Python 3** | Pipeline, model trainer, CLI, tests | Fast iteration, clean OOP structure, and standard-library modules (`socket`, `struct`, `json`, `argparse`, `time`, `collections`) with zero third-party runtime dependencies. |
| **nftables (`nft`)** | Live host packet mitigation (`inet aegis_net`) | Modern Linux kernel packet filtering supporting unified IPv4/IPv6 (`inet`) tables, chains, and clean teardown. |
| **Bash / Shell** | CLI execution, test runner, Git workflows | Direct control over `PYTHONPATH=.`, root/privilege checks (`sudo`), and repeatable command-line verification. |
| **JSON / JSONL** | Config files, saved ML models, audit logs | Human-readable, portable structured formats that avoid unsafe binary deserialization such as `pickle`. |

---

## 3. What I Learned Building This Project
* **Stateful Flow Telemetry Beats Single-Packet Inspection:** Sliding windows, SYN/ACK/RST ratios, and inter-arrival times expose bursty and anomalous behavior far better than single packets.
* **Hybrid Scoring Balances Transparency and Adaptation:** Heuristic rules provide clear guardrails, while a compact logistic regression model adds learned probability scoring without heavy ML dependencies.
* **Defensive Automation Needs Guardrails:** Live firewall changes need dry-run defaults, allowlists, block TTLs so blocks auto-expire, and guaranteed cleanup on exit.
* **Root-Cause Debugging Prevents False Conclusions:** Fixing test setup bugs (changing source ports per packet, missing model files) and threshold edges reinforced deterministic testing and clear logs.

---

## 4. All Problems Found & How We Fixed Them

| Issue Encountered | Root Cause | Resolution |
| :--- | :--- | :--- |
| `TypeError: FlowFeatures.__init__() got an unexpected keyword argument` | Test helper passed non-existent keyword arguments directly to `FlowFeatures`. | Built `FlowFeatures` through `FlowAggregator.ingest(PacketEvent(...))`. |
| Burst attack test flow split across changing source ports & borderline score (`0.3928` vs `0.4`) | Test incremented `src_port=50000 + i` per packet and a blended score of `0.3928` sat just below `0.4`. | Kept `src_port` constant for burst flows in tests and ensured anomaly scores/thresholds match cleanly. |
| Tracked `__pycache__/*.pyc` and unignored `logs/` / `models/` in `git status` | `.pyc` was previously tracked in Git, and runtime folders were not ignored. | Removed cached `.pyc` files with `git rm --cached` and added `logs/`, `models/`, and `__pycache__/` to `.gitignore`. |
| Open `heredoc>` prompt when writing `DOCS.md` | A heredoc lacked a standalone `EOF` terminator before subsequent input. | Cancelled with `Ctrl+C` and wrote `DOCS.md` with a clean closing `EOF` line. |
| `FileNotFoundError: [Errno 2] No such file or directory: 'path/to/model.json'` | Passed a non-existent placeholder path to `--ml-model`. | Created `scripts/train_model.py` to generate real saved model JSON files (`models/aegis_model.json`) or ran without `--ml-model`. |
| `zsh: no such file or directory: your_interface` | Left `<your_interface>` placeholder in the command where `zsh` treated `<...>` as redirection. | Checked the real interface name with `ip -br a` and passed the actual interface name to `-i`. |

---

## 5. Running & Stress-Testing Aegis-Net-System

### Run All Tests (Including Update 3 Stress & TTL Tests)
```bash
cd ~/Aegis-Net-System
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

print("ALL AEGIS-NET-SYSTEM TESTS (INCLUDING UPDATE 3) PASSED")
