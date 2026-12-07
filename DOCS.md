# Aegis-Net-System — Engineering, Fixes & Documentation

## Authors & Credits
* **Primary Creator & Builder:** **Katlego Veronica Bosele** — led the architecture, hands-on coding, Linux/Python testing, debugging, and verification of `Aegis-Net-System`.
* **AI Collaborator:** **Gemini** — collaborated on module design, test scaffolding, debugging guidance, and documentation formatting.

---

## 1. System Overview
`Aegis-Net-System` (`Ariixyyn2004/Aegis-Net-System` on `main`) is a modular Linux Intrusion Detection and Prevention System (IDPS) written in pure Python without external runtime dependencies.

* **Safe-by-Default Guardrails:** Starts in dry-run mode (`dry_run=True`) unless `--enforce-live` is passed, protects allowlisted IPs (`127.0.0.1`, `::1` by default), expires blocks automatically after `--block-ttl` seconds (`expire_blocks()`), and cleans up live `nftables` rules on exit (`cleanup()`).
* **Modules:**
  * `src/ingestion/`: `PacketEvent`, `FlowAggregator`, and `FlowFeatures` (sliding short/long windows, TCP flag ratios, byte asymmetry, inter-arrival timing, and idle flow eviction).
  * `src/ml/`: `ThreatScorer`, `HybridThreatScorer`, and `LogisticFlowModel` (6-feature extraction, gradient-descent `fit()`, JSON `save()`/`load()`, and blended heuristic + ML scoring).
  * `src/mitigation/`: `FirewallEnforcer` (`nftables` table `inet aegis_net` / chain `input_guard`, allowlisting, block TTL expiration, `cleanup()`, and JSONL threat audit logging).
  * `src/control/`: `AegisController`, `PipelineCycleResult`, and `run_cli()` (`--live`, `-i`, `--interval`, `--max-packets`, `--audit-log`, `--enforce-live`, `--ml-model`, `--block-ttl`).
  * `tests/`: Verification suite covering ingestion, scoring, enforcement, controller cycles, CLI/audit logging, Update 1 (`test_update1.py`), and Update 2 (`test_update2.py`).

---

## 2. Languages & Technologies Used — and Why

| Language / Tool | Where Used | Why It Was Chosen |
| :--- | :--- | :--- |
| **Python 3** | Ingestion, ML scoring, firewall orchestration, CLI, tests | Clean object-oriented structure and standard-library modules (`socket`, `struct`, `json`, `argparse`, `time`, `collections`) with zero third-party dependency overhead. |
| **nftables (`nft`)** | Live host packet mitigation (`inet aegis_net`) | Modern Linux kernel packet filtering supporting unified IPv4/IPv6 (`inet`) tables, chains, and clean teardown. |
| **Bash / Shell** | CLI execution, test runner, Git & filesystem workflows | Direct control over `PYTHONPATH=.`, root/privilege checks (`sudo`), and repeatable command-line verification. |
| **JSON / JSONL** | Saved `LogisticFlowModel` weights and threat audit logs | Portable, readable structured formats that avoid unsafe binary deserialization such as `pickle`. |

---

## 3. What I Learned Building This Project
* **Flow Context Beats Single-Packet Inspection:** Sliding short/long windows, SYN/ACK/RST ratios, and inter-arrival times expose bursty or anomalous behavior far better than isolated packets.
* **Hybrid Scoring Balances Transparency and Adaptation:** Heuristic rules give clear, predictable thresholds, while a compact logistic regression model (`LogisticFlowModel`) adds learned probability scoring without heavy frameworks.
* **Defensive Automation Requires Strict Guardrails:** Live firewall changes need dry-run defaults, allowlists, block TTLs so blocks auto-expire, and guaranteed cleanup when exiting.
* **Root-Cause Debugging Prevents False Conclusions:** Fixing test setup bugs (like changing source ports per packet or missing model files) and threshold edge cases taught me to verify assumptions before changing production logic.

---

## 4. All Problems Found & How We Fixed Them

### Problem 1: `TypeError: FlowFeatures.__init__() got an unexpected keyword argument` in Update 1 Tests
* **What Happened:** Constructing `FlowFeatures` directly in a test helper with extra keyword arguments (`short_window_sec`, `long_window_sec`, `short_byte_count`) failed with `TypeError`.
* **How We Fixed It:** Built `FlowFeatures` through the real `FlowAggregator.ingest(PacketEvent(...))` pipeline instead of manually instantiating internal feature dataclasses with mismatched arguments.

### Problem 2: Burst Attack Test Flow Split Across Changing Source Ports & Borderline Score (`0.3928` vs `0.4`)
* **What Happened:** An attack simulation test incremented `src_port=50000 + i` on every packet, turning one burst into many separate 1-packet flows; additionally, a blended score of `0.3928` sat just under the `0.4` alert threshold.
* **How We Fixed It:** Kept `src_port` constant for the attack flow in the test, used an appropriate short window (`short_window_sec=1.0`) to capture high packet rate accurately, and ensured high-confidence anomaly scores meet the expected verdict thresholds cleanly.

### Problem 3: Tracked `__pycache__/*.pyc` and Unignored `logs/` / `models/` in `git status`
* **What Happened:** `git status` reported a modified compiled cache file (`src/ml/__pycache__/__init__.cpython-313.pyc`) and runtime directories (`logs/`, `models/`).
* **How We Fixed It:** Removed cached `.pyc` files from Git tracking with `git rm --cached`, added `logs/`, `models/`, and `__pycache__/` rules to `.gitignore`, and committed/pushed the clean repository state.

### Problem 4: Open `heredoc>` Prompt When Writing `DOCS.md`
* **What Happened:** A `cat << 'EOF' > DOCS.md` command stayed open at the `heredoc>` prompt when not cleanly terminated before later input.
* **How We Fixed It:** Cancelled the open prompt with `Ctrl+C` and wrote `DOCS.md` using a self-contained heredoc ending with its own `EOF` line.

### Problem 5: `FileNotFoundError: [Errno 2] No such file or directory: 'path/to/model.json'` When Running `--ml-model`
* **What Happened:** Passing the placeholder path `path/to/model.json` to `main.py --ml-model ...` caused `LogisticFlowModel.load()` to raise `FileNotFoundError` because no file existed at that path.
* **How We Fixed It:** Generated a real saved model JSON file (`models/aegis_model.json`) using `LogisticFlowModel.default_model().save('models/aegis_model.json')` (or ran without `--ml-model` to use the built-in default model) and updated `DOCS.md` to use a real file path.

### Problem 6: CLI Missing Live Enforcement, Model Path, Block TTL & Lifecycle Cleanup Prior to Update 2
* **What Happened:** `src/control/cli.py` initially ran only with dry-run defaults, `ThreatScorer` heuristics alone, no `--enforce-live`, `--ml-model`, or `--block-ttl` flags, no per-packet block TTL expiry check, and no `finally` cleanup on exit.
* **How We Fixed It:** Added `--enforce-live`, `--ml-model`, and `--block-ttl` to `run_cli()`, wired `HybridThreatScorer` with `LogisticFlowModel` (`load()` or `default_model()`), called `enforcer.expire_blocks(now=pkt.timestamp)` during packet processing, added `enforcer.cleanup()` in a `finally` block when `--enforce-live` is active, and added `tests/test_update2.py`.

---

## 5. Running & Verifying Aegis-Net-System

### Run All Tests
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

t5.test_parse_ipv4_icmp_and_ipv6_tcp()
t5.test_render_dashboard_empty_state()
t6.test_allowlist_and_block_ttl_expiry()

print("ALL AEGIS-NET-SYSTEM TESTS PASSED")
