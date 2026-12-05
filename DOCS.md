# Aegis-Net-System — Build Documentation

## 1. System Overview
`Aegis-Net-System` is a modular Linux Intrusion Detection and Prevention System (IDPS) prototype built on Kali Linux. It ingests packet streams, aggregates per-flow sliding-window features, scores threat risk, enforces dry-run firewall policies with optional JSONL audit logging, and renders a live ANSI terminal dashboard.

* **Repository:** `Ariixyyn2004/Aegis-Net-System` (`main` branch)
* **Entrypoint:** `main.py` (`run_cli()` in `src/control/cli.py`)
* **Default Safety Mode:** `dry_run=True` (previews firewall commands without modifying live kernel firewall rules)

---

## 2. Repository Structure & Modules

| Path | Role | Key Classes / Functions |
| :--- | :--- | :--- |
| `src/ingestion/` | Packet representation and sliding-window flow feature aggregation | `PacketEvent`, `FlowAggregator`, `FlowFeatures` |
| `src/ml/` | Heuristic threat scoring over flow features | `ThreatScorer`, `ThreatAssessment` |
| `src/mitigation/` | Dry-run firewall policy enforcement, block tracking, and JSONL audit logging | `FirewallEnforcer`, `EnforcementAction` |
| `src/control/` | Pipeline orchestration, live/simulated packet streams, and terminal dashboard | `AegisController`, `PipelineCycleResult`, `run_cli`, `render_dashboard` |
| `main.py` | Root CLI runner | `run_cli` |
| `tests/` | Unit tests for ingestion, scoring, mitigation, controller, CLI, and audit logging | `test_flow_aggregator.py`, `test_threat_scorer.py`, `test_firewall_enforcer.py`, `test_controller.py`, `test_cli_and_audit.py` |
| `.gitignore` | Ignores `__pycache__/`, bytecode, virtualenvs, and `*.log` files | — |

---

## 3. Pipeline Data Flow
Each packet moves through four stages in `AegisController.process_packet(pkt)`:

1. **Idle Eviction & Flow Aggregation (`src/ingestion/`):**
   * Evicts inactive flows past `idle_timeout_sec` relative to `pkt.timestamp`.
   * Updates short-window (`short_window_sec`) and long-window (`long_window_sec`) stats for the flow's 5-tuple (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`).
   * Produces `FlowFeatures` (packet rates, SYN/RST/ACK ratios, byte asymmetry, inter-arrival timing, and packet counts).
2. **Heuristic Threat Scoring (`src/ml/`):**
   * Evaluates `FlowFeatures` against thresholds (`high_short_rate`, `high_syn_ratio`, `high_rst_ratio`, `alert_threshold`, `block_threshold`).
   * Produces a `ThreatAssessment` with a `score` (`0.0`–`1.0`), `verdict` (`"allow"`, `"alert"`, or `"block"`), and human-readable `reasons`.
3. **Policy Enforcement & Audit Logging (`src/mitigation/`):**
   * Maps the verdict to an `EnforcementAction` (`"allow"`, `"alert"`, or `"block"`), generating a command preview (such as an `nft` drop preview in dry-run mode) and updating active blocked flows/history.
   * When `log_path` is provided, appends JSONL records (by default logging threats—`alert` and `block`—rather than `allow`).
4. **Orchestration & Dashboard Output (`src/control/`):**
   * `AegisController` returns `PipelineCycleResult(features, assessment, action, evicted_flows)`.
   * `src/control/cli.py` feeds `simulated_stream` or `live_interface_stream` into `AegisController` and refreshes the ANSI terminal dashboard.

---

## 4. CLI Usage & Modes

### Simulated Live Dashboard (No Root Required)
```bash
PYTHONPATH=. python3 main.py
