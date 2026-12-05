# Aegis-Net-System — Build & Troubleshooting Documentation

## 1. Current System State (Post-Update 1)
`Aegis-Net-System` (`Ariixyyn2004/Aegis-Net-System` on `main`) is a modular Linux IDPS built in pure Python with zero third-party dependencies.

* **Ingestion (`src/ingestion/`):** `PacketEvent`, `FlowAggregator`, and `FlowFeatures` track per-5-tuple sliding-window metrics (`short_pkt_rate`, `long_pkt_count`, `syn_ratio`, `ack_ratio`, `rst_ratio`, `byte_asymmetry`, and inter-arrival timings) with idle flow eviction.
* **ML & Heuristic Scoring (`src/ml/`):** `ThreatScorer` evaluates rule/rate thresholds (`"allow"`, `"alert"`, `"block"`), while `HybridThreatScorer` and `LogisticFlowModel` extract a 6-feature numeric vector (`extract_feature_vector`), train via gradient descent (`fit()`), save/load JSON weights (`save()` / `load()`), and blend ML probability with heuristic scores.
* **Mitigation (`src/mitigation/`):** `FirewallEnforcer` supports `dry_run=True` preview mode and `dry_run=False` live `nftables` enforcement under table `inet aegis_net` / chain `input_guard`, with allowlist protection (`127.0.0.1`, `::1` by default), `block_ttl_sec` automatic expiration (`expire_blocks()`), `cleanup()`, and JSONL threat audit logging.
* **Control & Tests (`src/control/`, `tests/`):** `AegisController` orchestrates packet processing cycles; `tests/` covers ingestion, scoring, mitigation, controller, CLI/audit logging, and Update 1 (`test_update1.py`).

---

## 2. Errors Encountered & Fixes Applied

| Error / Symptom | Root Cause | How It Was Fixed |
| :--- | :--- | :--- |
| Terminal stuck at `heredoc>` prompt | `cat << 'EOF' > DOCS.md` did not reach a clean closing `EOF` line before subsequent input. | Pressed `Ctrl+C` to cancel the open heredoc and ran a clean `cat << 'EOF' > DOCS.md` block terminated by its own `EOF` line. |
| `git status` showed tracked `.pyc` and untracked `logs/` | A cached `.pyc` file was previously tracked, and `.gitignore` matched `*.log` rather than the `logs/` directory. | Ran `git rm --cached` on the tracked `.pyc`, appended `logs/` to `.gitignore`, and committed/pushed. |
| `TypeError: FlowFeatures.__init__() got an unexpected keyword argument` | `_make_features` in `tests/test_update1.py` passed non-existent keyword arguments (`short_window_sec`, `long_window_sec`, `short_byte_count`) directly to `FlowFeatures`. | Replaced manual `FlowFeatures(...)` construction in `_make_flow_features` with real `FlowAggregator.ingest(PacketEvent(...))` calls. |
| `AssertionError: assert attack_assessment.verdict in ("alert", "block")` (`verdict='allow'`, `score=0.3928`) | Incremented `src_port=50000 + i` on every packet (splitting 30 packets into 30 separate 1-packet flows), and `0.6 * 0.0 + 0.4 * 0.9821 = 0.3928` sat just below the `0.4` alert threshold. | Kept `src_port` constant across the burst flow in the test, used `short_window_sec=1.0` to produce a true high packet rate, and ensured `HybridThreatScorer` raises high-confidence ML anomalies (`ml_prob >= 0.85`) to at least `alert_threshold`. |
