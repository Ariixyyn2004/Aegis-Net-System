# Aegis-Net-System

Aegis-Net-System is a modular, zero-dependency Linux Intrusion Detection and Prevention System built in Python. It captures live or simulated network packets, tracks stateful 5-tuple flow telemetry across sliding time windows, scores anomalies using a hybrid heuristic and logistic regression engine, and enforces automated host mitigation via Linux `nftables` with built-in safety guardrails.

---

## Architecture and Pipeline

```text
+-------------------------------------------------------------------------+
|                       [Raw Frames / Simulated Stream]                 |
+-------------------------------------------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| 1. Ingestion & Flow Telemetry  -->  src/ingestion/flow_aggregator.py    |
|    - 5-tuple sliding windows (short & long window packet/byte rates)    |
|    - SYN/ACK/RST flag ratios, byte asymmetry & inter-arrival times      |
|    - Automatic sliding window pruning & idle flow eviction              |
+-------------------------------------------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| 2. Hybrid Threat Scoring       -->  src/ml/                             |
|    - ThreatScorer rule-based thresholds & guardrails                    |
|    - LogisticFlowModel (6-feature extraction, training, JSON save/load) |
|    - HybridThreatScorer blending heuristic & ML scores                |
+-------------------------------------------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| 3. Safe Firewall Mitigation    -->  src/mitigation/firewall_enforcer.py |
|    - nftables inet aegis_net table & input_guard chain                 |
|    - Dry-run default (requires --enforce-live for live rules)           |
|    - Loopback & trusted IP allowlist, TTL expiration, clean teardown     |
|    - Structured JSONL threat audit logging                              |
+-------------------------------------------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| 4. Control Loop & ANSI UI      -->  src/control/                        |
|    - AegisConfig JSON loading + CLI overrides + AegisController loop    |
|    - Live ANSI terminal HUD: packets, alerts, blocks, active blocks,    |
|      evicted flows, and top offending source IP                         |
+-------------------------------------------------------------------------+
```
---
##What Aegis-Net-System Does

Aegis-Net-System is a complete host-level network defense pipeline that watches traffic over time rather than judging single packets in isolation. It serves as an observable detection and response engine for Linux hosts, offering:
Core Functionality

Flow Telemetry and Burst Detection
  
    Sliding Window Tracking - Monitors short and long time windows per 5-tuple flow to catch sudden spikes, SYN bursts, and scanning behavior

    Hybrid Threat Verdicts - Combines rule thresholds with a logistic regression score to return allow, alert, or block decisions with clear reasons

    Controlled Host Mitigation - Protects allowlisted addresses, expires temporary blocks after a configured TTL, and records threat events in a JSONL audit log

    Live Terminal Telemetry - Displays real-time counts for packets, alerts, blocks, active blocks, evicted flows, and top offending sources

Technical Functionality

    Packet & Flow Ingestion (src/ingestion/) - Parses IPv4 and IPv6 frames (TCP, UDP, ICMP, ICMPv6) from raw sockets or simulated streams, computing packet/byte rates, SYN/ACK/RST ratios, byte asymmetry, inter-arrival times, and idle flow eviction

    Hybrid Scoring Engine (src/ml/ + scripts/train_model.py) - Combines ThreatScorer rules with LogisticFlowModel (six-feature extraction, gradient-descent training, and JSON weight save/load) inside HybridThreatScorer

    Firewall & Audit Enforcement (src/mitigation/) - Manages the nftables inet aegis_net table and input_guard chain with dry-run defaults, --enforce-live support, TTL block expiration, clean teardown on exit, and JSONL audit logging

    Control Loop & Dashboard (src/control/) - Loads JSON configuration, applies CLI overrides, runs bounded or continuous packet loops, and renders the live ANSI terminal HUD


