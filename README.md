# Aegis-Net-System
# AegisNet

**AegisNet** is a host-based, autonomous Intrusion Detection and Self-Healing System (IDPS) for Linux (`kernel 5.x/6.x`, `nftables`, `systemd`, Python `3.10+` with `asyncio`, hybrid machine learning, and SQLite in WAL mode).

> **Repository Status:** Private working repository — system architecture and single-column LaTeX specification finalized; six design diagrams in progress (`docs/diagrams/`) and phased implementation upcoming.

---

## Overview

Modern Linux hosts and edge gateways face continuous automated port scans, credential brute-force campaigns, volumetric floods, and stealthy anomalies. Static firewall rules cannot adapt to novel behavioral shifts on their own, while passive alert-only monitors leave systems exposed between alert generation and human response.

AegisNet combines real-time flow telemetry and hybrid machine learning with allowlist-guarded `nftables` containment, timed ban leases, repeat-offender escalation, service/interface health recovery, SHA-256 hash-chained audit logging, and a localhost-only (`127.0.0.1`) control plane.

---

## Core Capabilities

- **Five-Tuple Multi-Window Flow Aggregation:** Tracks bidirectional sessions across short burst windows and longer reconnaissance windows, extracting packet/byte rates, byte asymmetry, inter-arrival variance, TCP flag ratios (`SYN`, `ACK`, `RST`, `FIN`), destination port fan-out, DNS `NXDOMAIN` ratios, payload entropy, and beaconing regularity.
- **Hybrid ML & Composite Risk Scoring:** Pairs a supervised classifier with an unsupervised anomaly detector, enriched by IP reputation history, repeat-offense counts, and target port sensitivity to assign severity tiers (`Low`, `Medium`, `High`, `Critical`).
- **Observation & Enforce Operating Modes:** Allows baseline calibration and drift observation in `Observation Mode` before enabling active `nftables` rate-limit or drop set enforcement in `Enforce Mode`.
- **Anti-Self-DoS Guardrails & Self-Healing:** Checks candidate targets against protected allowlists (loopback, gateway, DNS resolvers, administrative addresses), expires bans automatically via timed leases, escalates repeat offenders, and monitors critical local services/interfaces for recovery.
- **Privilege Separation & Tamper-Evident Auditing:** Runs packet capture and inference under a restricted `aegisnet` account with `CAP_NET_RAW`, isolates `nftables` mutations, binds control APIs strictly to `127.0.0.1`, and chains sequential SHA-256 hashes in the SQLite `audit_log`.

---

## Target Environment & Scope

- **OS & Kernel:** Linux with kernel `5.x` or `6.x` (Ubuntu Server/Desktop `22.04+`, Debian `12+`, Kali Linux, Rocky/AlmaLinux), `netfilter` / `nftables`, POSIX capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`), and `systemd`.
- **Runtime & Hardware:** Python `3.10+` (`64-bit`) in a virtual environment on `x86_64` or `ARM64` hosts, VMs, or Linux gateways.
- **Out of Scope:** Native Windows and macOS hosts.

---

## Repository Structure

```text
aegisnet/
├── README.md
├── .gitignore
├── docs/
│   ├── aegisnet_spec.tex
│   └── diagrams/
│       ├── fig1_system_architecture.png
│       ├── fig2_uml_class.png
│       ├── fig3_uml_sequence.png
│       ├── fig4_erd_schema.png
│       ├── fig5_lease_state_machine.png
│       └── fig6_trust_boundaries.png
├── src/
│   ├── ingestion/
│   ├── ml/
│   ├── mitigation/
│   └── control/
├── config/
└── tests/
