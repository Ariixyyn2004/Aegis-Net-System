A E G I S N E T

AegisNet System is a modular, zero-dependency Linux Intrusion Detection and Prevention System written in Python. It captures live or simulated network packets, tracks stateful 5-tuple flow telemetry across sliding time windows, scores anomalies with a hybrid heuristic and logistic regression engine, and enforces automated host mitigation via Linux nftables with built-in safety guardrails.

A R C H I T E C T U R E   A N D   P I P E L I N E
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
      
W H A T   I T   D O E S
C O R E   F U N C T I O N A L I T Y

AegisNet System monitors incoming network traffic flows across short and long time windows so sudden spikes, SYN bursts, and scanning behavior stand out even when individual packets look ordinary on their own.

It evaluates traffic using transparent rule thresholds paired with a learned logistic regression score, returning clear allow, alert, or block verdicts alongside human-readable reasons. When blocking is active, it protects allowlisted addresses, expires temporary blocks after a configured TTL, records threat events in an audit log, and updates a live terminal dashboard tracking packets, alerts, blocks, active blocks, evicted flows, and top offenders.

T E C H N I C A L   F U N C T I O N A L I T Y

In src/ingestion/, the telemetry layer parses IPv4 and IPv6 frames (TCP, UDP, ICMP, ICMPv6) from raw sockets or simulated streams, tracking per-flow packet counts, byte totals, SYN/ACK/RST flag ratios, bidirectional byte asymmetry, inter-arrival times, and idle flow eviction.

In src/ml/ and scripts/train_model.py, HybridThreatScorer combines ThreatScorer rules with LogisticFlowModel (six-feature extraction, gradient-descent training, and JSON weight save/load). In src/mitigation/, FirewallEnforcer manages the nftables inet aegis_net table and input_guard chain with dry-run defaults, --enforce-live support, TTL block expiration, clean teardown on exit, and JSONL audit logging, while src/control/ coordinates configuration loading, CLI overrides, packet loops, and the ANSI dashboard.

S U P P O R T E D   P L A T F O R M S

AegisNet System targets Linux environments (tested on Kali Linux with Python 3 and nftables) and relies strictly on the Python 3.x standard library with zero external runtime dependencies.

You can run simulated traffic streams under standard user permissions for safe testing and development, or enable live raw-socket packet capture and nftables enforcement on Linux when running with root or appropriate network and firewall privileges.

I N S T A L L A T I O N   A N D   S E T U P

Clone the repository from GitHub, check that Python 3, nftables, and your network interfaces are available, and generate the initial model file before running the application:

    git clone [https://github.com/Ariixyyn2004/Aegis-Net-System.git](https://github.com/Ariixyyn2004/Aegis-Net-System.git) && cd Aegis-Net-System

    python3 --version && nft --version && ip -br a

    PYTHONPATH=. python3 scripts/train_model.py --output models/aegis_model.json
    

P R O J E C T   S T R U C T U R E

The repository separates configuration, training, core application modules, automated tests, and engineering notes so each responsibility stays clear and maintainable:

    main.py — Command-line entrypoint

    config/aegis_config.json — Default windows, thresholds, ML weight, TTL, and allowlist settings

    scripts/train_model.py — Trains and saves LogisticFlowModel weights to JSON

    src/ingestion/ — PacketEvent, FlowAggregator, and FlowFeatures

    src/ml/ — ThreatScorer, LogisticFlowModel, and HybridThreatScorer

    src/mitigation/ — FirewallEnforcer (nftables enforcement and JSONL audit logging)

    src/control/ — AegisConfig, AegisController, CLI argument handling, and ANSI dashboard

    tests/ — Unit and integration test suites

    DOCS.md — Engineering notes, bug fixes, and lessons learned
    

K E Y   S E R V I C E S   E X P L A I N E D

FlowAggregator maintains sliding short and long windows per 5-tuple flow, prunes expired window records, computes flag ratios and inter-arrival timing features, and evicts idle flows. ThreatScorer, LogisticFlowModel, and HybridThreatScorer work together to score flow features using deterministic rules, logistic regression inference, or a weighted combination of both.

FirewallEnforcer turns block verdicts into controlled actions while respecting allowlists, expiring blocks after their TTL, writing JSONL audit records, and tearing down its nftables table on exit. AegisController, AegisConfig, and the CLI tie packet ingestion, scoring, enforcement, runtime overrides, and live terminal display into a single loop.

G E T T I N G   S T A R T E D   G U I D E

Start with a bounded dry-run simulation that writes to an audit log so you can observe verdicts and metrics safely, then switch to live monitoring on your chosen interface (verified with ip -br a) once you are ready to test live enforcement:

    Dry-run simulation: PYTHONPATH=. python3 main.py --config config/aegis_config.json --ml-model models/aegis_model.json --interval 0.1 --max-packets 30 --audit-log logs/aegis_audit.jsonl

    Live monitoring & enforcement: sudo PYTHONPATH=. python3 main.py --live -i wlan0 --enforce-live --block-ttl 60.0 --audit-log logs/aegis_audit.jsonl

    Run the test modules in tests/ (test_flow_aggregator.py through test_update3.py) to verify ingestion, scoring, enforcement, CLI overrides, and dashboard rendering.
    

A D M I N   F E A T U R E S

Administrators can tune window lengths, rate thresholds, ML blending weights, block TTLs, and allowlists in config/aegis_config.json and override key options from the command line (--block-ttl, --interval, --max-packets, --ml-model, --audit-log, and --enforce-live).

Structured JSONL audit logs capture threat events and enforcement decisions for review, while the live ANSI terminal dashboard surfaces total packets, alerts, blocks, active blocks, evicted flows, and top offending source IPs.

S E C U R I T Y   F E A T U R E S

AegisNet System defaults to dry-run mode unless --enforce-live is explicitly provided, reducing the risk of accidental host lockouts while tuning rules or models. Trusted and loopback addresses can be protected via an allowlist, and temporary blocks expire automatically once --block-ttl elapses.

When the process exits, FirewallEnforcer cleans up its dedicated inet aegis_net nftables table so stale firewall rules are not left behind on the host.

A U T H O R

Katlego Veronica Bosele designed, implemented, tested, and integrated AegisNet on Linux.

A C K N O W L E D G M E N T S

This project took shape through iterative hands-on development, specification design, Linux environment testing, and systematic debugging across flow telemetry, anomaly scoring, and firewall enforcement.

S U P P O R T S

For bug reports or questions, open an issue in the Aegis-Net-System GitHub repository and include your reproduction steps, CLI flags, and relevant test or log output.

You can also inspect config/aegis_config.json, DOCS.md, and python3 main.py --help for configuration keys and command-line options.

R O A D M A P

Planned next steps include expanding feature engineering and evaluating models against richer labeled network capture datasets, adding deeper protocol inspection and reporting/export options, and continuing to strengthen live Linux test coverage and documentation.

At its core, the AegisNet is vigilance with restraint: watch network behavior continuously, detect anomalies early with clear signal and explainable scoring, and respond with disciplined, reversible protection that keeps legitimate traffic running smoothly.
