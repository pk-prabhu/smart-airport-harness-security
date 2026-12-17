# Project Limitations and Future Scope

## 1. Genuine Current Limitations

1. **Absence of Live Smart Airport Telemetry:** Public datasets such as CIC-IDS2017 and UNSW-NB15 capture enterprise/lab network flows rather than live airport ICS/SCADA protocols (e.g., ARINC 429, ADS-B, baggage PLC Modbus/S7 traffic). Airport zone criticality mappings (`ATC_Radar_Telemetry`, `Baggage_Handling_PLC`, etc.) are domain-informed policy abstractions.
2. **Synthetic Scenario Benchmarks vs. Public Datasets:** When demonstrating or benchmarking without downloading the multi-gigabyte CIC-IDS2017 CSVs, the system uses explicitly labeled `is_synthetic=True` benchmark scenarios in `data/scenarios/`. Synthetic data validates pipeline mechanics and Harness behavior, not real-world generalization.
3. **Simulated Human-in-the-Loop Latency in Experiments:** In batch experiments (`experiments/run_experiments.py`), human operator response time and review accuracy are modeled parameters (`450 ms` constant triage abstraction, `96%` review accuracy) rather than data from a longitudinal human-factors SOC study.
4. **Static Policy Weights (v1.0):** While policy thresholds and versions are dynamically configurable via `/api/harness/policy/update`, the five risk weights $(w_S, w_I, w_P, w_R, w_U)$ are expert-defined rather than learned via reinforcement learning or Bayesian optimization from historical incident feedback.
5. **Isolated Simulation Boundary:** The `ResponseSimulator` writes exclusively to local database tables (`response_actions`) and never executes live SDN/firewall orchestration, which is intentional for academic safety but requires controlled cyber-range integration for physical testbed validation.
6. **Optional Computer Vision Physical Security Not Implemented:** As scoped in Section 13 of the project specification, the completed release focuses rigorously on ML cybersecurity detection, Risk Assessment, Harness authorization, HITL, and Response Simulation; computer vision modules (restricted-area intrusion, crowd-density anomaly, abandoned-object detection) are left as future extensions and are not claimed as implemented.

---

## 2. Realistic Future Scope

1. **Public Dataset Multi-Day Cross-Evaluation:** Train on CIC-IDS2017 Monday–Wednesday flows and test on Thursday–Friday unseen attack days to quantify temporal concept drift and Harness `UNCERTAIN` flagging rates.
2. **Protocol-Specific ICS/OT Parsers:** Add Modbus/TCP, DNP3, and ADS-B feature extractors for realistic smart-airport cyber-physical testbeds.
3. **Adaptive Threshold Calibration:** Learn optimal $(\tau_{\text{low}}, \tau_{\text{high}}, \tau_{\text{conf}})$ thresholds using cost-sensitive optimization over historical HITL `APPROVED`/`REJECTED` feedback.
4. **Multi-Operator Quorum (Two-Person Rule):** Require two independent `senior_analyst` approvals for `LEVEL_3_HIGH` actions targeting `ATC_Radar_Telemetry` or `Runway_Lighting_ICS`.
5. **Physical Security Computer-Vision Extension:** Integrate an independent CV detection microservice (e.g., perimeter intrusion or abandoned-baggage alerts) feeding into the exact same Risk-Adaptive Harness and HITL review queue.
6. **Containerized Cyber-Range Integration:** Connect the simulator interface to an isolated Mininet/Docker virtual network testbed so approved containment policies can be tested safely against virtual switches.
