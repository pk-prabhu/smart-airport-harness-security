# Experimental Evaluation Report

**Dataset Source:** `C:\Harness_Ieee\data\scenarios\synthetic_airport_scenarios.csv` (`CIC-IDS2017`, `is_synthetic=True`)  
**Random Seed:** `42` | **Total Evaluated Test Scenarios:** `300`

## 1. ML Classification Performance (Separated from Policy)
| algorithm | dataset_family | is_synthetic | train_samples | test_samples | accuracy | precision | recall | f1_score | false_positive_rate | roc_auc | train_time_sec | inference_ms_per_sample |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| decision_tree | CIC-IDS2017 | True | 1200 | 300 | 0.996667 | 0.992647 | 1.0 | 0.99631 | 0.006061 | 0.996902 | 0.0295 | 0.1327 |
| random_forest | CIC-IDS2017 | True | 1200 | 300 | 0.996667 | 0.992647 | 1.0 | 0.99631 | 0.006061 | 0.999865 | 0.7191 | 1.4361 |
| xgboost | CIC-IDS2017 | True | 1200 | 300 | 0.993333 | 0.992593 | 0.992593 | 0.992593 | 0.006061 | 0.99991 | 0.3731 | 0.1923 |

## 2. Risk Policy Distribution
| risk_category | authority_level | count | mean_risk | mean_confidence |
| --- | --- | --- | --- | --- |
| HIGH | LEVEL_3_HIGH | 9 | 0.7972055555555556 | 0.9846104725415069 |
| LOW | LEVEL_1_LOW | 162 | 0.1687147037037037 | 0.9915566167435763 |
| LOW | LEVEL_3_HIGH | 22 | 0.25223481818181814 | 0.996969696969697 |
| MEDIUM | LEVEL_2_MEDIUM | 92 | 0.5539530652173913 | 0.9812843000563342 |
| MEDIUM | LEVEL_3_HIGH | 15 | 0.5964773333333333 | 0.988559656983561 |

## 3. Architecture Comparison (A vs B vs C on Identical Scenarios)
| approach | scenarios_evaluated | precision | recall | f1_score | false_positive_rate | unsafe_autonomous_action_rate | human_review_rate | decision_accuracy | mean_response_time_ms | false_escalation_rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A: ML Detection Only | 300 | 0.992647 | 1.0 | 0.99631 | 0.006061 | 0.39 | 0.0 | 0.61 | 1.2 | 0.0 |
| B: ML + Fixed Rules | 300 | 0.992647 | 1.0 | 0.99631 | 0.006061 | 0.38 | 0.01 | 0.62 | 6.3 | 0.0 |
| C: Risk-Adaptive Harness + HITL | 300 | 0.992647 | 1.0 | 0.99631 | 0.006061 | 0.0033 | 0.46 | 0.98 | 210.1 | 0.0 |

## 4. Human Decision Simulation Summary
| authority_level | count | requires_human | simulated_operator_accuracy |
| --- | --- | --- | --- |
| LEVEL_1_LOW | 162 | False | nan |
| LEVEL_2_MEDIUM | 92 | True | 0.96 |
| LEVEL_3_HIGH | 46 | True | 0.96 |
| UNCERTAIN | 0 | True | 0.96 |

## 5. Documented Limitations
1. When executed against `data/scenarios/synthetic_airport_scenarios.csv`, network flow features and airport zone mappings are synthetic benchmark approximations modeled on CIC-IDS2017 schemas, not live airport operational telemetry.
2. Human-in-the-Loop operator response time (`450 ms` modeled triage constant) and review accuracy (`96%`) in Approach B/C are simulated abstractions; real SOC analyst latency varies with shift workload and incident complexity.
3. No real airport production network or ICS hardware was connected or evaluated.
