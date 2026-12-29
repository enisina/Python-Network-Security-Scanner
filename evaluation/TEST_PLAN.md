# System Testing and Evaluation

Project: Python-Based Network Security Scanner
Version: 1.0.0
Evaluation branch: development
Date: 29 December 2026

## Evaluation Objectives

1. Evaluate TCP port detection accuracy.
2. Measure scanning performance for different port ranges.
3. Assess repeatability of scan results.
4. Verify security risk classification.
5. Test JSON, TXT and PDF report generation.
6. Verify SQLite database reliability.
7. Evaluate graphical user interface stability.

## Testing Scope

All scanner testing will be conducted against localhost (127.0.0.1).

## Evaluation Status

Completed – All seven planned evaluation tests completed.

## Results

Results will be recorded after each test is performed.

## Test 1 - TCP Port Detection Accuracy

**Execution date:** 29 December 2026

**Target:** 127.0.0.1

**Test configuration:**
- Two deliberately opened TCP ports.
- Two independently verified closed TCP ports.
- Four total ports tested.
- Scanner timeout: 0.5 seconds.

**Results:**

| Metric | Result |
|---|---:|
| True Positives | 2 |
| False Positives | 0 |
| True Negatives | 2 |
| False Negatives | 0 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1-score | 100% |
| Scanner execution time | 0.62 seconds |
| Total evaluation time | 1.139 seconds |

**Outcome:** PASS

**Discussion:**

The scanner correctly identified both open TCP ports and did not report either of the two known closed ports as open.

All four evaluation metrics reached 100% in this controlled localhost experiment.

The results are limited to the four tested ports and should not be interpreted as evidence of universal detection accuracy.


## Test 2 – Initial TCP Scanning Performance Evaluation

**Evaluation date:** 29 December 2026

**Status:** Preliminary results – repeatability issue identified.

### Test configuration

- Target: 127.0.0.1 (localhost)
- Port configurations: 100, 500 and 1,000 ports
- Repetitions per configuration: 3
- Connection timeout: 0.2 seconds
- Maximum concurrent workers: 20
- A temporary TCP server was used to provide a known open test port.

### Initial performance results

| Ports scanned | Average (seconds) | Minimum (seconds) | Maximum (seconds) |
|---:|---:|---:|---:|
| 100 | 1.269 | 1.230 | 1.314 |
| 500 | 5.866 | 5.822 | 5.900 |
| 1,000 | 11.707 | 11.652 | 11.744 |

### Open-port detection observations

| Ports scanned | Run 1 | Run 2 | Run 3 |
|---:|---:|---:|---:|
| 100 | 1 | 1 | 1 |
| 500 | 1 | 1 | 0 |
| 1,000 | 0 | 0 | 0 |

The known open test port was detected inconsistently during repeated scans. This indicated a possible connection-handling limitation in the temporary test server.

### Initial interpretation

The measured scanning duration increased as the number of scanned ports increased. Average processing time per port was approximately:

- 100 ports: 0.012695 seconds
- 500 ports: 0.011733 seconds
- 1,000 ports: 0.011707 seconds

The timing measurements were relatively consistent across repetitions. However, the inconsistent detection of the known open test port means that these results should be treated as preliminary.

### Corrective action

The performance evaluation script will be updated to use a background thread that continuously accepts and closes incoming TCP connections. This is intended to prevent the temporary test server's connection backlog from filling.

The corrected evaluation will repeat all three configurations, with three repetitions per configuration. Its results will be documented separately and used to assess the reliability of the performance measurements.




## Test 2 – Corrected TCP Scanning Performance Evaluation

**Execution date:** 29 December 2026

**Status:** PASS

### Test configuration

- Target: 127.0.0.1 (localhost)
- Port configurations: 100, 500 and 1,000
- Repetitions: 3 per configuration
- Connection timeout: 0.2 seconds
- Maximum concurrent workers: 20
- Known open TCP test port: 56421
- Background connection handling: enabled

### Corrected performance results

| Ports scanned | Average (seconds) | Minimum (seconds) | Maximum (seconds) |
|---:|---:|---:|---:|
| 100 | 1.292 | 1.272 | 1.304 |
| 500 | 5.975 | 5.927 | 6.004 |
| 1,000 | 11.705 | 11.505 | 11.905 |

### Open-port detection repeatability

| Ports scanned | Run 1 | Run 2 | Run 3 |
|---:|---:|---:|---:|
| 100 | 1 | 1 | 1 |
| 500 | 1 | 1 | 1 |
| 1,000 | 1 | 1 | 1 |

The known open TCP port was detected in all nine performance runs.

### Average processing time per port

- 100 ports: 0.012917 seconds
- 500 ports: 0.011950 seconds
- 1,000 ports: 0.011705 seconds

### Discussion

The corrected evaluation demonstrated consistent detection of the known open TCP test port across all nine runs.

Average scan duration increased from 1.292 seconds for 100 ports to 11.705 seconds for 1,000 ports. The measurements indicate approximately proportional growth in scanning time as the number of ports increases.

A background thread was introduced in the temporary test server to continuously accept and close incoming TCP connections. This addressed the connection-backlog limitation suspected during the preliminary experiment.

The preliminary and corrected measurements were retained separately because the test-server handling conditions differed.

### Conclusion

**Outcome: PASS**

The scanner successfully completed all nine performance runs for the three tested port configurations. The known open port was consistently detected, and the measured scan durations were reasonably consistent across repetitions.

These findings apply to the tested localhost environment and configuration. They do not establish performance or detection accuracy on external networks.


## Test 3 – TCP Scan Repeatability Evaluation

**Execution date:** 29 December 2026

**Status:** PASS

### Test configuration

- Target: 127.0.0.1 (localhost)
- Two controlled TCP servers provided known open ports.
- Two independently checked non-connectable TCP test ports.
- Total ports scanned per run: 4
- Number of repetitions: 10
- Connection timeout: 0.5 seconds
- Maximum concurrent workers: 20
- Test method: Repeated scans of the same four ports.

### Results

| Metric | Result |
|---|---:|
| Total scan repetitions | 10 |
| Successful runs | 10 |
| Failed runs | 0 |
| True positives per run | 2 |
| False positives per run | 0 |
| False negatives per run | 0 |
| Total successful open-port detections | 20/20 |
| Repeatability | 100% |
| Average scan duration | 0.549 seconds |
| Overall outcome | PASS |

### Individual run results

| Run | True Positives | False Positives | False Negatives | Result |
|---:|---:|---:|---:|---|
| 1 | 2 | 0 | 0 | PASS |
| 2 | 2 | 0 | 0 | PASS |
| 3 | 2 | 0 | 0 | PASS |
| 4 | 2 | 0 | 0 | PASS |
| 5 | 2 | 0 | 0 | PASS |
| 6 | 2 | 0 | 0 | PASS |
| 7 | 2 | 0 | 0 | PASS |
| 8 | 2 | 0 | 0 | PASS |
| 9 | 2 | 0 | 0 | PASS |
| 10 | 2 | 0 | 0 | PASS |

### Discussion

The scanner detected both known open TCP ports in every repetition. The same set of two open ports was returned in all ten scans.

No false-positive or false-negative detections were recorded in this experiment. The average scan duration was 0.549 seconds for the four-port test configuration.

The repeatability percentage was calculated as:

Repeatability = (Successful runs / Total runs) × 100

Repeatability = (10 / 10) × 100 = 100%

The results demonstrate consistent behaviour under the controlled localhost test conditions.

### Limitations

The experiment involved only four TCP ports and ten repetitions on localhost. The two non-connectable test ports were checked independently, but a non-accepting connection does not establish whether a port is closed or filtered under every possible network condition.

The results demonstrate repeatability in this test environment and should not be interpreted as proof of universal scanner accuracy or reliability on external networks.

### Conclusion

**Outcome: PASS**

The scanner produced identical open-port detection results in all ten repetitions. Both controlled open TCP services were detected consistently, with no false positives or false negatives in the tested configuration.



# TEST 4 – SECURITY ANALYSIS AND RISK CLASSIFICATION EVALUATION

**Evaluation date:** 29 December 2026  
**Evaluation environment:** Windows 11, Python 3.14  
**Evaluation target:** Local test data (no external network scanning)  
**Evaluation result:** PASS

### 1. Objective

To evaluate the security analyser's ability to assign predefined risk classifications to TCP ports, handle unknown ports, assess service-identification confidence, preserve scan evidence, and produce accurate risk summaries.

### 2. Evaluation methodology

The evaluation used the existing security analyser and a separate automated test script:

`evaluation/test_security_classification.py`

The test covered seven areas:

1. Verification of all 13 predefined port-risk rules.
2. Handling of an unrecognised port.
3. Service-identification confidence levels: CONFIRMED, INCONCLUSIVE and NOT ASSESSED.
4. Analysis of multiple open-port findings and preservation of evidence.
5. Risk and service-identification summary calculations.
6. Communication of risk-assessment limitations.
7. Repeatability of classification results using identical input data.

### 3. Results

| Evaluation area | Result |
|---|---|
| Predefined risk classifications | PASS |
| Unknown port handling | PASS |
| Service-identification confidence | PASS |
| Multiple findings and evidence preservation | PASS |
| Risk summary calculations | PASS |
| Assessment limitations | PASS |
| Classification repeatability | PASS |

**Total checks:** 67  
**Passed:** 67  
**Failed:** 0  
**Pass rate:** 100%

All 13 predefined port rules returned their expected classifications. Unknown ports were assigned UNKNOWN. All three service-identification confidence outcomes were correctly produced.

The analyser preserved the original finding evidence and generated the expected risk and identification summaries.

### 4. Conclusion

Test 4 passed all 67 automated evaluation checks. The results demonstrate that the security analysis module operates consistently with its predefined classification rules and produces the expected outputs for the tested scenarios.

The classifications are preliminary port-associated security indicators. They do not establish that a service is vulnerable or insecure. Actual security depends on service configuration, software versions, encryption, authentication and access controls.

### 5. Limitations

The evaluation used controlled input data and predefined expected results. It did not independently establish the security of the services associated with each port or validate the classifications against a comprehensive vulnerability database.

The results therefore demonstrate functional correctness against the implemented rules, rather than universal accuracy of security risk assessment.

**Final status: PASS – Security analysis and risk classification evaluation completed.**



# TEST 5 – REPORT GENERATION EVALUATION

**Evaluation date:** 29 December 2026  
**Evaluation environment:** Windows 11, Python 3.14  
**Evaluation target:** Local test data  
**Evaluation result:** PASS

### 1. Objective

To evaluate the report generation module's ability to produce JSON, TXT and PDF security reports, preserve scan findings and evidence, calculate risk summaries, and handle scans with no detected open ports.

### 2. Evaluation methodology

A separate automated evaluation script was created:

`evaluation/test_report_generation.py`

Six areas were evaluated:

1. Risk summary calculations.
2. JSON report generation and data validation.
3. TXT report generation and content validation.
4. PDF report generation and structural validation.
5. Finding normalization and evidence preservation.
6. Empty scan report generation.

The test generated temporary reports using controlled sample data. These files were removed automatically after evaluation.

### 3. Results

| Evaluation area | Result |
|---|---|
| Risk summary calculations | PASS |
| JSON report generation and validation | PASS |
| TXT report generation and validation | PASS |
| PDF report generation and structural validation | PASS |
| Finding normalization and evidence preservation | PASS |
| Empty scan report generation | PASS |

**Total checks:** 45  
**Passed:** 45  
**Failed:** 0  
**Pass rate:** 100%

All three report formats were generated successfully. JSON and TXT content was checked against expected metadata, findings and risk summaries. PDF files were checked for their PDF signature, end-of-file marker and non-trivial file size.

The evaluation also confirmed that evidence fields could be restored from JSON-encoded evidence and that missing metadata received the expected default values.

Empty-scan reports were successfully generated in all three formats.

### 4. Conclusion

Test 5 passed all 45 automated evaluation checks. The report generation module successfully generated JSON, TXT and PDF reports for the tested scenarios.

The evaluation demonstrated correct handling of report metadata, risk summaries, findings, evidence normalization and empty scan results.

### 5. Limitations

PDF validation in this evaluation was structural. It checked the PDF signature, end-of-file marker and file size but did not independently assess visual layout, page breaks or extracted text.

The evaluation used controlled sample data and does not establish that every possible report input will produce an error-free document.

**Final status: PASS – Report generation evaluation completed.**



# TEST 6 – DATABASE RELIABILITY EVALUATION

**Evaluation date:** 29 December 2026
**Evaluation environment:** Windows 11, Python 3.14
**Database:** SQLite
**Evaluation result:** PASS

### 1. Objective

To evaluate the reliability and functional correctness of the database module, including database initialization, scan storage, finding retrieval, scan comparison, analytics, input validation, transaction safety and data persistence.

### 2. Evaluation methodology

A separate automated evaluation script was created:

`evaluation/test_database_reliability.py`

Fifteen areas were evaluated:

1. Database initialization, tables, indexes and foreign-key enforcement.
2. Saving scans and findings.
3. Saving multiple scans.
4. Risk summary storage.
5. Risk label normalization.
6. Scan history retrieval and ordering.
7. Individual scan details and evidence preservation.
8. Scan comparison.
9. Database analytics.
10. Empty scan handling.
11. Invalid input handling.
12. Comparison error handling.
13. Transaction safety.
14. Foreign-key cascade deletion.
15. Database persistence after reopening connections.

The evaluation used an isolated temporary SQLite database. The project's actual database was not modified. Temporary test data was removed automatically after evaluation.

### 3. Results

| Evaluation area | Result |
|---|---|
| Database initialization and structure | PASS |
| Scan and finding storage | PASS |
| Multiple scan storage | PASS |
| Risk summary storage | PASS |
| Risk label normalization | PASS |
| Scan history retrieval | PASS |
| Individual scan details and evidence | PASS |
| Scan comparison | PASS |
| Database analytics | PASS |
| Empty scan handling | PASS |
| Invalid input handling | PASS |
| Comparison error handling | PASS |
| Transaction safety | PASS |
| Foreign-key cascade deletion | PASS |
| Database persistence | PASS |

**Total checks:** 70  
**Passed:** 70  
**Failed:** 0  
**Pass rate:** 100%

All 15 evaluation sections passed. The database correctly stored and retrieved scan records and findings, normalized risk labels, calculated analytics, identified scan differences, rejected invalid inputs and preserved records after reopening database connections.

The transaction safety tests also confirmed that an invalid finding did not leave a partially saved scan record.

### 4. Conclusion

Test 6 passed all 70 automated evaluation checks. The results demonstrate that the SQLite database module performed as expected across the tested storage, retrieval, comparison, analytics and data-integrity scenarios.

### 5. Limitations

The evaluation used a temporary database and controlled test cases. It did not establish reliability under every possible production workload, concurrent access conditions, hardware failure or unexpected process termination.

Analytics risk totals represent findings across scans and may count the same port in multiple scans. A port that is no longer detected in a later scan cannot automatically be considered confirmed closed.

The results therefore demonstrate functional database reliability for the tested scenarios, rather than universal reliability under all operating conditions.

**Final status: PASS – Database reliability evaluation completed.**


## Test 7 – GUI Stability Evaluation

**Date:** 29 December 2026  
**Platform:** Windows 11  
**Python version:** Python 3.14  
**GUI framework:** Tkinter 9.0  
**Evaluation script:** `evaluation/test_gui_stability.py`

### Objective

To evaluate the structural integrity, input validation, background execution, error recovery, integration points and startup behaviour of the graphical user interface.

### Test results

| Evaluation area | Result |
|---|---:|
| GUI source parsing and required functions | PASS |
| GUI configuration and components | PASS |
| Input validation | PASS |
| Background scan execution | PASS |
| Worker thread and event scheduling | PASS |
| GUI error recovery | PASS |
| Database and report integration checks | PASS |
| Real Tkinter GUI startup | PASS |

**Total checks:** 65  
**Passed:** 65  
**Failed:** 0  
**Pass rate:** 100%

### Methodology

The evaluation used a combination of Python Abstract Syntax Tree (AST) inspection, mocked GUI controls, controlled function execution and a real Tkinter startup test.

The tests verified:

1. Existence and parsing of the GUI source file and required functions.
2. Localhost-only configuration, maximum scan range and timeout limits.
3. Rejection of invalid targets, port ranges and timeout values.
4. Correct configuration of background scan threads.
5. Scheduling of successful scan results and error callbacks through Tkinter's event mechanism.
6. Restoration of GUI controls and clearing of scan state after a simulated error.
7. Presence of database, report-generation and analytics integration points.
8. Successful initialization and clean shutdown of the actual Tkinter application.

The real GUI startup test used an automatically scheduled shutdown to prevent the test process from remaining open indefinitely.

### Limitations

The evaluation used mocked controls for several functional tests. Database and report integration was checked through source inspection rather than a complete end-to-end GUI workflow.

The startup test confirmed that the application could initialize and close, but did not evaluate every visual component, manual interaction or operating-system configuration.

No actual network scan was performed by this evaluation script, and the production GUI source and project database were not modified.

### Conclusion

All 65 checks passed, producing a 100% pass rate. The results demonstrate that the tested GUI components, input validation, background execution configuration, event scheduling, error recovery and application startup behaved as expected under the controlled evaluation conditions.

**Overall result: PASS.**


