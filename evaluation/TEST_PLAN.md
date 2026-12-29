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

Not yet started.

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

