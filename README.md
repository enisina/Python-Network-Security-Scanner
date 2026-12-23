@'
# Python Network Security Scanner

**Version:** 1.0.0

## Project Description

The Python Network Security Scanner is an MSc project developed to identify open TCP ports on a local system and assess potential security risks associated with detected services.

The application provides a graphical user interface and stores scan results in an SQLite database.

## Features

- TCP port scanning
- Concurrent scanning
- Configurable port ranges up to 1000 ports per scan
- Service identification
- HTTP response detection
- Preliminary security risk assessment
- Detection confidence and supporting evidence
- SQLite scan history
- Scan comparison
- Historical analytics dashboard
- JSON reports
- TXT reports
- PDF reports
- Graphical user interface using Tkinter

## Technology Stack

- Python
- Tkinter
- SQLite
- Socket programming
- Threading
- ReportLab

## Security and Scope

The current application is configured to scan localhost (127.0.0.1) only.

Risk classifications are preliminary port-associated security assessments. They do not independently establish that a vulnerability exists.

## Installation

Install the PDF reporting dependency:

```bash
python -m pip install reportlab