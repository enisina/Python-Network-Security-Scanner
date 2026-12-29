# Python Network Security Scanner

**Version:** 1.0.0

## Project Description

The Python Network Security Scanner is an MSc project designed to identify open TCP ports on a local system and provide preliminary security assessments of associated services.

The application provides both command-line and graphical interfaces. It uses SQLite to store scan history and supports historical comparisons, analytics and report generation.

## Features

- TCP port scanning using Python sockets
- Concurrent scanning using a bounded thread pool
- Configurable port ranges of up to 1,000 ports per scan through the GUI
- Conventional service identification and limited application-level probes
- HTTP response detection
- Preliminary security risk classification
- Detection confidence and supporting evidence
- SQLite scan history and persistence
- Historical scan comparison
- Historical analytics dashboard
- JSON, TXT and PDF report generation
- Tkinter graphical user interface

## Technology Stack

- Python 3.14
- Tkinter and ttk
- SQLite
- Socket programming
- Threading and concurrent.futures
- JSON
- ReportLab

## Security and Scope

The current application is restricted to scanning the localhost address `127.0.0.1`.

Risk classifications are preliminary port-associated security assessments. They do not independently establish that a vulnerability exists. Service identification is based on conventional port associations and limited application-level response checks.

The scanner performs TCP connection-based scanning and does not implement comprehensive vulnerability testing or exploitation.

## Installation

Clone the repository:

```bash
git clone https://github.com/enisina/Python-Network-Security-Scanner.git
cd Python-Network-Security-Scanner
```

Install the required dependency:

```bash
python -m pip install -r requirements.txt
```

## Running the Application

Start the graphical interface:

```bash
python gui.py
```

Start the command-line version:

```bash
python main.py
```

## Testing and Evaluation

The `evaluation` directory contains seven evaluation scripts covering:

1. TCP port detection accuracy
2. Scanning performance
3. Scan repeatability
4. Security analysis and risk classification
5. Report generation
6. Database reliability
7. GUI stability

Run an individual evaluation script from the project root using:

```bash
python evaluation/test_port_accuracy.py
```

Replace the filename with the required evaluation script.

## Project Structure

```text
Python_Network_Security_Scanner/
├── scanner/
├── database/
├── evaluation/
├── reports/
├── gui.py
├── main.py
├── requirements.txt
├── README.md
└── VERSION
```

## Academic Project

MSc Project: Design and Implementation of a Python-Based Network Security Scanner for Detecting Open Ports and Potential Security Risks.

**Academic Year:** 2027
