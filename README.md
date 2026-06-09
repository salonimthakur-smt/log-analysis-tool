# SSH Log Analysis Tool

A Python-based security tool that parses SSH authentication logs, detects suspicious login activity, and generates a threat summary report.

## What It Does

- Parses Linux SSH auth logs for failed and successful login attempts
- Identifies brute force attempts based on a configurable threshold
- Flags invalid user login attempts by source IP
- Outputs a structured report with timestamps, usernames, and IP addresses

## Why I Built This

This project applies the log analysis and threat detection concepts I studied in the TryHackMe SOC Level 1 path. It replicates the manual investigation process a SOC analyst performs when reviewing authentication logs for signs of compromise.

## How to Run

```bash
git clone https://github.com/salonimthakur-smt/log-analysis-tool
cd log-analysis-tool
python3 log_analyzer.py
```

## Sample Output