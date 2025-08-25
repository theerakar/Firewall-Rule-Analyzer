# Simple Firewall Rule Analyzer

A Python script that analyzes firewall rules for common security misconfigurations.

## Features

This script checks for the following vulnerabilities in a standard Cisco ACL-like format:

-   **Overly Permissive Rules:** Identifies rules that are too broad (e.g., `permit ip any any`).
-   **Missing Logging:** Flags `deny` rules that do not have logging enabled.
-   **Vulnerable Ports:** Detects `permit` rules on commonly insecure ports like 23 (Telnet).
-   **Shadowed Rules:** Finds rules that will never be executed because a previous rule already matches the same traffic.

## How to Use

1.  Make sure you have Python installed.
2.  Create a text file named `rules.txt` in the same directory as the script.
3.  Add your firewall rules to the `rules.txt` file.
4.  Run the script from your terminal: `python analyzer.py`

The script will output a report of all the security misconfigurations it finds.
