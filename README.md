# Laravel SQLi Checker

A GUI tool for detecting SQL injection vulnerabilities in Laravel applications, specifically targeting raw query usage.

## Features

- **Offline Analysis**: Analyze Laravel raw queries for potential SQL injection risks by checking for patterns like `DB::raw()`, `whereRaw()`, string concatenation with variables, etc.
- **Online Endpoint Testing**: Test live endpoints with custom SQL injection payloads using GET or POST requests.
- **Detection Methods**: Supports time-based and error-based SQL injection detection.
- **Results Export**: Export test results to CSV format.
- **User-Friendly GUI**: Built with tkinter for easy interaction.

## Installation

1. Ensure Python 3.x is installed on your system.
2. Clone or download this repository.
3. Install the required dependencies:
   ```
   pip install -r requirements.txt
   ```
4. Run the application:
   ```
   python laravel_sqli_checker.py
   ```

## Usage

### Offline Query Analysis
1. Open the "Offline Query Analysis" tab.
2. Paste your Laravel raw queries (one per line) into the text area, or load from a PHP file.
3. Click "Analyze Queries" to scan for risky patterns.
4. View results in a new window showing line numbers, query snippets, risk levels, and issues.

### Online Endpoint Testing
1. Switch to the "Online Endpoint Testing" tab.
2. Enter the target URL.
3. Select HTTP method (GET or POST).
4. Specify the parameter name (default: "search").
5. Add or modify SQL injection payloads (one per line).
6. Click "Start SQLi Test" to begin testing.
7. Monitor progress and view results in the table (Payload, Status, Response Time, Response Snippet).
8. Use "Stop" to halt the test early.
9. Export results to CSV if needed.

## Requirements

- Python 3.x
- tkinter (included with most Python installations)
- requests
- beautifulsoup4

## Disclaimer

This tool is for educational and security testing purposes only. Use responsibly and only on systems you have permission to test. The authors are not responsible for any misuse.