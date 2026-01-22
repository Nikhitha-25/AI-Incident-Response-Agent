# AI Incident Response Agent

A file-based AI-powered incident response tool that analyzes local incident data (alerts, metrics, logs, chat messages, and runbooks) to automatically generate incident reports and action items using LLM reasoning.

## Features

- **Local File Processing**: Reads incident data from JSON, CSV, log files, and text files without requiring external APIs
- **Signal Extraction**: Automatically identifies impacted services, metric spikes, error patterns, and user complaints
- **LLM-Powered Analysis**: Uses OpenAI GPT models (or a deterministic mock) to reason about incidents and generate structured reports
- **Automated Report Generation**: Creates detailed incident reports in Markdown format
- **Action Item Tracking**: Generates prioritized action items in JSON format for incident response teams
- **Configurable Thresholds**: Extracts severity rules from runbook documentation

## Prerequisites

- Python 3.8+
- Virtual environment (already configured in `ai-incident/`)

## Installation

1. Clone or download this repository
2. Activate the virtual environment:
   ai-incident\Scripts\activate  
3. Install dependencies (if needed):
   ```bash
   pip install openai  
   ```

## Usage

1. Place your incident data files in the project root:
   - `alerts.json`: Alert data in JSON format
   - `metrics.csv`: Time-series metrics data
   - `logs/*.log`: Service-specific log files
   - `chat.txt`: User/support chat messages
   - `runbook.md`: Incident response rules and procedures

2. Run the incident analysis:
   ```bash
   python main.py
   ```

3. View the generated outputs:
   - `incident_report.md`: Detailed incident analysis report
   - `action_items.json`: Structured action items for response teams

## Input File Formats

### alerts.json
```json
[
  {
    "service": "payment",
    "severity": "HIGH",
    "timestamp": "2026-01-20T10:15:00"
  }
]
```

### metrics.csv
```csv
timestamp,error_rate
2026-01-20T10:10:00,45
2026-01-20T10:14:00,92
```

### logs/*.log
```
2026-01-20T10:14:20 ERROR Payment authorization failed for request id=12345
2026-01-20T10:14:35 ERROR Payment gateway timeout for request id=12346
```

### chat.txt
```
10:18 - User: I'm getting payment failures on checkout.
10:25 - Support: We are investigating the issue with the payment service.
```

### runbook.md
```markdown
# Incident Runbook

- Rule 1: If error_rate > 80 → severity HIGH
- Rule 2: If multiple services show errors, prioritize payment-related issues first.
```

## Output Files

### incident_report.md
Contains:
- Incident severity and start time
- Impacted services
- Timeline of events
- Root-cause hypotheses
- Most likely cause analysis

### action_items.json
```json
[
  {
    "id": 1,
    "title": "Investigate payment gateway timeouts",
    "owner": "payment-oncall",
    "priority": "HIGH",
    "status": "OPEN",
    "details": "Check payment.log ERROR entries..."
  }
]
```

## How It Works

1. **Data Loading**: Reads all input files (alerts, metrics, logs, chat, runbook)
2. **Signal Extraction**: Identifies key patterns like error spikes, impacted services, and user complaints
3. **Context Building**: Creates a clean, structured context string for LLM analysis
4. **LLM Reasoning**: Calls OpenAI API (if configured) or uses deterministic mock to analyze the incident
5. **Report Generation**: Produces human-readable incident report and structured action items

## Configuration

### OpenAI Integration (Optional)
Set the `OPENAI_API_KEY` environment variable to use real LLM calls:
```bash
export OPENAI_API_KEY="your-api-key-here"
```

Without the API key, the tool uses a deterministic mock that provides consistent, rule-based analysis.

### Virtual Environment
The project includes a pre-configured virtual environment in the `ai-incident/` directory. Activate it before running the script.

## License

MIT License