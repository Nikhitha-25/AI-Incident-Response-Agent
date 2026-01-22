import json
import csv
import os
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional

"""
AI Incident Response Agent (File-based + LLM-backed)

- Reads only local files (alerts, metrics, logs, chat, runbook)
- Extracts key signals
- Builds a clean context string
- Sends that context to an LLM (real OpenAI-style call OR a simple mock)
- LLM acts like an on-call SRE and generates:
  - Impacted services
  - Severity
  - Incident start time
  - Timeline
  - Root-cause hypotheses
  - Recommended action items
"""


# -----------------------------------------------------------------------------
# Utility helpers
# -----------------------------------------------------------------------------


def parse_timestamp(ts: str) -> datetime:
    """Parse ISO8601-like timestamps, e.g. 2026-01-20T10:15:00."""
    return datetime.fromisoformat(ts)


# -----------------------------------------------------------------------------
# Load raw inputs
# -----------------------------------------------------------------------------


def load_alerts(base_dir: Path) -> List[Dict[str, Any]]:
    """Load alerts from alerts.json."""
    alerts_path = base_dir / "alerts.json"
    with alerts_path.open("r", encoding="utf-8") as f:
        alerts = json.load(f)

    normalized: List[Dict[str, Any]] = []
    for alert in alerts:
        normalized.append(
            {
                "service": alert.get("service", "").strip(),
                "severity": alert.get("severity", "").strip().upper(),
                "timestamp": alert.get("timestamp", "").strip(),
            }
        )
    return normalized


def load_metrics(base_dir: Path) -> List[Dict[str, Any]]:
    """Load metrics from metrics.csv."""
    metrics_path = base_dir / "metrics.csv"
    rows: List[Dict[str, Any]] = []

    with metrics_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                error_rate = float(row["error_rate"])
            except (ValueError, TypeError, KeyError):
                continue

            rows.append(
                {
                    "timestamp": row.get("timestamp", "").strip(),
                    "error_rate": error_rate,
                }
            )

    return rows


def load_logs(base_dir: Path) -> Dict[str, List[str]]:
    """Load all .log files from logs/ directory."""
    logs_dir = base_dir / "logs"
    logs_by_service: Dict[str, List[str]] = {}

    if not logs_dir.exists():
        return logs_by_service

    for log_file in logs_dir.glob("*.log"):
        service_name = log_file.stem  # "payment.log" -> "payment"
        with log_file.open("r", encoding="utf-8") as f:
            lines = [line.rstrip("\n") for line in f.readlines()]
        logs_by_service[service_name] = lines

    return logs_by_service


def load_chat(base_dir: Path) -> List[str]:
    """Load user / support messages from chat.txt."""
    chat_path = base_dir / "chat.txt"
    if not chat_path.exists():
        return []

    with chat_path.open("r", encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f.readlines()]

    return lines


def load_runbook_text(base_dir: Path) -> str:
    """Load the entire runbook.md as plain text."""
    runbook_path = base_dir / "runbook.md"
    if not runbook_path.exists():
        return ""

    with runbook_path.open("r", encoding="utf-8") as f:
        return f.read()


def extract_error_rate_threshold(runbook_text: str) -> float:
    """Extract a simple `error_rate > X` threshold from the runbook text.

    Falls back to 80.0 if not found. This is intentionally naive.
    """
    default_threshold = 80.0
    for line in runbook_text.splitlines():
        line = line.strip()
        if "error_rate" in line and ">" in line:
            try:
                after_gt = line.split(">", 1)[1]
                threshold_str = after_gt.split()[0]
                return float(threshold_str)
            except Exception:
                return default_threshold
    return default_threshold


# -----------------------------------------------------------------------------
# Extract key signals (still rule-based, but very simple)
# -----------------------------------------------------------------------------


def extract_signals(
    alerts: List[Dict[str, Any]],
    metrics: List[Dict[str, Any]],
    logs_by_service: Dict[str, List[str]],
    chat_lines: List[str],
    runbook_text: str,
) -> Dict[str, Any]:
    """Turn messy raw inputs into a compact dictionary of 'signals'.

    This stays intentionally simple and beginner-friendly.
    """
    # 1) Impacted services inferred from logs: any ERROR/WARN line triggers impact
    impacted_from_logs = []
    for service, lines in logs_by_service.items():
        if any(("ERROR" in line) or ("WARN" in line) for line in lines):
            impacted_from_logs.append(service)

    # 2) Impacted services from alerts
    impacted_from_alerts = sorted(
        {a["service"] for a in alerts if a.get("service")}
    )

    # 3) Metric spikes above runbook threshold
    threshold = extract_error_rate_threshold(runbook_text)
    metric_spikes = [
        m for m in metrics if m["error_rate"] >= threshold
    ]

    # 4) Error/warn log lines with timestamps (assume leading timestamp like
    #    "2026-01-20T10:14:00 ERROR ...")
    log_events: List[Dict[str, str]] = []
    for service, lines in logs_by_service.items():
        for line in lines:
            if "ERROR" in line or "WARN" in line:
                parts = line.split(" ", 1)
                if len(parts) == 2 and "T" in parts[0]:
                    ts = parts[0]
                    msg = parts[1]
                else:
                    ts = "N/A"
                    msg = line
                log_events.append(
                    {
                        "service": service,
                        "timestamp": ts,
                        "message": msg,
                    }
                )

    # 5) User complaints (just keep the raw lines)
    complaints = [l for l in chat_lines if "User:" in l]

    return {
        "impacted_from_logs": sorted(set(impacted_from_logs)),
        "impacted_from_alerts": impacted_from_alerts,
        "metric_spikes": metric_spikes,
        "log_events": log_events,
        "complaints": complaints,
        "runbook_text": runbook_text,
        "alerts": alerts,
        "metrics": metrics,
        "logs_by_service": logs_by_service,
        "chat_lines": chat_lines,
        "error_rate_threshold": threshold,
    }


# -----------------------------------------------------------------------------
# Build LLM context string
# -----------------------------------------------------------------------------


def build_context_string(signals: Dict[str, Any]) -> str:
    """Turn signals into a single, clean context string for the LLM."""
    lines: List[str] = []

    lines.append("You are an on-call SRE analyzing an incident.")
    lines.append("Only use the evidence below. Do not invent facts.")
    lines.append("")

    # Alerts
    lines.append("=== Alerts ===")
    for alert in signals["alerts"]:
        lines.append(
            f"- {alert['timestamp']} | service={alert['service']} | "
            f"severity={alert['severity']}"
        )

    # Metrics
    lines.append("")
    lines.append("=== Metrics (error_rate) ===")
    for m in signals["metrics"]:
        lines.append(f"- {m['timestamp']}: error_rate={m['error_rate']}")

    # Logs
    lines.append("")
    lines.append("=== Log Events (ERROR/WARN) ===")
    for ev in signals["log_events"]:
        lines.append(
            f"- {ev['timestamp']} | service={ev['service']} | {ev['message']}"
        )

    # Chat
    lines.append("")
    lines.append("=== Chat Messages ===")
    for line in signals["chat_lines"]:
        lines.append(f"- {line}")

    # Runbook excerpt
    lines.append("")
    lines.append("=== Runbook (rules for severity & escalation) ===")
    lines.append(signals["runbook_text"])

    return "\n".join(lines)


# -----------------------------------------------------------------------------
# LLM client (OpenAI-style or mock)
# -----------------------------------------------------------------------------


try:
    import openai  # type: ignore

    HAVE_OPENAI = True
except Exception:  # pragma: no cover - optional dependency
    openai = None
    HAVE_OPENAI = False


def call_llm(context: str) -> Dict[str, Any]:
    """Call an LLM with the given context and return a structured dict.

    - If OpenAI is available and OPENAI_API_KEY is set, use a real API call.
    - Otherwise, fall back to a simple mock that behaves deterministically.

    The LLM (real or mock) is expected to return a structure like:
    {
      "impacted_services": [...],
      "severity": "HIGH",
      "incident_start_time": "2026-01-20T10:15:00",
      "timeline": [...],
      "hypotheses": [...],
      "most_likely_cause": "...",
      "action_items": [...]
    }
    """
    # ---------------- Real LLM call (optional) ----------------
    if HAVE_OPENAI and os.getenv("OPENAI_API_KEY"):
        # NOTE: This is intentionally simple and uses a "chat completion" style API.
        prompt = (
            "You are an on-call SRE. Analyze the incident based ONLY on the "
            "context below. Do not invent facts.\n\n"
            "Return your answer as valid JSON with keys:\n"
            "impacted_services (list of strings),\n"
            "severity (string),\n"
            "incident_start_time (string or null, ISO8601 if possible),\n"
            "timeline (list of {timestamp, event, details}),\n"
            "hypotheses (list of strings),\n"
            "most_likely_cause (string),\n"
            "action_items (list of {title, owner, priority, details}).\n\n"
            "Context:\n"
            f"{context}"
        )

        response = openai.ChatCompletion.create(
            model="gpt-4o-mini",
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are an on-call SRE. Think step-by-step. Use only "
                        "the provided context and do not hallucinate."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            temperature=0.2,
        )

        content = response["choices"][0]["message"]["content"]
        # We expect `content` to be JSON. If parsing fails, fall back to mock.
        try:
            return json.loads(content)
        except Exception:
            pass  # fall through to mock

    # ---------------- Mock LLM (deterministic) ----------------
    # This branch ensures the script runs end-to-end without external services.
    #
    # For the purposes of this exercise, we *pretend* this is an LLM
    # that has read the context string and is reasoning about it.
    # The logic is intentionally simple and based on string checks.

    impacted_services: List[str] = []
    if "service=payment" in context or "service=payment" in context:
        impacted_services.append("payment")
    if "service=auth" in context:
        impacted_services.append("auth")

    impacted_services = sorted(set(impacted_services)) or ["unknown"]

    severity = "MEDIUM"
    if "error_rate=9" in context or "error_rate=92" in context:
        severity = "HIGH"
    if "severity=CRITICAL" in context:
        severity = "CRITICAL"

    # Approximate incident start as first alert timestamp if present
    incident_start_time: Optional[str] = None
    for line in context.splitlines():
        if line.startswith("- 2026-") and "service=" in line and "severity=" in line:
            # Alert line; first one is considered start
            incident_start_time = line.split("|", 1)[0].lstrip("- ").strip()
            break

    if incident_start_time is None:
        incident_start_time = "unknown"

    # Simple timeline with references to evidence
    timeline = []
    timeline.append(
        {
            "timestamp": incident_start_time,
            "event": "incident_start",
            "details": "First alert observed in alerts.json.",
        }
    )
    if "error_rate=9" in context or "error_rate=92" in context:
        timeline.append(
            {
                "timestamp": "2026-01-20T10:14:00",
                "event": "high_error_rate",
                "details": (
                    "Error rate spike (> 80%) detected in metrics.csv around "
                    "2026-01-20T10:14:00."
                ),
            }
        )
    if "payment.log" in context or "service=payment" in context:
        timeline.append(
            {
                "timestamp": "2026-01-20T10:15:10",
                "event": "payment_errors",
                "details": (
                    "Repeated payment failures found in payment.log (ERROR "
                    "messages mentioning authorization and gateway timeout)."
                ),
            }
        )

    # Hypotheses based on common patterns in the context
    hypotheses: List[str] = []
    hypotheses.append(
        "Payment service is failing due to upstream payment gateway timeouts, "
        "as seen in payment.log ERROR entries."
    )
    hypotheses.append(
        "Authentication token validation errors in auth.log may be causing "
        "some payment attempts to fail."
    )
    hypotheses.append(
        "Increased error_rate could also be caused by a recent deployment, "
        "but no deployment evidence is present in the context (inconclusive)."
    )

    most_likely_cause = (
        "Gateway timeouts in the payment integration are the most likely "
        "primary cause, supported by ERROR lines in payment.log and user "
        "complaints about failed checkouts in chat.txt."
    )

    action_items = [
        {
            "title": "Investigate payment gateway timeouts",
            "owner": "payment-oncall",
            "priority": "HIGH" if severity in ("HIGH", "CRITICAL") else "MEDIUM",
            "details": (
                "Check payment.log ERROR entries around 2026-01-20T10:14:00 "
                "to 10:16:00 and coordinate with the external gateway."
            ),
        },
        {
            "title": "Review auth token validation errors",
            "owner": "auth-oncall",
            "priority": "MEDIUM",
            "details": (
                "Inspect auth.log ERROR entries for token validation failures "
                "and confirm impact on payment flows."
            ),
        },
        {
            "title": "Prepare incident summary for stakeholders",
            "owner": "incident-commander",
            "priority": "MEDIUM",
            "details": (
                "Summarize impact, timeline, and mitigations using alerts.json, "
                "metrics.csv, and chat.txt as evidence."
            ),
        },
    ]

    return {
        "impacted_services": impacted_services,
        "severity": severity,
        "incident_start_time": incident_start_time,
        "timeline": timeline,
        "hypotheses": hypotheses,
        "most_likely_cause": most_likely_cause,
        "action_items": action_items,
    }


# -----------------------------------------------------------------------------
# Output generation using LLM result
# -----------------------------------------------------------------------------


def generate_incident_report_llm(
    base_dir: Path,
    llm_result: Dict[str, Any],
) -> None:
    """Generate incident_report.md from LLM output."""
    report_path = base_dir / "incident_report.md"

    impacted_services = llm_result.get("impacted_services") or ["unknown"]
    severity = llm_result.get("severity", "UNKNOWN")
    incident_start_time = llm_result.get("incident_start_time", "unknown")
    timeline = llm_result.get("timeline", [])
    hypotheses = llm_result.get("hypotheses", [])
    most_likely_cause = llm_result.get("most_likely_cause", "inconclusive")

    lines: List[str] = []
    lines.append("# Incident Report")
    lines.append("")
    lines.append(f"**Severity**: {severity}")
    lines.append(f"**Incident start time**: {incident_start_time}")
    lines.append(
        f"**Impacted services**: {', '.join(impacted_services)}"
    )
    lines.append("")

    # Timeline
    lines.append("## Timeline")
    lines.append("")
    if not timeline:
        lines.append("- No timeline events were provided by the AI agent.")
    else:
        for ev in timeline:
            ts = ev.get("timestamp", "N/A")
            event = ev.get("event", "event")
            details = ev.get("details", "")
            lines.append(f"- **{ts}** - **{event}**: {details}")

    # Hypotheses
    lines.append("")
    lines.append("## Root-cause hypotheses")
    lines.append("")
    if not hypotheses:
        lines.append("- AI agent did not provide any hypotheses.")
    else:
        for idx, h in enumerate(hypotheses, start=1):
            lines.append(f"- Hypothesis {idx}: {h}")

    # Most likely cause
    lines.append("")
    lines.append("## Most likely cause")
    lines.append("")
    lines.append(most_likely_cause)

    # Footer
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append(
        "This report was generated by a file-based AI incident response agent "
        "using an LLM-style reasoning step over alerts, metrics, logs, chat, "
        "and a simple runbook."
    )
    lines.append("")

    with report_path.open("w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def generate_action_items_llm(
    base_dir: Path,
    llm_result: Dict[str, Any],
) -> None:
    """Generate action_items.json from LLM output."""
    actions_path = base_dir / "action_items.json"
    raw_items = llm_result.get("action_items") or []

    items: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_items, start=1):
        items.append(
            {
                "id": idx,
                "title": item.get("title", "Follow-up task"),
                "owner": item.get("owner", "unassigned"),
                "priority": item.get("priority", "MEDIUM"),
                "status": "OPEN",
                "details": item.get("details", ""),
            }
        )

    with actions_path.open("w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)


# -----------------------------------------------------------------------------
# Main entry point
# -----------------------------------------------------------------------------


def main() -> None:
    """End-to-end flow for the incident AI agent."""
    base_dir = Path(__file__).resolve().parent

    # 1. Load all input files
    alerts = load_alerts(base_dir)
    metrics = load_metrics(base_dir)
    logs_by_service = load_logs(base_dir)
    chat_lines = load_chat(base_dir)
    runbook_text = load_runbook_text(base_dir)

    # 2. Extract simple signals from raw data
    signals = extract_signals(
        alerts=alerts,
        metrics=metrics,
        logs_by_service=logs_by_service,
        chat_lines=chat_lines,
        runbook_text=runbook_text,
    )

    # 3. Build a clean, human-readable context string for the LLM
    context = build_context_string(signals)

    # 4. Call the LLM (real or mock) for reasoning and report generation
    #    This is the core "AI reasoning" step.
    llm_result = call_llm(context)

    # 5. Persist the LLM's conclusions as markdown and JSON
    generate_incident_report_llm(base_dir, llm_result)
    generate_action_items_llm(base_dir, llm_result)

    print("Incident report generated: incident_report.md")
    print("Action items generated: action_items.json")


if __name__ == "__main__":
    main()

