"""Lightweight, explainable network log anomaly detection for SENTINEL X.

The analyser only processes logs that the user uploads or the bundled synthetic
demonstration file. It does not scan, intercept, or monitor any network.
"""

from __future__ import annotations

import csv
import io
import math
import re
from collections import Counter

try:  # Pandas is used only for convenient CSV parsing when available.
    import pandas as pd
except ImportError:  # pragma: no cover - fallback path
    pd = None

try:
    from sklearn.ensemble import IsolationForest
except ImportError:  # pragma: no cover - fallback path
    IsolationForest = None


MAX_ROWS = 5000
MAX_FILE_BYTES = 2 * 1024 * 1024

COMMON_PORTS = {
    20, 21, 22, 25, 53, 67, 68, 80, 110, 123, 143, 161, 389, 443, 445, 465,
    587, 993, 995, 1433, 1521, 3306, 5432, 6379, 8080, 8443, 9200, 27017,
}

HIGH_RISK_PORTS = {
    23, 111, 512, 513, 514, 135, 137, 138, 139, 445, 1433, 2323, 2375, 2376,
    4444, 4899, 5555, 5900, 6667, 31337, 1337, 6660, 9001,
}

COLUMN_ALIASES = {
    "timestamp": ["timestamp", "time", "datetime", "date", "event_time"],
    "source_ip": ["source_ip", "src_ip", "src", "source", "source_address", "sourceaddress"],
    "destination_ip": [
        "destination_ip", "dest_ip", "dst_ip", "dst", "destination",
        "destination_address", "destinationaddress",
    ],
    "destination_port": [
        "destination_port", "dest_port", "dst_port", "port", "dport",
        "destinationport",
    ],
    "protocol": ["protocol", "proto"],
    "bytes": [
        "bytes", "byte_count", "bytecount", "bytes_sent", "bytessent",
        "bytes_total", "bytestotal", "length", "size",
    ],
    "duration": [
        "duration", "duration_seconds", "durationseconds", "elapsed",
        "elapsed_seconds", "seconds", "time_ms",
    ],
}

REASON_LABELS = {
    "traffic_volume": "Unusual traffic volume",
    "connection_frequency": "Abnormal connection frequency",
    "unusual_port": "Unusual destination port",
    "duration": "Unusual connection duration",
    "multivariate": "Multivariate outlier (Isolation Forest)",
}


def _normalize_column(name: object) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")


def _to_float(value: object) -> float | None:
    if value is None:
        return None
    text = str(value).strip().replace(",", "")
    if not text:
        return None
    try:
        number = float(text)
    except (TypeError, ValueError):
        return None
    if math.isnan(number) or math.isinf(number):
        return None
    return number


def _to_int(value: object) -> int | None:
    number = _to_float(value)
    if number is None:
        return None
    try:
        return int(number)
    except (OverflowError, ValueError):
        return None


def _quartiles(values: list[float]) -> tuple[float, float, float]:
    ordered = sorted(values)
    n = len(ordered)

    def quantile(p: float) -> float:
        position = (n - 1) * p
        low = int(math.floor(position))
        high = int(math.ceil(position))
        if low == high:
            return ordered[low]
        return ordered[low] + (ordered[high] - ordered[low]) * (position - low)

    return quantile(0.25), quantile(0.5), quantile(0.75)


def _upper_outlier(values: list[float], multiplier: float = 3.0) -> float | None:
    if len(values) < 8:
        return None
    q1, _median, q3 = _quartiles(values)
    iqr = q3 - q1
    if iqr <= 0:
        return None
    return q3 + multiplier * iqr


def _load_records(content: bytes) -> list[dict]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = content.decode("latin-1", errors="replace")

    if not text.strip():
        raise ValueError("The CSV file is empty.")

    if pd is not None:
        try:
            frame = pd.read_csv(io.StringIO(text), nrows=MAX_ROWS + 1)
        except Exception as exc:
            raise ValueError(
                "Could not parse the CSV file. Check that it is comma-separated and well formed."
            ) from exc
        if len(frame) > MAX_ROWS:
            raise ValueError(f"CSV contains more than {MAX_ROWS} rows. Split the log first.")
        if frame.empty:
            raise ValueError("The CSV file contains no data rows.")
        frame.columns = [_normalize_column(column) for column in frame.columns]
        records = frame.to_dict(orient="records")
        return [{str(key): value for key, value in row.items()} for row in records]

    try:
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            raise ValueError("The CSV file has no header row.")
        records = []
        for index, raw in enumerate(reader):
            if index >= MAX_ROWS:
                raise ValueError(f"CSV contains more than {MAX_ROWS} rows. Split the log first.")
            records.append(
                {
                    _normalize_column(key): value
                    for key, value in raw.items()
                    if key is not None
                }
            )
    except csv.Error as exc:
        raise ValueError("Could not parse the CSV file. Check its format.") from exc

    if not records:
        raise ValueError("The CSV file contains no data rows.")
    return records


def _resolve_columns(records: list[dict]) -> tuple[dict[str, str], list[str]]:
    columns = set()
    for record in records:
        columns.update(record.keys())

    resolved: dict[str, str] = {}
    for field, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in columns:
                resolved[field] = alias
                break
    return resolved, sorted(columns)


def _prepare_events(records: list[dict], columns: dict[str, str]) -> tuple[list[dict], int]:
    required = ["source_ip", "destination_port", "bytes"]
    missing = [field for field in required if field not in columns]
    if missing:
        readable = ", ".join(field.replace("_", " ") for field in missing)
        raise ValueError(
            f"Missing required column(s): {readable}. "
            "Expected headers include source_ip, destination_port, and bytes."
        )

    events: list[dict] = []
    skipped = 0
    for index, record in enumerate(records, start=1):
        port = _to_int(record.get(columns["destination_port"]))
        byte_count = _to_float(record.get(columns["bytes"]))
        if port is None or byte_count is None or byte_count < 0:
            skipped += 1
            continue
        if port < 0 or port > 65535:
            skipped += 1
            continue

        source = str(record.get(columns["source_ip"], "") or "").strip() or "unknown"
        destination = ""
        if "destination_ip" in columns:
            destination = str(record.get(columns["destination_ip"], "") or "").strip()
        protocol = ""
        if "protocol" in columns:
            protocol = str(record.get(columns["protocol"], "") or "").strip().upper()
        timestamp = ""
        if "timestamp" in columns:
            timestamp = str(record.get(columns["timestamp"], "") or "").strip()
        duration = None
        if "duration" in columns:
            duration = _to_float(record.get(columns["duration"]))
            if duration is not None and duration < 0:
                duration = None

        events.append(
            {
                "row": index,
                "timestamp": timestamp,
                "source_ip": source,
                "destination_ip": destination,
                "port": port,
                "protocol": protocol,
                "bytes": byte_count,
                "duration": duration if duration is not None else 0.0,
            }
        )

    if len(events) < 5:
        raise ValueError(
            "Not enough valid rows to analyse. At least 5 rows with numeric "
            "destination_port and bytes values are required."
        )
    return events, skipped


def _run_isolation_forest(events: list[dict], source_counts: Counter, port_counts: Counter) -> list[float]:
    if IsolationForest is None or len(events) < 20:
        return []

    features = []
    for event in events:
        duration = max(0.0, float(event["duration"]))
        features.append(
            [
                math.log1p(max(0.0, event["bytes"])),
                math.log1p(duration),
                math.log1p(source_counts[event["source_ip"]]),
                math.log1p(port_counts[event["port"]]),
                1.0 if event["port"] not in COMMON_PORTS else 0.0,
                min(event["port"], 65535) / 65535.0,
            ]
        )

    model = IsolationForest(
        n_estimators=120,
        contamination=0.08,
        random_state=42,
    )
    predictions = model.fit_predict(features)
    decision = model.decision_function(features)
    return [
        float(decision[index]) if predictions[index] == -1 else 0.0
        for index in range(len(events))
    ]


def analyze_csv(content: bytes) -> dict:
    """Analyse CSV bytes and return an explainable anomaly summary."""
    if not content:
        raise ValueError("The uploaded CSV file is empty.")
    if len(content) > MAX_FILE_BYTES:
        raise ValueError("CSV file is too large. The maximum size is 2 MB.")

    records = _load_records(content)
    columns, available_columns = _resolve_columns(records)
    events, skipped = _prepare_events(records, columns)

    byte_logs = [math.log1p(max(0.0, event["bytes"])) for event in events]
    byte_upper = _upper_outlier(byte_logs)
    byte_threshold = math.expm1(byte_upper) if byte_upper is not None else None

    duration_logs = [
        math.log1p(max(0.0, event["duration"]))
        for event in events
        if event["duration"] > 0
    ]
    duration_upper = _upper_outlier(duration_logs)
    duration_threshold = math.expm1(duration_upper) if duration_upper is not None else None

    source_counts = Counter(event["source_ip"] for event in events)
    port_counts = Counter(event["port"] for event in events)

    count_values = list(source_counts.values())
    frequency_threshold = None
    if len(count_values) >= 8:
        mean_count = sum(count_values) / len(count_values)
        variance = sum((value - mean_count) ** 2 for value in count_values) / len(count_values)
        std_count = math.sqrt(variance)
        if std_count > 0:
            frequency_threshold = max(8, math.ceil(mean_count + 2.0 * std_count))

    isolation_scores = _run_isolation_forest(events, source_counts, port_counts)

    flagged: list[dict] = []
    high_severity_count = 0

    for index, event in enumerate(events):
        reasons: list[dict] = []
        severity = 0

        if byte_upper is not None and byte_threshold is not None:
            if byte_logs[index] > byte_upper:
                severity = max(severity, 1)
                if event["bytes"] > byte_threshold * 8 or event["bytes"] >= 5_000_000:
                    severity = 2
                reasons.append(
                    {
                        "type": "traffic_volume",
                        "text": (
                            f"Traffic volume {int(event['bytes']):,} bytes exceeds the "
                            f"robust upper bound of about {int(byte_threshold):,} bytes."
                        ),
                    }
                )

        if (
            frequency_threshold is not None
            and source_counts[event["source_ip"]] >= frequency_threshold
        ):
            severity = max(severity, 1)
            reasons.append(
                {
                    "type": "connection_frequency",
                    "text": (
                        f"Source {event['source_ip']} appears "
                        f"{source_counts[event['source_ip']]} times "
                        f"(threshold {frequency_threshold})."
                    ),
                }
            )

        if event["port"] not in COMMON_PORTS:
            severity = max(severity, 1)
            if event["port"] in HIGH_RISK_PORTS:
                severity = 2
            reasons.append(
                {
                    "type": "unusual_port",
                    "text": (
                        f"Destination port {event['port']} is outside the common "
                        "service-port baseline."
                    ),
                }
            )

        if (
            duration_upper is not None
            and duration_threshold is not None
            and event["duration"] > 0
            and math.log1p(event["duration"]) > duration_upper
        ):
            severity = max(severity, 1)
            if event["duration"] > max(300.0, duration_threshold * 8):
                severity = 2
            reasons.append(
                {
                    "type": "duration",
                    "text": (
                        f"Connection lasted {event['duration']:.1f} seconds, above the "
                        f"robust upper bound of about {duration_threshold:.1f} seconds."
                    ),
                }
            )

        if isolation_scores and isolation_scores[index] != 0.0:
            reasons.append(
                {
                    "type": "multivariate",
                    "text": (
                        "Isolation Forest found an unusual combination of volume, "
                        "frequency, port, and duration features."
                    ),
                }
            )

        if reasons:
            if severity == 2:
                high_severity_count += 1
            flagged.append(
                {
                    "row": event["row"],
                    "timestamp": event["timestamp"],
                    "source_ip": event["source_ip"],
                    "destination_ip": event["destination_ip"],
                    "port": event["port"],
                    "protocol": event["protocol"],
                    "bytes": int(event["bytes"]),
                    "duration": round(event["duration"], 2),
                    "severity": severity,
                    "reasons": reasons,
                    "isolation_score": round(isolation_scores[index], 4)
                    if isolation_scores
                    else None,
                }
            )

    flagged.sort(
        key=lambda item: (
            -item["severity"],
            -(item["isolation_score"] or 0),
            -item["bytes"],
        )
    )

    total = len(events)
    anomalous = len(flagged)
    normal = total - anomalous
    ratio = anomalous / total if total else 0.0

    if high_severity_count:
        classification = "High Risk"
        risk_score = min(
            100,
            65 + min(20, high_severity_count * 4) + min(15, round(ratio * 100)),
        )
    elif anomalous:
        classification = "Suspicious"
        risk_score = min(64, 30 + min(30, round(ratio * 200)))
    else:
        classification = "Safe"
        risk_score = 5

    reason_counts = Counter()
    for item in flagged:
        for reason in item["reasons"]:
            reason_counts[reason["type"]] += 1

    reasons_summary = [
        {"label": REASON_LABELS[key], "count": count}
        for key, count in reason_counts.most_common()
    ]

    method = (
        "statistical baseline + Isolation Forest"
        if isolation_scores
        else "statistical baseline"
    )

    if anomalous:
        explanation = (
            f"Analysed {total:,} events using a {method}. {anomalous:,} event(s) "
            f"({ratio * 100:.1f}%) were flagged, including {high_severity_count} "
            "high-severity event(s). Results describe statistical outliers in the "
            "uploaded log and are not proof of an attack."
        )
    else:
        explanation = (
            f"Analysed {total:,} events using a {method}. No statistical anomalies "
            "were detected. This does not guarantee that the log is free of threats."
        )

    precautions = [
        "Correlate flagged events with endpoint, authentication, and firewall logs before acting.",
        "Confirm that this log covers only systems you are authorised to analyse.",
        "If a high-risk port or large transfer is unexpected, isolate the affected host and investigate.",
    ]
    if classification == "Safe":
        precautions = [
            "Continue monitoring; a clean statistical result is not a complete security review.",
            "Tune the baseline if this log is not representative of normal activity.",
        ]

    note = (
        "Only authorised or synthetic logs should be analysed. This tool performs "
        "offline statistical analysis and does not scan or monitor networks."
    )
    if skipped:
        note += f" {skipped} row(s) with missing or invalid values were skipped."
    if IsolationForest is None:
        note += " Isolation Forest was unavailable, so the statistical fallback was used."
    if pd is None:
        note += " Pandas was unavailable; the built-in CSV reader was used."

    return {
        "module": "network",
        "risk_score": int(risk_score),
        "classification": classification,
        "total_events": total,
        "normal_events": normal,
        "anomalous_events": anomalous,
        "high_severity_events": high_severity_count,
        "reasons_summary": reasons_summary,
        "flagged_events": flagged[:20],
        "flagged_events_total": anomalous,
        "method": method,
        "explanation": explanation,
        "precautions": precautions,
        "note": note,
        "meta": {
            "columns": available_columns,
            "skipped_rows": skipped,
            "isolation_forest": bool(isolation_scores),
            "used_pandas": pd is not None,
        },
    }
