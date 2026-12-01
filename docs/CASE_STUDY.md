# Case study: explainable threat detection with bounded AI summaries

## Problem

Security analysts frequently switch between fragmented log formats (SSH/auth, web server logs, firewall events, JSON/CSV feeds), high false-positive alerts, and opaque black-box scores that fail to explain why an event is risky or which concrete evidence triggered an escalation.

## Users and outcome

Security operations analysts ingest normalized telemetry, inspect deterministic detection findings and MITRE ATT&CK mappings, review historical anomaly signals and timeline evidence, and make human-approved triage decisions before any enforcement action. Optional AI narratives remain bounded, schema-validated, and strictly subordinate to deterministic evidence.

## Engineering decisions

- **Canonical ingestion contract:** JSON, CSV, auth, web, and firewall records normalize into a single typed schema while preserving raw payload context.
- **Deterministic detection & scoring:** Brute-force bursts, post-failure logins, port scans, and high-rate web patterns compute reproducible 0–100 risk scores with explicit contributing evidence.
- **Bounded, optional AI:** Analyst summaries use deterministic fallback templates when no model provider is active, preventing hallucinated detections or uncontrolled side effects.
- **Full-stack separation & hardening:** FastAPI owns validation, RBAC API keys, rate limits, host/CORS guards, and PostgreSQL/SQLite persistence; React 19 + TypeScript renders the guided investigation UI.

## Evidence

The repository includes 110+ backend tests (with an >= 85% coverage gate), frontend CI checks, CodeQL SAST analysis, secret scanning, release validation (`test_portfolio_docs.py` and `test_release_metadata.py`), Docker setup, `v1.0.0` tagged release, and an interactive GitHub Pages demo.

## Boundary

All telemetry records, hosts, IP indicators, and alerts are synthetic. Production SOC deployment would require managed enterprise IdP/SSO authentication, immutable SIEM forwarding, tuned threat-intelligence feeds, secret rotation, and SOC escalation runbooks.
