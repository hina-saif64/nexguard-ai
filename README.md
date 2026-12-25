# NexGuard AI

**Intelligent Autonomous Network Security & Compliance Platform — MVP**

NexGuard AI is an early-stage, defensive cybersecurity prototype. It demonstrates event ingestion, transparent risk scoring, event-specific security recommendations, a basic ISO/IEC 27001 control mapping, and an approval-gated response workflow.

> **Important:** This is a prototype, not a production security product, certified compliance tool, SIEM replacement, or autonomous response system. It does not sniff traffic, scan networks, block IPs, isolate endpoints, or make changes to infrastructure. Risk scores and control mappings are illustrative and require validation by qualified security and compliance professionals.

## Features

- FastAPI REST API and browser dashboard
- Security event ingestion with API-key protection
- Explainable, deterministic risk scoring
- Event-specific triage recommendations
- Initial ISO/IEC 27001:2022 control associations
- Proposed-response workflow with human approval
- SQLite persistence
- Docker support and automated tests

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1

pip install -r requirements.txt
export NEXGUARD_API_KEY="replace-with-a-long-random-secret"
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. The interactive API docs are at http://127.0.0.1:8000/docs.

On Windows, set the key with:
```powershell
$env:NEXGUARD_API_KEY="replace-with-a-long-random-secret"
```

## Docker

```bash
cp .env.example .env
# Edit .env and set a strong NEXGUARD_API_KEY
# For Docker, set DATABASE_URL=sqlite:////data/nexguard.db
docker compose up --build
```

Open http://localhost:8000.

## Example event ingestion

```bash
curl -X POST http://localhost:8000/api/events \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: replace-with-a-long-random-secret" \\
  -d '{
    "source_ip": "198.51.100.23",
    "destination_ip": "10.0.0.12",
    "event_type": "brute_force",
    "severity": "high",
    "description": "Repeated failed authentication attempts",
    "evidence": {
      "external_exposure": true,
      "asset_criticality": "high"
    }
  }'
```

The `198.51.100.0/24` range is reserved for documentation examples; replace it only with addresses from systems you are authorised to monitor.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Health check |
| POST | `/api/events` | Ingest a security event (API key required) |
| GET | `/api/events` | List recent events |
| GET | `/api/summary` | Dashboard metrics |
| POST | `/api/events/{id}/propose-action` | Create a proposed action (API key required) |
| POST | `/api/actions/{id}/approval` | Record human approval/rejection (API key required) |
| GET | `/api/actions` | List proposed actions |

## Risk scoring

The initial score is a transparent rule-based baseline, not a trained AI model:

- Severity: low 15, medium 35, high 65, critical 85
- Event-type adjustment: port scan +15, brute force +25, malware indicator +30, data exfiltration +35, suspicious login +15
- External exposure: +10
- High-criticality asset: +10
- Maximum: 100

Tune and validate these rules against a representative, labelled dataset before relying on them.

## Compliance mapping

The initial mappings are illustrative associations to selected ISO/IEC 27001:2022 controls. They do not establish conformity, certification, or legal compliance. Validate control applicability, wording, evidence requirements and framework licensing before commercial use.

## Development roadmap

1. Add schema validation and tenant-aware identity/access management.
2. Add supported Zeek/Suricata event adapters for environments you are authorised to monitor.
3. Add asset inventory and context-aware risk enrichment.
4. Add tested, versioned control mappings with evidence provenance.
5. Evaluate ML-assisted anomaly detection on documented datasets and publish evaluation methodology.
6. Add signed audit records, secrets management, rate limiting, retention controls and security testing.
7. Integrate response systems only through narrowly scoped connectors, dry-run mode, explicit approval, rollback and immutable audit logging.

## Security and production limitations

Before production use, add at minimum:
- Managed secrets and key rotation; never use the development API key.
- Authentication, role-based authorisation and tenant isolation.
- TLS termination, rate limiting, request-size limits and input validation.
- Database backups, migrations, retention and deletion workflows.
- Audit integrity and monitoring.
- Threat modelling, dependency scanning, penetration testing and incident response procedures.
- Data protection assessment and lawful basis for processing relevant telemetry.
- Human review for high-impact actions.

## Tests

```bash
pytest -q
```

## Suggested GitHub repository description

NexGuard AI is a defensive cybersecurity MVP demonstrating explainable network-event risk scoring, threat triage recommendations, ISO/IEC 27001 control associations and human-approved response workflows.

## Licence

MIT. Review this licence choice and all third-party dependency and framework terms before commercial distribution.
