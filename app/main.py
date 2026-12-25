from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Text, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./nexguard.db")
API_KEY = os.getenv("NEXGUARD_API_KEY", "dev-only-change-me")
BASE_DIR = Path(__file__).resolve().parent.parent
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    source_ip = Column(String(64), nullable=False)
    destination_ip = Column(String(64), nullable=False)
    event_type = Column(String(80), nullable=False)
    severity = Column(String(20), default="medium")
    description = Column(Text, default="")
    risk_score = Column(Float, default=0)
    status = Column(String(30), default="open")
    evidence = Column(Text, default="{}")

class Action(Base):
    __tablename__ = "actions"
    id = Column(Integer, primary_key=True)
    event_id = Column(Integer, nullable=False)
    action_type = Column(String(80), nullable=False)
    rationale = Column(Text, default="")
    approved = Column(Boolean, default=False)
    executed = Column(Boolean, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class EventIn(BaseModel):
    source_ip: str = Field(min_length=3, max_length=64)
    destination_ip: str = Field(min_length=3, max_length=64)
    event_type: str = Field(min_length=2, max_length=80)
    severity: str = "medium"
    description: str = ""
    evidence: dict[str, Any] = {}

class ApprovalIn(BaseModel):
    approved: bool

Base.metadata.create_all(bind=engine)
app = FastAPI(title="NexGuard AI", version="0.1.0", description="Defensive network security and compliance intelligence MVP")
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

SEVERITY_POINTS = {"low": 15, "medium": 35, "high": 65, "critical": 85}
RISKY_TYPES = {"port_scan": 15, "brute_force": 25, "malware_indicator": 30, "data_exfiltration": 35, "suspicious_login": 15}

def score_event(payload: EventIn) -> float:
    score = SEVERITY_POINTS.get(payload.severity.lower(), 35)
    score += RISKY_TYPES.get(payload.event_type.lower(), 0)
    # Evidence flags are intentionally transparent and deterministic for this MVP.
    if payload.evidence.get("external_exposure") is True:
        score += 10
    if payload.evidence.get("asset_criticality") == "high":
        score += 10
    return float(min(score, 100))

def controls_for(event_type: str) -> list[dict[str, str]]:
    common = [
        {"framework": "ISO/IEC 27001:2022", "control": "8.16", "name": "Monitoring activities"},
        {"framework": "ISO/IEC 27001:2022", "control": "5.25", "name": "Assessment and decision on information security events"},
    ]
    mappings = {
        "port_scan": [{"framework": "ISO/IEC 27001:2022", "control": "8.20", "name": "Networks security"}],
        "brute_force": [{"framework": "ISO/IEC 27001:2022", "control": "8.5", "name": "Secure authentication"}],
        "malware_indicator": [{"framework": "ISO/IEC 27001:2022", "control": "8.7", "name": "Protection against malware"}],
        "data_exfiltration": [{"framework": "ISO/IEC 27001:2022", "control": "8.12", "name": "Data leakage prevention"}],
        "suspicious_login": [{"framework": "ISO/IEC 27001:2022", "control": "8.5", "name": "Secure authentication"}],
    }
    return common + mappings.get(event_type.lower(), [])

def recommendation(event: Event) -> str:
    suggestions = {
        "port_scan": "Review source reputation and exposed services; consider a firewall rule after analyst validation.",
        "brute_force": "Review authentication logs, enforce MFA, and consider rate limiting or temporary account protection.",
        "malware_indicator": "Isolate the affected endpoint using approved EDR procedures and preserve forensic evidence.",
        "data_exfiltration": "Investigate outbound volume and destination; follow incident response and data-breach assessment procedures.",
        "suspicious_login": "Verify user activity, review MFA events, and revoke sessions if compromise is confirmed.",
    }
    return suggestions.get(event.event_type.lower(), "Triage the event, validate supporting evidence, and follow the organisation's incident response process.")

def require_key(x_api_key: str | None):
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Missing or invalid API key")

@app.get("/", response_class=HTMLResponse)
def home():
    return (BASE_DIR / "static" / "index.html").read_text()

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "NexGuard AI", "version": "0.1.0"}

@app.post("/api/events")
def ingest_event(payload: EventIn, x_api_key: str | None = Header(default=None)):
    require_key(x_api_key)
    db = SessionLocal()
    try:
        event = Event(
            source_ip=payload.source_ip, destination_ip=payload.destination_ip,
            event_type=payload.event_type.lower(), severity=payload.severity.lower(),
            description=payload.description, risk_score=score_event(payload),
            evidence=json.dumps(payload.evidence)
        )
        db.add(event); db.commit(); db.refresh(event)
        return {"id": event.id, "risk_score": event.risk_score, "status": event.status,
                "recommendation": recommendation(event),
                "compliance_controls": controls_for(event.event_type)}
    finally:
        db.close()

@app.get("/api/events")
def list_events(limit: int = 100):
    db = SessionLocal()
    try:
        rows = db.query(Event).order_by(Event.timestamp.desc()).limit(min(max(limit, 1), 500)).all()
        return [{"id": e.id, "timestamp": e.timestamp.isoformat(), "source_ip": e.source_ip,
                 "destination_ip": e.destination_ip, "event_type": e.event_type,
                 "severity": e.severity, "description": e.description, "risk_score": e.risk_score,
                 "status": e.status, "recommendation": recommendation(e),
                 "compliance_controls": controls_for(e.event_type)} for e in rows]
    finally:
        db.close()

@app.get("/api/summary")
def summary():
    db = SessionLocal()
    try:
        events = db.query(Event).all()
        return {"total_events": len(events), "open_events": sum(e.status == "open" for e in events),
                "high_risk_events": sum(e.risk_score >= 70 for e in events),
                "average_risk": round(sum(e.risk_score for e in events) / len(events), 1) if events else 0,
                "pending_actions": db.query(Action).filter(Action.approved == False).count()}
    finally:
        db.close()

@app.post("/api/events/{event_id}/propose-action")
def propose_action(event_id: int, x_api_key: str | None = Header(default=None)):
    require_key(x_api_key)
    db = SessionLocal()
    try:
        event = db.query(Event).filter(Event.id == event_id).first()
        if not event: raise HTTPException(404, "Event not found")
        action = Action(event_id=event.id, action_type="analyst_review_and_containment",
                        rationale=recommendation(event))
        db.add(action); db.commit(); db.refresh(action)
        return {"action_id": action.id, "event_id": event.id, "approved": False,
                "executed": False, "message": "Action proposed. Human approval is required."}
    finally:
        db.close()

@app.post("/api/actions/{action_id}/approval")
def approve_action(action_id: int, payload: ApprovalIn, x_api_key: str | None = Header(default=None)):
    require_key(x_api_key)
    db = SessionLocal()
    try:
        action = db.query(Action).filter(Action.id == action_id).first()
        if not action: raise HTTPException(404, "Action not found")
        action.approved = payload.approved
        # This MVP never changes firewall, endpoint, or account state. "Executed" means
        # the approval workflow was recorded, not that a real-world response was performed.
        action.executed = False
        db.commit()
        return {"action_id": action.id, "approved": action.approved, "executed": False,
                "message": "Approval recorded; no network changes were made."}
    finally:
        db.close()

@app.get("/api/actions")
def list_actions():
    db = SessionLocal()
    try:
        return [{"id": a.id, "event_id": a.event_id, "action_type": a.action_type,
                 "rationale": a.rationale, "approved": a.approved, "executed": a.executed,
                 "created_at": a.created_at.isoformat()} for a in db.query(Action).order_by(Action.id.desc()).limit(100).all()]
    finally:
        db.close()
