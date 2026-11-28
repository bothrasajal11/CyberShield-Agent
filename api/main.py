
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from src.detection.risk_alert import run_security_pipeline
from src.detection.alert_history import get_alert_history

from src.monitoring.event_manager import submit_monitoring_event
from src.monitoring.event_processor import process_monitoring_event


app = FastAPI(
    title="CyberShield Agent API",
    description="Phishing detection, monitoring, and security investigation API",
    version="1.1.0",
)


class URLRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=1,
        description="Website URL to analyze",
    )


class MonitoringEventRequest(BaseModel):
    event_type: str = Field(
        ...,
        min_length=1,
        description="Type of security event",
    )

    source: str = Field(
        ...,
        min_length=1,
        description="Source of the monitoring event",
    )

    details: dict = Field(
        default_factory=dict,
        description="Additional event information",
    )


@app.get("/")
def home():
    return {
        "message": "CyberShield Agent API is running",
        "status": "active",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberShield Agent",
    }


@app.post("/analyze-url")
def analyze_website(request: URLRequest):

    user_url = request.url.strip()
    parsed_url = urlparse(user_url)

    if (
        parsed_url.scheme not in ("http", "https")
        or not parsed_url.hostname
    ):
        raise HTTPException(
            status_code=400,
            detail="Please provide a valid HTTP or HTTPS URL.",
        )

    try:
        result = run_security_pipeline(user_url)

        return {
            "message": "URL analysis completed",
            **result,
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {str(error)}",
        )


@app.get("/alert-history")
def alert_history():

    alerts = get_alert_history()

    return {
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


@app.post("/monitoring-event")
def receive_monitoring_event(
    request: MonitoringEventRequest,
):

    try:
        # Step 1: Receive and save the event
        event = submit_monitoring_event(
            event_type=request.event_type.strip(),
            source=request.source.strip(),
            details=request.details,
        )

        # Step 2: Investigate and generate recommendations
        result = process_monitoring_event(event)

        return {
            "message": "Monitoring event processed successfully",
            "event": event,
            "processing_result": result,
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Monitoring event processing failed: {str(error)}",
        )
