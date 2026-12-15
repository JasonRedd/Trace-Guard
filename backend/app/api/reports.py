"""Incident report API.

GET /api/reports/incident      one JSON report from the current data
GET /api/reports/incident.md   the same report as a Markdown document

Both routes read only and only cover the caller's organisation. See
``app/reports.py`` for the data and the Markdown layout.
"""

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from ..auth import AuthContext, get_auth_context
from ..database import get_db
from ..reports import build_incident_report, render_markdown

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/incident")
def incident_report(
    auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> dict:
    """Build the incident report of the caller's organisation as JSON."""
    return build_incident_report(db, auth.org.id)


@router.get("/incident.md", response_class=PlainTextResponse)
def incident_report_markdown(
    auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> PlainTextResponse:
    """Return the same report as a plain Markdown document."""
    report = build_incident_report(db, auth.org.id)
    return PlainTextResponse(
        render_markdown(report),
        media_type="text/markdown; charset=utf-8",
    )
