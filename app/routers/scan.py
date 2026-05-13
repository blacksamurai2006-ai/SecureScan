import json
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from app.database import get_db
from app import models, schemas
from app.core.security import get_current_user
from app.services.scanner import scan_site

router = APIRouter(tags=["scan"])


@router.post("/scan", response_model=schemas.ScanReportOut, status_code=status.HTTP_201_CREATED)
def run_scan(
    scan_request: schemas.ScanRequest,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    url = scan_request.url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    scan_data = scan_site(url)

    report = models.ScanReport(
        url=url,
        score=scan_data["score"],
        issues=json.dumps(scan_data["issues"]),
        recommendations=json.dumps(scan_data["recommendations"]),
        raw_data=json.dumps(scan_data),
        user_id=current_user.id
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    return _serialize_report(report)


@router.get("/report/{report_id}", response_model=schemas.ScanReportOut)
def get_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    report = db.query(models.ScanReport).filter(
        models.ScanReport.id == report_id,
        models.ScanReport.user_id == current_user.id
    ).first()

    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )

    return _serialize_report(report)


@router.get("/reports", response_model=List[schemas.ScanReportOut])
def get_my_reports(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    reports = db.query(models.ScanReport).filter(
        models.ScanReport.user_id == current_user.id
    ).order_by(models.ScanReport.created_at.desc()).all()

    return [_serialize_report(r) for r in reports]


def _serialize_report(report: models.ScanReport) -> dict:
    return {
        "id": report.id,
        "url": report.url,
        "score": report.score,
        "issues": json.loads(report.issues),
        "recommendations": json.loads(report.recommendations),
        "raw_data": json.loads(report.raw_data),
        "created_at": report.created_at,
        "user_id": report.user_id,
    }
