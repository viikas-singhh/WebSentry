"""
API routes for SECORA Scanner Service.
"""

from fastapi import APIRouter, BackgroundTasks, HTTPException, status
from ..models.schemas import (
    ScanStartRequest,
    ScanStartResponse,
    ScanStatusResponse,
    ScanResultsResponse,
    ScanStatus,
)
from ..core.engine import ScanEngine
from ..config import settings

router = APIRouter(tags=["scanner"])
engine = ScanEngine()


@router.post("/scan/start", response_model=ScanStartResponse)
async def start_scan(request: ScanStartRequest, background_tasks: BackgroundTasks):
    """
    Accepts target URL and enqueues automated security scan.
    Runs asynchronously via background task system.
    """
    existing_job = engine.get_job(request.scan_id)
    if existing_job and existing_job.status in (ScanStatus.RUNNING, ScanStatus.QUEUED):
        return ScanStartResponse(
            scan_id=request.scan_id,
            status=existing_job.status,
            target_url=request.target_url,
            message="Scan is already actively executing.",
        )

    # Allow private targets if server config permits or request explicitly specifies and server config allows
    allow_private = request.allow_private or settings.ALLOW_PRIVATE_TARGETS

    job = engine.create_job(
        scan_id=request.scan_id,
        target_url=request.target_url,
        scan_profile=request.scan_profile,
        environment=request.environment,
        allow_private=allow_private,
    )

    background_tasks.add_task(engine.execute_scan, job)

    return ScanStartResponse(
        scan_id=job.scan_id,
        status=ScanStatus.QUEUED,
        target_url=job.target_url,
        message="Scan successfully enqueued.",
    )


@router.post("/scan/sync", response_model=ScanResultsResponse)
async def run_scan_sync(request: ScanStartRequest):
    """
    Runs scan synchronously and returns complete results immediately upon completion.
    """
    allow_private = request.allow_private or settings.ALLOW_PRIVATE_TARGETS
    job = engine.create_job(
        scan_id=request.scan_id,
        target_url=request.target_url,
        scan_profile=request.scan_profile,
        environment=request.environment,
        allow_private=allow_private,
    )
    await engine.execute_scan(job)
    return job.to_results_response()


@router.get("/scan/{scan_id}/status", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: str):
    """
    Retrieves current progress and status for an ongoing or completed scan.
    """
    job = engine.get_job(scan_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job '{scan_id}' not found.",
        )
    return job.to_status_response()


@router.get("/scan/{scan_id}/results", response_model=ScanResultsResponse)
async def get_scan_results(scan_id: str):
    """
    Retrieves complete results and findings for a finished scan.
    """
    job = engine.get_job(scan_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job '{scan_id}' not found.",
        )
    return job.to_results_response()
