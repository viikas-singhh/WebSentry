"""
WebSentry Scanner Service Entrypoint.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .api.routes import router
from .core.engine import ALL_CHECKS
from .config import settings

app = FastAPI(
    title="WebSentry Security Scanner API",
    version="1.2.0",
    description="Automated Web Security Assessment Engine for WebSentry.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


@app.get("/health")
async def health_check():
    return {
        "status": "HEALTHY",
        "service": "websentry-scanner",
        "version": "1.2.0",
        "registered_checks": len(ALL_CHECKS),
        "allow_private_targets": settings.ALLOW_PRIVATE_TARGETS,
    }


@app.get("/")
async def root():
    return {
        "name": "WebSentry Scanner Engine",
        "status": "ONLINE",
        "checks_count": len(ALL_CHECKS),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=False)
