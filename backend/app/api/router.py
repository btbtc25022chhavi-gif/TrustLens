
from fastapi import APIRouter

from app.modules.health.routes import router as health_router
from app.modules.auth.routes import router as auth_router
from app.modules.investigations.routes import (
    router as investigations_router,
)


api_router = APIRouter()

api_router.include_router(health_router)
api_router.include_router(auth_router, prefix="/api/v1")
api_router.include_router(
    investigations_router,
    prefix="/api/v1",
)
