from fastapi import FastAPI
from app.api.router import api_router

app = FastAPI(
    title="TrustLens API",
    description="AI-powered digital trust platform",
    version="1.0.0"
)

app.include_router(api_router)


@app.get("/")
def home():
    return {
        "message": "Welcome to TrustLens API",
        "status": "running"
    }