from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api import events, genai, cloud, mobile, discovery, email, ueba, ocr, policies, policy_engine, edm, auth, platform

app = FastAPI(
    title="AepttasShield Backend",
    description="Enterprise DLP Event Ingestion API",
    version="1.0.0"
)

# Configure CORS for future web dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount the API routers
app.include_router(events.router, prefix="/api/v1")
app.include_router(genai.router, prefix="/api/v1")
app.include_router(cloud.router, prefix="/api/v1")
app.include_router(mobile.router, prefix="/api/v1")
app.include_router(discovery.router, prefix="/api/v1")
app.include_router(email.router, prefix="/api/v1")
app.include_router(ueba.router, prefix="/api/v1")
app.include_router(ocr.router, prefix="/api/v1")
app.include_router(policies.router, prefix="/api/v1")
app.include_router(policy_engine.router, prefix="/api/v1")
app.include_router(edm.router, prefix="/api/v1")
app.include_router(auth.router, prefix="/api/v1")
app.include_router(platform.router, prefix="/api/v1")

@app.get("/health")
async def health_check():
    return {"status": "healthy"}
