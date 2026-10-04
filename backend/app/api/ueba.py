from typing import List, Dict
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.engines.risk import risk_engine

router = APIRouter(prefix="/ueba", tags=["UEBA / Data Leakage"])

class RiskScoreResponse(BaseModel):
    risk_scores: List[Dict]

@router.get("/risk_scores", response_model=RiskScoreResponse, status_code=200)
async def get_risk_scores(api_key: str = Security(verify_api_key)):
    """
    Returns a ranked list of users and their calculated risk scores based on 
    cross-module correlation of DLP events.
    """
    # Grab all current events from the central store
    all_events = list(EVENT_STORE)
    
    # Calculate dynamic risk scores
    scores = risk_engine.calculate_user_risk_scores(all_events)
    
    return RiskScoreResponse(risk_scores=scores)
