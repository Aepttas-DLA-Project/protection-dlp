from typing import Dict, List
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import verify_api_key
from app.engines.detector import engine

router = APIRouter(prefix="/policies", tags=["Endpoint Policy Sync"])

class PolicySyncResponse(BaseModel):
    version: str
    rules: List[Dict]

@router.get("/sync", response_model=PolicySyncResponse, status_code=200)
async def sync_policies(api_key: str = Security(verify_api_key)):
    """
    Called by the Rust Endpoint Agent periodically.
    Downloads the master regex patterns and policy configurations 
    so the agent can enforce rules offline via its local SQLite database.
    """
    # In a production app, these would come from a database.
    # Here we dynamically serve the rules from the DetectionEngine memory.
    
    rules_payload = []
    
    for name, data in engine.detectors.items():
        rules_payload.append({
            "name": name,
            "pattern": data["regex"].pattern,
            "rule_id": data["rule_id"],
            "data_class": data["data_class"].value,
            "frameworks": data["frameworks"],
            "severity": "CRITICAL" if data["data_class"].value in ["RESTRICTED", "CRITICAL"] else "HIGH",
            "action": "BLOCK" # Default action for endpoint offline enforcement
        })
        
    print(f"[\033[94mPolicySync\033[0m] Pushed {len(rules_payload)} rules to Endpoint Agent for offline SQLite cache.")
        
    return PolicySyncResponse(
        version="v2.1.0-master-spec",
        rules=rules_payload
    )
