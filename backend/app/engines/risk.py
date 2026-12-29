from typing import Dict, List
from collections import defaultdict
from app.models.event import EndpointEvent, Severity
from app.api.events import EVENT_STORE

class RiskEngine:
    """
    UEBA (User and Entity Behavior Analytics) Engine.
    Correlates events across different modules to identify insider threats.
    """
    
    def calculate_user_risk_scores(self, events: List[EndpointEvent]) -> List[Dict]:
        """
        Scans the global event store and calculates a risk score for each unique user/host.
        """
        from datetime import datetime
        
        user_profiles = defaultdict(lambda: {
            "score": 0,
            "incident_count": 0,
            "modules_triggered": set(),
            "critical_events": 0,
            "after_hours_events": 0,
            "last_event_time": None,
            "last_event_module": None,
            "chaining_detected": False
        })
        
        # Process events chronologically (oldest first if appending left, so we reverse it)
        # Actually, events is likely passed as list(EVENT_STORE) which is newest first (deque appendleft).
        # We need to sort by timestamp to detect chaining properly.
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        
        for event in sorted_events:
            user_id = event.hostname
            if not user_id:
                continue
                
            profile = user_profiles[user_id]
            profile["incident_count"] += 1
            
            # 1. Base Severity Scoring
            if event.severity == Severity.CRITICAL:
                profile["score"] += 20
                profile["critical_events"] += 1
            elif event.severity == Severity.HIGH:
                profile["score"] += 10
            elif event.severity == Severity.WARNING:
                profile["score"] += 5
                
            # 2. After-Hours Export Detection
            try:
                # ISO format parse
                # Replace Z with +00:00 for python 3.10 and below compat
                ts = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
                hour = ts.hour
                # 8 PM to 6 AM is considered after-hours
                if hour >= 20 or hour <= 6:
                    profile["score"] += 15
                    profile["after_hours_events"] += 1
                    event.metadata["ueba_flag"] = "AFTER_HOURS"
            except Exception:
                pass
                
            # 3. Channel Chaining Detection
            module_name = self._infer_module_from_event(event.event_type.value)
            if module_name:
                if module_name not in profile["modules_triggered"]:
                    profile["modules_triggered"].add(module_name)
                    
                # Check for rapid multi-channel exfiltration (e.g., Clipboard -> Webmail in < 5 mins)
                if profile["last_event_time"] and profile["last_event_module"]:
                    if module_name != profile["last_event_module"]:
                        try:
                            ts = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
                            time_diff = (ts - profile["last_event_time"]).total_seconds()
                            if time_diff <= 300: # 5 minutes
                                profile["score"] += 40 # Massive penalty for channel chaining
                                profile["chaining_detected"] = True
                                event.metadata["ueba_flag"] = "CHANNEL_CHAINING"
                        except Exception:
                            pass
                            
                try:
                    profile["last_event_time"] = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
                    profile["last_event_module"] = module_name
                except Exception:
                    pass

        # Format output
        results = []
        for user_id, data in user_profiles.items():
            score = data["score"]
            # Cap at 100
            score = min(score, 100)
            
            # Determine Risk Level
            if score >= 80:
                level = "CRITICAL"
            elif score >= 50:
                level = "HIGH"
            elif score >= 20:
                level = "MEDIUM"
            else:
                level = "LOW"
                
            results.append({
                "user_id": user_id,
                "risk_score": score,
                "risk_level": level,
                "total_incidents": data["incident_count"],
                "active_modules": list(data["modules_triggered"]),
                "critical_violations": data["critical_events"],
                "after_hours_events": data["after_hours_events"],
                "chaining_detected": data["chaining_detected"],
            })
            
        # Sort by riskiest users first
        results.sort(key=lambda x: x["risk_score"], reverse=True)
        return results

    def _infer_module_from_event(self, event_type: str) -> str:
        if event_type in ["PROMPT_BLOCKED", "SENSITIVE_AI_UPLOAD"]:
            return "GenAI"
        elif event_type in ["PUBLIC_SHARE_CREATED", "UNAPPROVED_SAAS_LOGIN"]:
            return "Cloud"
        elif event_type in ["RESTRICTED_ATTACHMENT_SENT", "SENSITIVE_EMAIL_BLOCKED"]:
            return "Email"
        elif event_type in ["ANDROID_CLIPBOARD_COPIED", "SCREENSHOT_BLOCKED"]:
            return "Mobile"
        elif event_type in ["SENSITIVE_DATA_FOUND"]:
            return "Discovery"
        return "Endpoint"

risk_engine = RiskEngine()
