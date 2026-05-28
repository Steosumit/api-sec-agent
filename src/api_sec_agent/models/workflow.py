from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from api_sec_agent.models.endpoint import EndpointInfo

class WorkflowStep(BaseModel):
    order: int = Field(..., description="Sequence step order (1-indexed)")
    endpoint: EndpointInfo = Field(..., description="Endpoint definition for this step")
    purpose: str = Field(..., description="Human-readable purpose of this step in the workflow")
    depends_on: Optional[int] = Field(None, description="Step order number that this step depends on")
    data_from_previous: Dict[str, str] = Field(
        default_factory=dict, 
        description="Mapping of response fields from 'depends_on' step to request fields of this step (e.g., {'token': 'headers.Authorization'})"
    )

class WorkflowSequence(BaseModel):
    name: str = Field(..., description="Name of the workflow (e.g., 'User Registration and Login')")
    description: str = Field(..., description="Description of the business logic flow")
    steps: List[WorkflowStep] = Field(default_factory=list, description="Ordered steps in the sequence")
    rationale: str = Field(..., description="Why this workflow/sequence represents a typical or critical user journey")
