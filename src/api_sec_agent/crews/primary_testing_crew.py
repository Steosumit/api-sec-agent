from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from typing import List
from pydantic import BaseModel
from api_sec_agent.models.vulnerability import EndpointAssessment
from api_sec_agent.tools import (
    BOLATool,
    AuthBypassTool,
    MassAssignmentTool,
    RateLimitTool,
    SSRFTool,
    SecurityMisconfigTool,
)

class PrimaryTestingOutput(BaseModel):
    assessments: List[EndpointAssessment]

@CrewBase
class PrimaryTestingCrew:
    """PrimaryTestingCrew"""
    agents_config = '../config/agents.yaml'
    tasks_config = '../config/tasks.yaml'

    @agent
    def primary_testing_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['primary_testing_agent'],
            tools=[
                BOLATool(),
                AuthBypassTool(),
                MassAssignmentTool(),
                RateLimitTool(),
                SSRFTool(),
                SecurityMisconfigTool(),
            ],
            verbose=True
        )

    @task
    def primary_test_task(self) -> Task:
        return Task(
            config=self.tasks_config['primary_test_task'],
            output_pydantic=PrimaryTestingOutput
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True
        )
