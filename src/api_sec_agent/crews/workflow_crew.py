from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from typing import List
from pydantic import BaseModel
from api_sec_agent.models.workflow import WorkflowSequence

class WorkflowSequencesList(BaseModel):
    workflows: List[WorkflowSequence]

@CrewBase
class WorkflowCrew:
    """WorkflowCrew"""
    agents_config = '../config/agents.yaml'
    tasks_config = '../config/tasks.yaml'

    @agent
    def workflow_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['workflow_agent'],
            verbose=True
        )

    @task
    def workflow_task(self) -> Task:
        return Task(
            config=self.tasks_config['workflow_task'],
            output_pydantic=WorkflowSequencesList
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True
        )
