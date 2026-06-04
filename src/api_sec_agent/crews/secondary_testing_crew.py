from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from api_sec_agent.mcp_client.config import load_mcp_servers
from api_sec_agent.tools import (
    BOLATool,
    AuthBypassTool,
    MassAssignmentTool,
    RateLimitTool,
    SSRFTool,
    SecurityMisconfigTool,
)

@CrewBase
class SecondaryTestingCrew:
    """SecondaryTestingCrew"""
    agents_config = '../config/agents.yaml'
    tasks_config = '../config/tasks.yaml'

    @agent
    def secondary_testing_agent(self) -> Agent:
        # Load external MCP servers from configuration
        mcp_servers = load_mcp_servers()
        
        return Agent(
            config=self.agents_config['secondary_testing_agent'],
            tools=[
                BOLATool(),
                AuthBypassTool(),
                MassAssignmentTool(),
                RateLimitTool(),
                SSRFTool(),
                SecurityMisconfigTool(),
            ],
            mcps=mcp_servers,
            verbose=True
        )

    @task
    def secondary_test_task(self) -> Task:
        return Task(
            config=self.tasks_config['secondary_test_task'],
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True
        )
