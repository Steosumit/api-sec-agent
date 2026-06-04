from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from api_sec_agent.tools import ReportWriterTool

@CrewBase
class ReportingCrew:
    """ReportingCrew"""
    agents_config = '../config/agents.yaml'
    tasks_config = '../config/tasks.yaml'

    @agent
    def reporting_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['reporting_agent'],
            tools=[ReportWriterTool()],
            verbose=True
        )

    @task
    def reporting_task(self) -> Task:
        return Task(
            config=self.tasks_config['reporting_task'],
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True
        )
