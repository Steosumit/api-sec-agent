import os
from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from api_sec_agent.tools import BrowserCrawlerTool, FfufTool

@CrewBase
class EnumerationCrew:
    """EnumerationCrew"""
    agents_config = '../config/agents.yaml'
    tasks_config = '../config/tasks.yaml'

    @agent
    def enumeration_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['enumeration_agent'],
            tools=[BrowserCrawlerTool(), FfufTool()],
            verbose=True
        )

    @task
    def enumerate_task(self) -> Task:
        return Task(
            config=self.tasks_config['enumerate_task'],
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True
        )
