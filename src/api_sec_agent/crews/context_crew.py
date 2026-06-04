from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task

@CrewBase
class ContextCrew:
    """ContextCrew"""
    agents_config = '../config/agents.yaml'

    @agent
    def context_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['context_agent'],
            verbose=True
        )

    def summarize_context(self, full_context_string: str) -> str:
        """Use the context agent to summarize the rolling context."""
        task = Task(
            description=(
                "Compress the following detailed event log and current rolling summary into a concise, "
                "highly informative rolling summary (maximum 500 words). Maintain crucial details like "
                "discovered endpoints, authenticated states, identified technologies, or suspicious behaviors.\n\n"
                f"--- Current Context ---\n{full_context_string}"
            ),
            expected_output="A concise, highly informative rolling summary of the security scan context.",
            agent=self.context_agent()
        )
        crew = Crew(
            agents=[self.context_agent()],
            tasks=[task],
            process=Process.sequential,
            verbose=False
        )
        result = crew.kickoff()
        return str(result)

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=[],
            process=Process.sequential,
            verbose=True
        )
