import os
import json
import logging
from typing import Type
from pydantic import BaseModel, Field
from jinja2 import Environment, FileSystemLoader
from crewai.tools import BaseTool
from api_sec_agent.models.report import SecurityReport
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.report_writer")

class ReportWriterInput(BaseModel):
    report_data_json: str = Field(..., description="Full JSON string representing the structured SecurityReport object.")
    output_dir: str = Field(default="src/api_sec_agent/data/reports", description="Directory path where reports should be written.")

class ReportWriterTool(BaseTool):
    name: str = "Report Writer"
    description: str = (
        "Compiles the final security scan findings into structured Markdown and styled HTML reports "
        "using professional penetration testing Jinja2 templates."
    )
    args_schema: Type[BaseModel] = ReportWriterInput

    def _run(self, report_data_json: str, output_dir: str = "src/api_sec_agent/data/reports") -> str:
        ctx = ContextManager()
        ctx.add_event("REPORTING", f"Starting report compilation in directory: {output_dir}")

        try:
            # Parse and validate report using Pydantic model
            raw_data = json.loads(report_data_json)
            report = SecurityReport(**raw_data)
            
            # Create output directories
            os.makedirs(output_dir, exist_ok=True)
            
            # Setup Jinja2 Environment
            # Templates reside in templates/ relative to the repository root
            templates_dir = "templates"
            if not os.path.exists(templates_dir):
                # Fallback to local package directory structure if templates are moved
                templates_dir = os.path.join(os.path.dirname(__file__), "..", "..", "..", "templates")
                
            env = Environment(loader=FileSystemLoader(templates_dir))
            
            # Prepare render data
            render_data = report.model_dump()
            # Stringify datetime to make it readable in template
            if isinstance(render_data.get("scan_date"), str):
                pass
            elif render_data.get("scan_date"):
                render_data["scan_date"] = report.scan_date.strftime("%Y-%m-%d %H:%M:%S UTC")
                
            # Render Markdown report
            md_template = env.get_template("report.md.j2")
            md_content = md_template.render(**render_data)
            md_path = os.path.join(output_dir, "security_report.md")
            with open(md_path, "w") as f:
                f.write(md_content)
                
            # Render HTML report
            html_template = env.get_template("report.html.j2")
            html_content = html_template.render(**render_data)
            html_path = os.path.join(output_dir, "security_report.html")
            with open(html_path, "w") as f:
                f.write(html_content)
                
            success_msg = f"Reports successfully written to: {md_path} and {html_path}"
            ctx.add_event("REPORTING", success_msg)
            
            return json.dumps({
                "status": "success",
                "markdown_path": md_path,
                "html_path": html_path,
                "message": success_msg
            }, indent=2)

        except Exception as e:
            error_msg = f"Failed to write security reports: {str(e)}"
            ctx.add_event("REPORTING_ERROR", error_msg)
            return json.dumps({
                "status": "error",
                "message": error_msg
            }, indent=2)
