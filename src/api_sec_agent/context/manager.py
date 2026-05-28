import os
import json
import logging
from datetime import datetime
from typing import Dict, Any, List
from google import genai
from google.genai.errors import APIError

logger = logging.getLogger("api_sec_agent.context")

class ContextManager:
    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(ContextManager, cls).__new__(cls, *args, **kwargs)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, limit: int = 2000, storage_dir: str = "src/api_sec_agent/data/context"):
        if self._initialized:
            return
        
        self.limit = int(os.getenv("USER_INPUT_CTX_LIMIT", limit))
        self.storage_dir = storage_dir
        self.rolling_summary = "No security assessment context captured yet."
        self.event_log: List[Dict[str, Any]] = []
        self.metadata: Dict[str, Any] = {}
        
        os.makedirs(self.storage_dir, exist_ok=True)
        self._initialized = True

    def initialize_target(self, base_url: str, metadata: Dict[str, Any] = None):
        """Initialize the context for a specific target URL."""
        self.metadata = {
            "base_url": base_url,
            "initialized_at": datetime.utcnow().isoformat(),
            **(metadata or {})
        }
        self.rolling_summary = f"Initialized security scan context for target base URL: {base_url}"
        self.event_log = []
        self.add_event("SYSTEM", f"Context initialized for target: {base_url}")
        self.save()

    def add_event(self, source: str, message: str, data: Dict[str, Any] = None):
        """Append an event to the log and trigger auto-summarization if limits are exceeded."""
        timestamp = datetime.utcnow().isoformat()
        event = {
            "timestamp": timestamp,
            "source": source,
            "message": message,
            "data": data or {}
        }
        self.event_log.append(event)
        logger.info(f"[{source}] {message}")
        
        # Check context length & trigger summarization if necessary
        self._check_and_summarize()
        self.save()

    def get_full_context_string(self) -> str:
        """Returns the full context log as a formatted string."""
        log_str = "\n".join([
            f"[{e['timestamp']}] {e['source']}: {e['message']} (Data: {json.dumps(e['data']) if e['data'] else 'None'})"
            for e in self.event_log
        ])
        return f"=== ROLLING SUMMARY ===\n{self.rolling_summary}\n\n=== EVENT LOG ===\n{log_str}"

    def _check_and_summarize(self):
        """Summarize the event log if it exceeds the length limit."""
        full_context = self.get_full_context_string()
        if len(full_context) <= self.limit:
            return

        logger.info(f"Context length ({len(full_context)}) exceeds limit ({self.limit}). Summarizing...")
        
        # Initialize Gemini Client if API key is present
        api_key = os.getenv("GEMINI_API_KEY")
        if api_key:
            try:
                # Use the new official google-genai SDK
                client = genai.Client(api_key=api_key)
                prompt = (
                    f"You are the context manager for an automated API security testing agent. "
                    f"Compress the following detailed event log and current rolling summary into a concise, "
                    f"highly informative rolling summary (maximum 500 words). Maintain crucial details like "
                    f"discovered endpoints, authenticated states, identified technologies, or suspicious behaviors.\n\n"
                    f"--- Current Context ---\n{full_context}"
                )
                
                # Using the primary specified model
                response = client.models.generate_content(
                    model="gemini-2.5-flash",
                    contents=prompt
                )
                
                if response.text:
                    self.rolling_summary = response.text.strip()
                    # Truncate event log to keep only the last 3 events to preserve context
                    self.event_log = self.event_log[-3:]
                    self.add_event("SYSTEM", "Context auto-summarized successfully using Gemini.")
                    return
            except Exception as e:
                logger.error(f"Failed to auto-summarize using Gemini: {e}")
        
        # Fallback local summarization if Gemini is offline or API key is missing
        logger.warning("Falling back to local programmatic truncation of context log.")
        self.rolling_summary = f"[Local Truncation Summary] {self.rolling_summary}\n(Log truncated due to size limits)"
        self.event_log = self.event_log[-5:]

    def save(self):
        """Persist state to a JSON file."""
        target_file = os.path.join(self.storage_dir, "context_state.json")
        state = {
            "metadata": self.metadata,
            "rolling_summary": self.rolling_summary,
            "event_log": self.event_log
        }
        try:
            with open(target_file, "w") as f:
                json.dump(state, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save context state: {e}")

    def load(self) -> bool:
        """Load state from the JSON file."""
        target_file = os.path.join(self.storage_dir, "context_state.json")
        if not os.path.exists(target_file):
            return False
        try:
            with open(target_file, "r") as f:
                state = json.load(f)
            self.metadata = state.get("metadata", {})
            self.rolling_summary = state.get("rolling_summary", "")
            self.event_log = state.get("event_log", [])
            return True
        except Exception as e:
            logger.error(f"Failed to load context state: {e}")
            return False
