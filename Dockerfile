FROM python:3.11-slim-bookworm

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    wget \
    unzip \
    nmap \
    nikto \
    sqlmap \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install ffuf (v2.1.0)
RUN wget https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz -O /tmp/ffuf.tar.gz \
    && tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin/ ffuf \
    && chmod +x /usr/local/bin/ffuf \
    && rm /tmp/ffuf.tar.gz

# Install nuclei (v3.2.9)
RUN wget https://github.com/projectdiscovery/nuclei/releases/download/v3.2.9/nuclei_3.2.9_linux_amd64.zip -O /tmp/nuclei.zip \
    && unzip /tmp/nuclei.zip -d /usr/local/bin/ nuclei \
    && chmod +x /usr/local/bin/nuclei \
    && rm /tmp/nuclei.zip

# Set up working directory
WORKDIR /app

# Install uv (Python package installer)
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Copy dependencies manifest
COPY pyproject.toml /app/

# Install python dependencies (including playwright)
RUN uv pip install --system -r pyproject.toml

# Install Playwright browser and system dependencies for chromium
RUN playwright install-deps chromium \
    && playwright install chromium

# Copy project source code
COPY . /app

# Expose default port for remote MCP interaction if needed
EXPOSE 8000

CMD ["python", "-m", "api_sec_agent.main"]
