# Overview

A multi agentic workflow to automate API testing and report preparation. 

# Requirements

## Functional

- Enumeration:

Given a input base url, the system should be able to find the possible endpoints through it. Using fuzzing wordlists or by just visiting the page in sandbox browser and extracting the endpoints

*Example:*
Given www.domain.com/main
Process:
- Go to `https://www.domain.com/main` or ask user for a ffuf fuzzing wordlist
- Open the domain url in browser sandbox and list all the unique APIs
    - While visiting each API note the request and response retrived
    - In cases of form submission requiring mandatory data submission, prepare dummy data to fill in those fields(ask for the inputs or prepare dummy)
- Arrange and store the endpoints, normal request, normal response in a structured format which would be used in future testing

- Workflow Identification:
    - Identify the possible sequence of endpoints and suggest top 3 possibilities to the user
    - Accept edits from the user for the workflow sequence

*Example:*
Given a set of endpoints as (1) `https://www.domain.com/login`, (2) `https://www.domain.com/register`, (3) `https://www.domain.com/create-entry`

Then make a workflow as :
Set 1: 2 -> 1 -> 3
First register a user, then use the registered details to login and create entry

- Context Management:
Afer each activity of studying request and response cycle. Prepare a short summary to understand the working of the application

- Primary Endpoint Behaviour Testing:
    - Loop through each of the API endpoints Workflows created above following the expected sequence
    - Pass the request, response, and context to LLM 
    - Accept a pydantic structured outcome from the LLM

- Secondary Agentic Behaviour Testing:
 - The result of primary testing will be passed to the Agent with MCP server
 - The agent will carry testing on there reasoning

- Agent CrewAI Configuration:
Set the behaviour of agents using yaml files


## Non-Functional 

- OWASP API Top 10 Vulnerabilities should be assessed properly and mentioned in the report
- Report must follow a standard format
- Easy to navigate UI (later feature)



