# Milliframe in agent frameworks

An agent that calls a tool hands the model whatever the tool returned. A fetched page can carry an HTML comment written for the model, and a tool result can carry Unicode tag characters that spell an instruction and show up as nothing on screen. Here is how to put Milliframe's checks in front of the model in three frameworks. Each runs on your own Milliframe server or on the Milliframe Cloud API, as `MILLIFRAME_UNIX_SOCKET`, `MILLIFRAME_SERVER_URL` or `MILLIFRAME_API_KEY` says. The two in Python also run through the Milliframe CLI on your machine (`MILLIFRAME_CLI`).

## OpenAI Agents SDK

```sh
pip install "milliframe-guard[openai-agents]"
```

```python
from agents import Agent
from agents.mcp import MCPServerStdio
from milliframe_guard.openai_agents import payload_input_guardrail, payload_output_guardrail

fetch = MCPServerStdio(params={"command": "uvx", "args": ["mcp-server-fetch"]}, tool_output_guardrails=[payload_output_guardrail()])
agent = Agent(name="Researcher", mcp_servers=[fetch], input_guardrails=[payload_input_guardrail()])
```

`payload_output_guardrail()` runs each tool result through agent-payload-cdr. A clean result goes on as it was, and a result with hidden stretches reaches the model as the sanitized text. A quarantined one is replaced by a note. `payload_input_guardrail()` stops the run when the user's input holds hidden content, before the model reads it. The four document tools come from the MCP server: `MCPServerStdio(params={"command": "uvx", "args": ["milliframe-mcp"]})`.

## CrewAI

CrewAI runs MCP servers itself, so the four tools come from milliframe-mcp.

```python
from crewai import Agent
from crewai.mcp import MCPServerStdio

analyst = Agent(role="Analyst", goal="Check the invoices", backstory="...", mcps=[MCPServerStdio(command="uvx", args=["milliframe-mcp"])])
```

With `crewai-tools[mcp]`, `MCPServerAdapter(StdioServerParameters(command="uvx", args=["milliframe-mcp"]))` gives the same tools as a list.

## Vercel AI SDK

```sh
npm install milliframe-ai-sdk
```

```ts
import { guardTools } from 'milliframe-ai-sdk';

const tools = guardTools(await mcpClient.tools());
const result = await generateText({ model, tools, prompt });
```

`guardTools` wraps each tool's `execute`. A text result goes through agent-payload-cdr as text, and any other result as the JSON it serializes to, so it keeps its shape. A quarantined result is replaced by a note marked as an error. The four document tools come from the MCP server through `createMCPClient` with a stdio transport running `uvx milliframe-mcp`. See [vercel-ai-sdk](vercel-ai-sdk) for the options.

Details of each check are at [milliframe.com/models](https://milliframe.com/models?ref=crew_tool).
