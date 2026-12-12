# milliframe-ai-sdk

An agent built with the Vercel AI SDK hands the model whatever its tools return. A fetched page can carry an HTML comment written for the model, and a tool result can carry Unicode tag characters that spell an instruction and show up as nothing on screen. milliframe-ai-sdk runs each tool result through agent-payload-cdr, Milliframe's payload sanitizer, before the model reads it. The check runs on your own Milliframe server or on the Milliframe Cloud API.

```sh
npm install milliframe-ai-sdk
```

```ts
import { generateText } from 'ai';
import { guardTools } from 'milliframe-ai-sdk';

const tools = guardTools({ ...(await mcpClient.tools()), fetchPage });
const result = await generateText({ model, tools, prompt });
```

`guardTools` wraps each tool's `execute` and leaves the rest of the tool alone, so it works with any AI SDK version whose tools have an `execute`. A string result is sanitized as text. Any other result, such as an MCP tool's `{ content: [...] }`, is sanitized as the JSON it serializes to: the pack takes stretches out of the strings inside and the JSON keeps its shape. The pack adds no text of its own.

The sanitized text is rebuilt here from the result and the answer's list of removals, and its SHA-256 is held to the digest the answer and its custody receipt state. Your own server hands the text back as well, and it has to be that rebuild byte for byte. The receipt also has to bind the answer itself and the request this package sent, so a server that never got your `imageHosts`, because a proxy dropped them, is caught. If anything differs, nothing is handed on. A quarantined result is replaced by a short note marked as an error. When the check can't run, the result is withheld unless you pass `failOpen: true`. An answer that doesn't hold to its custody record is withheld either way.

## Options

| Option | Default | What it does |
|---|---|---|
| `guard` | `PayloadGuard.fromEnv()` | Where results go: `MILLIFRAME_UNIX_SOCKET`, `MILLIFRAME_SERVER_URL` or `MILLIFRAME_API_KEY`. |
| `only` | each tool | Guard only the tools named. |
| `failOpen` | `false` | Hand a result on unchecked when the check can't run. Never when an answer doesn't hold. |
| `imageHosts` | none | Hosts whose images may stay, such as `docs.example.org` or `*.example.org`. |
| `onResult` | none | Called with each tool's name and what was done, for a log of your own. |

`PayloadGuard.sanitize(text)` checks one payload directly. On the Cloud API each call is one scan, and the free Sandbox has 200 document scans a month. On your own server the check stays on your machine.

The four document checks (PDF, Office, payload, PDF redaction) are tools of the MCP server [milliframe-mcp](https://milliframe.com/docs?ref=vercel_ai), which the AI SDK's `createMCPClient` runs with a stdio transport.

Licensed under the [Apache License 2.0](LICENSE).
