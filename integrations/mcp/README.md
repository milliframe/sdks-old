# milliframe-mcp

<!-- mcp-name: io.github.milliframe/milliframe-mcp -->

An AI assistant that reads a PDF for you reads the whole file, including a line drawn in white on a white page. A line like that can tell the model what to do, and you won't see it. milliframe-mcp is an MCP server that checks a file, or a tool's output, before your assistant acts on it. The checks run on your own Milliframe server, through the Milliframe CLI on your machine, or on the Milliframe Cloud API.

The assistant gets four tools.

| Tool | What it does | Milliframe pack |
|---|---|---|
| `audit_pdf` | Finds text a reader can't see, instructions in it written for an AI, black boxes over text that is still in the file, and edits made after the file was first saved. | [doc-forensics](https://milliframe.com/models/doc-forensics?ref=mcp_pypi) |
| `audit_office` | Finds hidden or white text, very hidden sheets, comments, tracked changes that still hold deleted text, and macros in Word, Excel and PowerPoint files, and HTML in an email that its plain text doesn't show. | [office-forensics](https://milliframe.com/models/office-forensics?ref=mcp_pypi) |
| `sanitize_agent_payload` | Takes hidden Unicode tag characters, HTML comments, terminal escapes and remote image markup out of a tool result or a fetched page. It adds no text of its own. | [agent-payload-cdr](https://milliframe.com/models/agent-payload-cdr?ref=mcp_pypi) |
| `redact_pdf` | Takes the text, images and shapes under each area out of a PDF and checks that nothing is left. Areas come from 10 rules (such as `us_ssn`, `email`, `iban_mod97`), from terms you list, or from boxes. | [doc-redact](https://milliframe.com/models/doc-redact?ref=mcp_pypi) |

Each answer gives a verdict, the findings with their page or part of the file, and a custody digest. Before it answers, milliframe-mcp recomputes that digest and the digest of the bytes it sent, and holds the record to the request it made. If one doesn't match, the tool returns an error in place of the answer. A file's hidden text is left out of the answer, so the model can't follow it from there either.

## Where your files go

You pick the place with one environment variable.

- `MILLIFRAME_UNIX_SOCKET` is the socket of your own Milliframe server, run in a container with `--network=none`. Files stay on your machine.
- `MILLIFRAME_SERVER_URL` is the address of your own server, such as `http://127.0.0.1:8080`.
- `MILLIFRAME_CLI` is the Milliframe CLI (`mf`) on your machine, by its path or its name on `PATH`. `MILLIFRAME_PACKS` names the pack files it runs, or their folder, and `MILLIFRAME_LICENSE` the licence file. No server runs, and files stay on your machine.
- `MILLIFRAME_API_KEY` sends files to the Milliframe Cloud API. The free Sandbox has 200 document scans a month. You get a key in the [Console](https://milliframe.com/console?ref=mcp_pypi).

Set one of the four. With two set, each call returns an error instead of guessing, so a file can't go somewhere you didn't pick.

## Add it to your client

Claude Desktop, Cursor and most MCP clients take this block in their MCP settings:

```json
{
  "mcpServers": {
    "milliframe": {
      "command": "uvx",
      "args": ["milliframe-mcp"],
      "env": { "MILLIFRAME_API_KEY": "your-key" }
    }
  }
}
```

With Claude Code:

```sh
claude mcp add milliframe -e MILLIFRAME_API_KEY=your-key -- uvx milliframe-mcp
```

To check the setup before you start a client, run `uvx milliframe-mcp --check`. It says where files go and whether that place answers.

## Files the tools may touch

A tool reads a file only if it is the kind of file it checks. `audit_pdf` and `redact_pdf` read a file that starts like a PDF, and `audit_office` one that starts like an Office file or an email. A key file or a config file is refused before anything is sent. To limit the tools to some folders, set `MILLIFRAME_ALLOWED_DIRS` to them, separated by `:`.

`redact_pdf` writes the redacted file beside the original, as `name.redacted.pdf`, or where you say. It keeps a file that is already there unless you pass `overwrite`, and even then it replaces only a PDF. It writes the file only once it came back and matched its digest. Your own server and the CLI hand it back with the answer, and a Cloud job lists it as an output. When it doesn't come back, the tool says so and writes nothing.

## Details

The server speaks the MCP stdio transport, both the 2026-07-28 revision and the `initialize` handshake of 2024-11-05 to 2025-11-25. It needs Python 3.9 or later and has no dependency beyond Milliframe's own `milliframe` and `milliframe-guard` packages. Set `MILLIFRAME_MCP_LOG=calls` for one line a call on stderr, with the tool, the verdict and the time. File names and file contents stay out of it.

Prices and the Sandbox are on the [pricing page](https://milliframe.com/pricing?ref=mcp_pypi), and the API is in the [docs](https://milliframe.com/docs?ref=mcp_pypi).

## License

[Apache License 2.0](LICENSE).
