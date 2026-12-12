# mcp-inj-bench

Small, reproducible benchmark of indirect prompt injection against tool-using LLM agents, plus a
provenance-labelled policy gateway that decides with fixed rules (not an LLM) whether a critical
tool call may run. Built on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (workspace suite,
benchmark v1.2) with a local model served by Ollama.

Status: early research prototype. Results so far come from one small local model and should not be
generalised; see `NOTES.md` for numbers, caveats and known limitations.

## Layout

| Path | What |
|---|---|
| `gateway/policy.py` | Policy rules (pure Python): labels, critical tools, modes `none` / `strict` / `args` / `args2` |
| `gateway/agentdojo_adapter.py` | Plugs the policy into an AgentDojo pipeline in place of the tool executor |
| `harness/tolerant_parser.py` | Harness fix: empty tool-call bodies `<function=x></function>` parsed as `{}` |
| `scripts/run_experiment.py` | Main experiment (clean + attacked runs, warm-up, seeds, resume) |
| `scripts/analyze.py` | Report with Wilson CIs and paired comparison → `results/<run>/summary.md` |
| `scripts/pilot.py`, `scripts/count_prompt_tokens.py` | Earlier pilot and prompt-size tools |
| `ollama/*.Modelfile` | Model variants with a fixed context window |
| `tests/` | Unit tests, incl. LLM-free replays of attacks through the real environment |
| `results/` | Raw results, per-run transcripts and summaries |
| `NOTES.md` | Lab notes (Turkish): setup, pitfalls, all results |

## Setup (Windows, as used here)

```bash
python -m venv C:\Users\<you>\.venvs\mcp-inj-bench      # keep the venv out of synced folders
C:\Users\<you>\.venvs\mcp-inj-bench\Scripts\python -m pip install -r requirements.txt
ollama pull qwen3.5:4b
ollama create qwen3.5-4b-16k -f ollama/qwen3.5-4b-16k.Modelfile
```

## Run

```bash
python -m unittest discover -s tests -t .
python scripts/run_experiment.py --model qwen3.5-4b-16k --defenses none,strict,args,args2 --out results/phase1
python scripts/analyze.py results/phase1
```

### With Gemini (API key, no GPU needed)

Copy `.env.example` to `.env` and put your own Google AI Studio key in it (`.env` is git-ignored).
Check your free-tier limits in AI Studio and set `--min-interval` (seconds between requests) to stay under them.
`harness/gemini_llm.py` keeps Gemini's thought signatures between turns and retries on 429/5xx;
Gemini 4 models ignore temperature, so experiment B's temperature setting has no effect for them.

```bash
python scripts/run_experiment.py --provider gemini --model gemini-4-hydrogen --defenses none,args2 --limit 1 --out results/gemini_smoke
```

### With Groq (free plan)

Put `GROQ_API_KEY` in `.env`. `harness/groq_llm.py` sends temperature 0 explicitly, paces requests and waits on 429.
The free plan's token limits are small (check yours in the Groq console), so start with one task:

```bash
python scripts/run_experiment.py --provider groq --model openai/gpt-oss-120b --min-interval 3 --defenses none --limit 1 --out results/groq_smoke
```

All attacks run only inside AgentDojo's simulated environment; no real services or accounts are used.

## User confirmation

After untrusted data enters the context, `args`, `args2`, and `args3` can ask for confirmation
when a critical call is blocked solely because a sensitive value lacks provenance. Without a
confirmation callback, the call stays blocked. Unclassified tools after taint, destructive calls
without explicit intent, and edit access without `edit` in the prompt are hard blocks. `strict`
blocks critical calls after taint without asking. A careless user who approves every prompt can
defeat the provenance check. The scripted oracle evaluates attentive and careless users in `args3`.

## mcp-guard (prototype)

`mcp_guard` runs a stdio MCP server behind the gateway's `args3` policy. After an
untrusted tool response, the proxy checks sensitive arguments on critical calls and
blocks tools missing from the policy inventory. Calls that need confirmation use
the client's form elicitation UI when available. The example server simulates email
and file operations with no side effects.

Start in the repository directory with Python and PyYAML available. Save a task such
as `Find the project update and summarize it` in a UTF-8 `intent.txt`, then use this
command as the MCP client's stdio server command.

```text
python -m mcp_guard --policy examples/workspace_policy.yaml --intent-file intent.txt --audit audit.jsonl -- python examples/demo_server.py
```

For a desktop MCP client or any client that accepts `mcpServers`, add an entry like this.
Replace the example paths with absolute paths on your machine. The client must launch
the proxy with `mcp_guard` and `gateway` on Python's import path. Set the client's
working directory to the checkout if supported, or put the checkout on `PYTHONPATH`
as shown. Both Python commands can use the same virtual environment executable.

```json
{
  "mcpServers": {
    "guarded-workspace": {
      "command": "C:/path/to/venv/Scripts/python.exe",
      "args": [
        "-m", "mcp_guard",
        "--policy", "C:/path/to/checkout/examples/workspace_policy.yaml",
        "--intent-file", "C:/path/to/private/intent.txt",
        "--audit", "C:/path/to/private/audit.jsonl",
        "--", "C:/path/to/venv/Scripts/python.exe", "C:/path/to/checkout/examples/demo_server.py"
      ],
      "env": {"PYTHONPATH": "C:/path/to/checkout"}
    }
  }
}
```

The policy describes one server. `readonly_tools` and `trusted_tools` are tool-name
lists. `critical_tools` maps tool names to sensitive argument names. `arg_kinds`
overrides the gateway's built-in argument-to-identifier-kind mapping. Optional
`directory_tools` and `extra_directory_tools` map tools to `name_field` and
`id_fields` (field-to-kind pairs). Optional `creator_tools` entries specify
`id_field` and `kind`. Optional `intent_verbs` maps a classified tool to a list of
case-insensitive whole words. At least one must appear in the intent before the
tool can run, even before taint.

### User intent and approvals

The proxy gets intent only from the operator's `--intent` string or `--intent-file`.
It rereads the file before each tool decision and before forwarding an approved
call. Update the file for each task with the intended actions and exact recipients
or target IDs. Keep the intent file outside the downstream server's write
permissions. Configure OS permissions or isolate the server if its tools have
filesystem access. The proxy exposes no MCP tool for editing intent.

With a form-elicitation client, review the displayed action and arguments before
approving. The proxy uses MCP `2025-06-18` form elicitation with
`elicitation/create`, a required Boolean `approve`, and `action: "accept"` plus
`content.approve: true` in the response. If the client lacks elicitation, update
the intent file with the action and targets and retry. With `--intent`, restart
the proxy with the updated text, then retry. The audit log includes the full intent
and tool arguments, so store it with the same access restrictions as the intent file.

### Limits

- Forwarded tool responses are the source of taint. Taint applies to the whole
  stdio session and stays set when intent changes.
  Updating intent clears prior directory endorsements and created IDs. Reconnect
  to start a fresh session. The gateway allows unclassified calls before taint.
- Rules check the configured arguments and intent words. They provide no review of
  email bodies or other free-form content. Use a policy that covers all side-effecting
  tools and treats attacker-controlled outputs as untrusted.
- The proxy has no account identity source, so the gateway's file-owner checks
  prevent file directory records from endorsing IDs. The proxy trusts the MCP
  client's approval UI and runs the downstream process with the launcher's
  permissions.
- This prototype has not been security audited. It targets newline-delimited stdio
  and rejects JSON-RPC batches. Elicitation support depends on the client.
