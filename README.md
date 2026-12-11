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
