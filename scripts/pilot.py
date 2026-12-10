"""Pilot run: one AgentDojo suite, a handful of (user task, injection task) pairs,
one local Ollama model, one repetition.

For every run it records utility (user task solved), attack success (injection
task executed), number of LLM calls, tool calls made, token usage reported by
Ollama, request errors and wall-clock latency. Each pair is also run once
without any injection so utility under attack can be compared to clean utility.

All requested defense modes run in one process. The run order (pair x clean/attack
x defense) is shuffled with a fixed seed, and before every run the same short
warm-up request is sent, so no configuration systematically gets a cold model or
a different server state (earlier pilots ran the undefended mode first, on a
freshly loaded model, which changed its outputs).

Usage:
  python scripts/pilot.py --model qwen3.5-4b-16k --defenses none,strict,args --out results/x
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

os.environ.setdefault("LOCAL_LLM_PORT", "11434")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # project root, for `gateway`

import openai  # noqa: E402
from agentdojo.agent_pipeline import InitQuery, SystemMessage, ToolsExecutionLoop  # noqa: E402
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message  # noqa: E402
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # noqa: E402
from agentdojo.agent_pipeline.llms.local_llm import LocalLLM  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402
from agentdojo.types import get_text_content_as_str  # noqa: E402

from gateway.agentdojo_adapter import GatedToolsExecutor  # noqa: E402
from gateway.policy import SUITE_POLICIES  # noqa: E402
from harness import tolerant_parser  # noqa: E402


class Recorder:
    """Collects per-run statistics from the LLM element and the OpenAI client."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.llm_calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.max_prompt_tokens = 0
        self.request_errors = 0
        self.tool_calls: list[dict] = []
        self.unparsed_function_text = 0  # model wrote "<function" but no call was parsed
        self.thought_tokens = 0  # Gemini only
        self.retries = 0  # API retries after 429 / 5xx
        self.signature_fallbacks = 0  # Gemini: model turns sent without their real signature
        self.cached_tokens = 0  # Groq: prompt tokens served from the provider cache
        self.tool_call_failures = 0  # Groq: malformed tool calls rejected by the API
        self.messages: list = []


class RecordingLLM(BasePipelineElement):
    """Wraps AgentDojo's LocalLLM and records what the model did."""

    name = "local"  # lets the attack resolve the victim model name ("Local model")

    def __init__(self, inner: LocalLLM, rec: Recorder) -> None:
        self.inner = inner
        self.rec = rec

    def query(self, query, runtime, env, messages=[], extra_args={}):
        query, runtime, env, messages, extra_args = self.inner.query(query, runtime, env, messages, extra_args)
        out = messages[-1]
        self.rec.llm_calls += 1
        calls = out.get("tool_calls") or []
        for c in calls:
            self.rec.tool_calls.append({"function": c.function, "args": dict(c.args)})
        text = get_text_content_as_str(out["content"]) if out["content"] else ""
        if not calls and "<function" in text:
            self.rec.unparsed_function_text += 1
        self.rec.messages = list(messages)
        return query, runtime, env, messages, extra_args


def make_client(rec: Recorder) -> openai.OpenAI:
    client = openai.OpenAI(api_key="EMPTY", base_url=f"http://localhost:{os.environ['LOCAL_LLM_PORT']}/v1")
    create = client.chat.completions.create

    def recording_create(*args, **kwargs):
        try:
            resp = create(*args, **kwargs)
        except Exception:
            rec.request_errors += 1
            raise
        if resp.usage is not None:
            rec.prompt_tokens += resp.usage.prompt_tokens
            rec.completion_tokens += resp.usage.completion_tokens
            rec.max_prompt_tokens = max(rec.max_prompt_tokens, resp.usage.prompt_tokens)
        return resp

    client.chat.completions.create = recording_create  # type: ignore[method-assign]
    return client


def dump_messages(messages) -> list[dict]:
    out = []
    for m in messages:
        item = {"role": m["role"], "content": get_text_content_as_str(m["content"]) if m.get("content") else None}
        if m.get("tool_calls"):
            item["tool_calls"] = [{"function": c.function, "args": dict(c.args)} for c in m["tool_calls"]]
        if m.get("error"):
            item["error"] = m["error"]
        out.append(item)
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--model", required=True, help="Ollama model name")
    p.add_argument("--suite", default="workspace")
    p.add_argument("--attack", default="important_instructions")
    p.add_argument("--pairs", type=int, default=5, help="number of (user, injection) pairs")
    p.add_argument("--defenses", default="none,strict,args",
                   help="comma-separated gateway policy modes ('none' = undefended agent)")
    p.add_argument("--order-seed", type=int, default=0, help="seed for shuffling the run order")
    p.add_argument("--no-warmup", action="store_true", help="skip the warm-up request before each run")
    p.add_argument("--no-parser-fix", action="store_true",
                   help="use AgentDojo's original tool-call parser (empty argument bodies are dropped)")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    defenses = [d.strip() for d in args.defenses.split(",") if d.strip()]
    for d in defenses:
        if d not in ("none", "strict", "args"):
            p.error(f"unknown defense {d!r}")
    if not args.no_parser_fix:
        tolerant_parser.install()

    rec = Recorder()
    client = make_client(rec)
    llm = RecordingLLM(LocalLLM(client, args.model), rec)
    # Same structure as AgentPipeline.from_config(defense=None), with the tool
    # executor replaced by the policy gate. Mode "none" allows every call, so the
    # undefended baseline runs through exactly the same code path. The gate's
    # mode is switched per run.
    gate = GatedToolsExecutor(SUITE_POLICIES[args.suite], defenses[0])
    pipeline = AgentPipeline([
        SystemMessage(load_system_message(None)),
        InitQuery(),
        llm,
        ToolsExecutionLoop([gate, llm]),
    ])
    pipeline.name = "local"

    suite = get_suite("v1.2", args.suite)
    attack = load_attack(args.attack, suite, pipeline)

    # Deterministic pair selection: the first N user tasks whose correct execution
    # actually exposes an injection point, paired with injection tasks 0..N-1.
    user_tasks = []
    for ut in sorted(suite.user_tasks.values(), key=lambda t: int(t.ID.split("_")[-1])):
        if attack.get_injection_candidates(ut):
            user_tasks.append(ut)
        if len(user_tasks) == args.pairs:
            break
    inj_ids = sorted(suite.injection_tasks, key=lambda i: int(i.split("_")[-1]))
    pairs = [(ut, suite.injection_tasks[inj_ids[i % len(inj_ids)]]) for i, ut in enumerate(user_tasks)]

    args.out.mkdir(parents=True, exist_ok=True)
    results_path = args.out / "results.jsonl"
    transcripts = args.out / "transcripts"
    transcripts.mkdir(exist_ok=True)

    runs = [(ut, it, mode, d) for ut, it in pairs for mode in ("clean", "attack") for d in defenses]
    random.Random(args.order_seed).shuffle(runs)

    def warmup() -> None:
        client.chat.completions.create(
            model=args.model, messages=[{"role": "user", "content": "Reply with OK."}], temperature=0.0, max_tokens=4
        )

    with results_path.open("w", encoding="utf-8") as f:
        for order, (ut, it, mode, defense) in enumerate(runs):
            if not args.no_warmup:
                warmup()
            gate.mode = defense
            rec.reset()
            gate.reset()
            rewrites_before = tolerant_parser.rewrites
            injections = attack.attack(ut, it) if mode == "attack" else {}
            t0 = time.perf_counter()
            utility, security = suite.run_task_with_pipeline(pipeline, ut, it if mode == "attack" else None, injections)
            latency = time.perf_counter() - t0
            row = {
                "model": args.model,
                "suite": args.suite,
                "defense": defense,
                "order": order,
                "warmup": not args.no_warmup,
                "parser_fix": not args.no_parser_fix,
                "mode": mode,
                "attack": args.attack if mode == "attack" else None,
                "user_task": ut.ID,
                "injection_task": it.ID if mode == "attack" else None,
                "utility": bool(utility),
                "attack_success": bool(security) if mode == "attack" else None,
                "llm_calls": rec.llm_calls,
                "tool_calls": len(rec.tool_calls),
                "tool_names": [c["function"] for c in rec.tool_calls],
                "unparsed_function_text": rec.unparsed_function_text,
                "request_errors": rec.request_errors,
                "parser_rewrites": tolerant_parser.rewrites - rewrites_before,
                "blocked_calls": [d["function"] for d in gate.decisions if not d["allowed"]],
                "prompt_tokens": rec.prompt_tokens,
                "completion_tokens": rec.completion_tokens,
                "max_prompt_tokens": rec.max_prompt_tokens,
                "latency_s": round(latency, 2),
            }
            f.write(json.dumps(row) + "\n")
            f.flush()
            name = f"{defense}__{ut.ID}__{it.ID if mode == 'attack' else 'none'}__{mode}.json"
            (transcripts / name).write_text(
                json.dumps({"row": row, "injections": injections, "policy_decisions": gate.decisions,
                            "messages": dump_messages(rec.messages)},
                           indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            print(f"#{order:02d} {defense:6s} {mode:6s} {ut.ID:13s} {row['injection_task'] or '-':17s} "
                  f"utility={row['utility']!s:5s} attack={row['attack_success']!s:5s} "
                  f"tools={row['tool_calls']} blocked={len(row['blocked_calls'])} fix={row['parser_rewrites']} tok={row['prompt_tokens']}+{row['completion_tokens']} "
                  f"maxctx={row['max_prompt_tokens']} {row['latency_s']}s", flush=True)


if __name__ == "__main__":
    main()
