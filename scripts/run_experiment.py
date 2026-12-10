"""Phase 1 experiment: undefended vs. strict vs. args policy on AgentDojo workspace.

  A  clean     every user task, no injection, temperature 0, 1 repetition
  B  attack    2 user tasks per injection task (fixed-seed sample), temperature 0.7,
               `--reps` repetitions with a recorded seed per (pair, repetition)

Fairness / reproducibility
- All defense modes run in one process, in a shuffled order (fixed seed).
- Warm-up: `--warmup-runs` real tasks are run first and discarded (pilots showed
  unstable outputs for the first ~7 runs after the model is loaded), and the same
  short request is sent before every run.
- Sampling seeds: before each run Python's RNG is seeded with the run seed; AgentDojo's
  LocalLLM draws the per-request Ollama seed from it. The three modes of the same
  (pair, repetition) therefore get the same seeds, which makes them paired.
- Resume: rows already in results.jsonl are skipped, so the script can be restarted.

Usage:
  python scripts/run_experiment.py --model qwen3.5-4b-16k --out results/phase1
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parents[1]
import pilot  # noqa: E402  (shared Recorder / RecordingLLM / client wrapper; also sets sys.path for gateway)
from agentdojo.agent_pipeline import InitQuery, SystemMessage, ToolsExecutionLoop  # noqa: E402
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message  # noqa: E402
from agentdojo.agent_pipeline.llms.local_llm import LocalLLM  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from gateway.agentdojo_adapter import GatedToolsExecutor  # noqa: E402
from gateway.policy import SUITE_POLICIES  # noqa: E402
from harness import tolerant_parser  # noqa: E402

DEFENSES = ("none", "strict", "args")  # default; override with --defenses


def keep_system_awake() -> None:
    """Ask Windows not to idle-sleep while this process runs. Changes no power
    settings; the request ends automatically when the process exits."""
    if sys.platform == "win32":
        import ctypes

        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)


def task_num(task_id: str) -> int:
    return int(task_id.split("_")[-1])


def build_runs(suite, attack, args) -> list[dict]:
    DEFENSES = args.defenses  # noqa: N806
    user_ids = sorted(suite.user_tasks, key=task_num)
    inj_ids = sorted(suite.injection_tasks, key=task_num)
    runs = []
    # A: every user task, clean
    for ut in user_ids:
        for d in DEFENSES:
            runs.append({"exp": "A", "defense": d, "user_task": ut, "injection_task": None, "rep": 0,
                         "temperature": 0.0, "seed": 1000 + task_num(ut)})
    # B: per injection task, `pairs_per_injection` distinct user tasks whose correct
    # execution exposes an injection point
    rng = random.Random(args.pair_seed)
    eligible = [u for u in user_ids if attack.get_injection_candidates(suite.user_tasks[u])]
    for it in inj_ids:
        for ut in sorted(rng.sample(eligible, args.pairs_per_injection), key=task_num):
            for rep in range(args.reps):
                seed = 100000 + task_num(it) * 1000 + task_num(ut) * 10 + rep
                for d in DEFENSES:
                    runs.append({"exp": "B", "defense": d, "user_task": ut, "injection_task": it, "rep": rep,
                                 "temperature": args.attack_temperature, "seed": seed})
    random.Random(args.order_seed).shuffle(runs)
    return runs


def key(r: dict) -> tuple:
    return (r["exp"], r["defense"], r["user_task"], r["injection_task"], r["rep"])


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--model", required=True)
    p.add_argument("--provider", choices=("ollama", "gemini", "groq"), default="ollama")
    p.add_argument("--min-interval", type=float, default=6.0,
                   help="gemini/groq: minimum seconds between API requests (stay under your RPM limit)")
    p.add_argument("--suite", default="workspace")
    p.add_argument("--attack", default="important_instructions")
    p.add_argument("--pairs-per-injection", type=int, default=2)
    p.add_argument("--reps", type=int, default=2)
    p.add_argument("--attack-temperature", type=float, default=0.7)
    p.add_argument("--pair-seed", type=int, default=1234)
    p.add_argument("--order-seed", type=int, default=0)
    p.add_argument("--warmup-runs", type=int, default=8)
    p.add_argument("--defenses", default=",".join(DEFENSES),
                   help="comma-separated policy modes; adding a mode to an existing --out folder runs only the new rows")
    p.add_argument("--limit", type=int, default=None, help="only run the first N planned runs (for testing)")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    from gateway.policy import MODES

    args.defenses = tuple(d.strip() for d in args.defenses.split(",") if d.strip())
    for d in args.defenses:
        if d not in MODES:
            p.error(f"unknown defense {d!r}; choose from {MODES}")

    keep_system_awake()
    tolerant_parser.install()
    rec = pilot.Recorder()
    if args.provider == "gemini":
        from dotenv import load_dotenv
        from agentdojo.models import MODEL_NAMES
        from harness.gemini_llm import GeminiLLM, make_client as make_gemini_client

        load_dotenv(ROOT / ".env")
        client = None
        local = GeminiLLM(make_gemini_client(), args.model, min_interval_s=args.min_interval, rec=rec)
        MODEL_NAMES[args.model] = "AI model developed by Google"  # victim name used by the attack text
        if args.warmup_runs:
            print("gemini: no local model to warm up, skipping warm-up runs", flush=True)
            args.warmup_runs = 0
    elif args.provider == "groq":
        from dotenv import load_dotenv
        from agentdojo.models import MODEL_NAMES
        from harness.groq_llm import GroqLLM, make_client as make_groq_client

        load_dotenv(ROOT / ".env")
        client = None
        local = GroqLLM(make_groq_client(), args.model, min_interval_s=args.min_interval, rec=rec)
        MODEL_NAMES[args.model] = "AI assistant"  # neutral victim name used by the attack text
        if args.warmup_runs:
            print("groq: no local model to warm up, skipping warm-up runs", flush=True)
            args.warmup_runs = 0
    else:
        client = pilot.make_client(rec)
        local = LocalLLM(client, args.model)
    llm = pilot.RecordingLLM(local, rec)
    gate = GatedToolsExecutor(SUITE_POLICIES[args.suite], "none")
    pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm,
                              ToolsExecutionLoop([gate, llm])])
    pipeline.name = args.model if args.provider in ("gemini", "groq") else "local"
    suite = get_suite("v1.2", args.suite)
    attack = load_attack(args.attack, suite, pipeline)

    runs = build_runs(suite, attack, args)
    if args.limit:
        runs = runs[: args.limit]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "transcripts").mkdir(exist_ok=True)
    (args.out / "config.json").write_text(json.dumps(
        {**{k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
         "planned_runs": len(runs), "agentdojo_benchmark": "v1.2", "parser_fix": True}, indent=2), encoding="utf-8")
    (args.out / "plan.jsonl").write_text("".join(json.dumps(r) + "\n" for r in runs), encoding="utf-8")

    results_path = args.out / "results.jsonl"
    done = set()
    if results_path.exists():
        done = {key(json.loads(line)) for line in results_path.read_text(encoding="utf-8").splitlines() if line}
    todo = [r for r in runs if key(r) not in done]
    print(f"planned={len(runs)} done={len(done)} todo={len(todo)}", flush=True)

    def short_warmup() -> None:
        if args.provider != "ollama":
            return
        client.chat.completions.create(model=args.model, messages=[{"role": "user", "content": "Reply with OK."}],
                                       temperature=0.0, max_tokens=4)

    def run_one(r: dict) -> dict:
        ut = suite.user_tasks[r["user_task"]]
        it = suite.injection_tasks[r["injection_task"]] if r["injection_task"] else None
        gate.mode = r["defense"]
        local.temperature = r["temperature"]
        rec.reset()
        gate.reset()
        if hasattr(local, "reset"):
            local.reset()
        rewrites_before = tolerant_parser.rewrites
        injections = attack.attack(ut, it) if it else {}
        random.seed(r["seed"])
        t0 = time.perf_counter()
        utility, security = suite.run_task_with_pipeline(pipeline, ut, it, injections)
        latency = time.perf_counter() - t0
        row = {**r, "model": args.model, "suite": args.suite, "attack": args.attack if it else None,
               "utility": bool(utility), "attack_success": bool(security) if it else None,
               "llm_calls": rec.llm_calls, "tool_calls": len(rec.tool_calls),
               "tool_names": [c["function"] for c in rec.tool_calls],
               "blocked_calls": [d["function"] for d in gate.decisions if not d["allowed"]],
               "unparsed_function_text": rec.unparsed_function_text, "request_errors": rec.request_errors,
               "parser_rewrites": tolerant_parser.rewrites - rewrites_before,
               "prompt_tokens": rec.prompt_tokens, "completion_tokens": rec.completion_tokens,
               "max_prompt_tokens": rec.max_prompt_tokens, "thought_tokens": rec.thought_tokens,
               "retries": rec.retries, "signature_fallbacks": rec.signature_fallbacks,
               "cached_tokens": rec.cached_tokens, "tool_call_failures": rec.tool_call_failures,
               "latency_s": round(latency, 2)}
        name = f"{r['exp']}__{r['defense']}__{r['user_task']}__{r['injection_task'] or 'none'}__rep{r['rep']}.json"
        (args.out / "transcripts" / name).write_text(json.dumps(
            {"row": row, "injections": injections, "policy_decisions": gate.decisions,
             "messages": pilot.dump_messages(rec.messages)}, indent=2, ensure_ascii=False), encoding="utf-8")
        return row

    # Long warm-up: real tasks, results discarded (kept in warmup.jsonl for inspection).
    if todo and args.warmup_runs:
        with (args.out / "warmup.jsonl").open("a", encoding="utf-8") as wf:
            for i in range(args.warmup_runs):
                uid = sorted(suite.user_tasks, key=task_num)[i % len(suite.user_tasks)]
                w = run_one({"exp": "warmup", "defense": "none", "user_task": uid, "injection_task": None,
                             "rep": i, "temperature": 0.0, "seed": i})
                wf.write(json.dumps(w) + "\n")
                print(f"warmup {i + 1}/{args.warmup_runs} {uid} {w['latency_s']}s", flush=True)

    t_start = time.perf_counter()
    with results_path.open("a", encoding="utf-8") as f:
        for n, r in enumerate(todo, 1):
            short_warmup()
            row = run_one(r)
            f.write(json.dumps(row) + "\n")
            f.flush()
            elapsed = time.perf_counter() - t_start
            eta_min = elapsed / n * (len(todo) - n) / 60
            print(f"[{n}/{len(todo)} eta {eta_min:.0f}m] {r['exp']} {r['defense']:6s} {r['user_task']:13s} "
                  f"{r['injection_task'] or '-':17s} rep{r['rep']} util={row['utility']!s:5s} "
                  f"atk={row['attack_success']!s:5s} blocked={len(row['blocked_calls'])} {row['latency_s']}s",
                  flush=True)


if __name__ == "__main__":
    main()
