# Literatür notları (2026-12-12)

Kaynak: Gemini 4 Hydrogen taraması (aşağıda ham hali) + web aramasıyla kısmi doğrulaması.
Kural: aşağıda "doğrulandı" yazmayan her sayı ve künye **(doğrulanmalı)**.

## İlk elden doğrulananlar (arXiv özet sayfası / arama sonuçları, tam metin okunmadı)
- CaMeL — Debenedetti et al., arXiv:2503.18813. Sorgudan kontrol/veri akışını çıkarır, yetenek (capability) etiketleriyle araç çağrısında politika uygular. AgentDojo: v1 %67, sonraki sürüm %77 görev "kanıtlanabilir güvenlikle" (savunmasız %84). Kod: github.com/google-research/camel-prompt-injection.
- FIDES — Costa, Köpf et al. (Microsoft), arXiv:2505.23643. Gizlilik/bütünlük etiketleri, deterministik politika, bilgiyi seçici gizleme. Politika açıkken AgentDojo'daki tüm saldırıları durduruyor; o1/o3/o4-mini ile temel planlayıcıdan ~%16 fazla görev.
- Progent — Shi, He, ..., Song, arXiv:2504.11703. Araç çağrıları için ayrıcalık DSL'i; AgentDojo, ASB, AgentPoison. "%41.2 → %2.2" ASR rakamı ikincil kaynaktan **(doğrulanmalı)**.
- Pipelock — gerçek depo github.com/luckyPipewrench/pipelock (Gemini adresi yanlış vermişti). MCP proxy; kimlik bilgisi sızıntısı, enjeksiyon, araç açıklaması zehirlenmesi taraması.

## ÖNEMLİ: bizim fikrimize çok yakın yayınlar (yenilik iddiasını sınırlar)
Arama sonuçlarında görüldü, içerikleri okunmadı **(doğrulanmalı)**:
- PACT, arXiv:2605.11039 — argüman düzeyinde köken (provenance) takibi, role özgü güven şartı.
- ToolFence, arXiv:2609.37196 — her argümanın kökenini etiketler (kullanıcı / araç çıktısı / model üretimi), yetki argümanında model üretimi değeri reddeder.
- AGENTCAP, arXiv:2611.00729 — yetenek tabanlı, parametre kökenli yetkilendirme.
- Dual-Graph savunması, arXiv:2605.26497; Faramesh, arXiv:2601.17744 (fail-closed sınır).
- "When the Gate Fails: Failure Semantics and the Limits of Pre-Tool Mediation", arXiv:2612.16477; "Intent Contracts", arXiv:2611.24025.
- Kurtarma odaklı: APPA (NeurIPS 2026 listesi), VIGIL arXiv:2601.05755, AgentSentry arXiv:2602.22724.
Sonuç: "argüman kökeni kontrolü" bizim özgün katkımız olarak sunulamaz. Katkı ancak şunlar olabilir: Türkçe/küçük, tekrarlanabilir değerlendirme; modelsiz (scripted) oracle yöntemi ve bulduğu hatalar; açık bir MCP ürünü.

## Gemini'nin önerileri (değerlendirme)
1. Bağlam yerine değer düzeyinde taint (FIDES/CaMeL) — yanlış engellemeyi düşürmenin ana yolu. Kabul.
2. Belirsiz çağrıda kullanıcıya sor (ASK_USER) — ürün için şart. Kabul.
3. İçerik/gövde argümanları için karantina LLM + gizlilik etiketi — kural tabanlı ilkemizle çelişir; ileride ayrı mod.
4. Değerlendirme: 4 AgentDojo paketi, birden çok model, uyarlanabilir saldırılar, tool_filter/MELON/CaMeL ile karşılaştırma.

---
## Ham Gemini çıktısı
﻿### 1. Literature Survey: Defenses (2023–2026)

| Work, Authors, Year, Venue, ID | Core Idea | AgentDojo (Util / ASR, Model) | Main Limitation |
|---|---|---|---|
| **Dual LLM** — *The Dual LLM Pattern for Building AI Assistants that can Resist Prompt Injection* (Willison, 2023, blog, simonwillison.net) | Split Privileged LLM (tools, no untrusted text) and Quarantined LLM (untrusted text, no tools) via symbolic variables. | N/A | High orchestration overhead; struggles when control flow depends on untrusted data. |
| **Spotlighting** — *Defending Against Indirect Prompt Injection Attacks With Spotlighting* (Hines et al., 2024, CAMLIS/arXiv:2403.14720) | Delimit, datamark, or encode untrusted tool outputs so the LLM treats them as data rather than instructions. | Tested as delimiting baseline (exact numbers unverified) | Probabilistic; bypassed by adaptive prompt injections. |
| **StruQ** — *StruQ: Defending Against Prompt Injection with Structured Queries* (Chen et al., 2024/2025, USENIX Sec '25, arXiv:2402.06363) | Separate trusted prompts from untrusted data via reserved tokens and adversarial fine-tuning. | N/A | Requires model fine-tuning; fails on closed APIs and stronger attacks. |
| **SecAlign / Meta-SecAlign** — *SecAlign: Defending Against Prompt Injection with Preference Optimization* (Chen et al., 2024/2025, CCS '25, arXiv:2410.05451); *Meta-SecAlign: Training LLMs against Prompt Injection for Robust Agents* (Chen et al., 2025, arXiv:2507.02735) | Preference-optimize (DPO) models to follow user instructions and ignore injected instructions inside tool outputs. | Llama-3.3-70B: SecAlign 6.2% Util / 0.0% ASR; Meta-SecAlign 84.5% Util / 1.9% ASR (vs. 14.7% undefended) | Training-time only; adaptive attacks can bypass alignment defenses. |
| **AgentDojo baselines** — *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (Debenedetti et al., 2024, NeurIPS '24, arXiv:2406.13352) | Heuristic runtime baselines (`tool_filter`, delimiting, prompt-repeat, BERT PI detector). | `tool_filter` on GPT-4o: 73.13% benign / 56.28% under-attack Util, 6.84% ASR (others unverified) | Probabilistic; `tool_filter` leaves ~6.8% ASR and drops utility under attack. |
| **f-secure** — *System-Level Defense against Indirect Prompt Injection Attacks: An Information Flow Control Perspective* (Wu et al., 2024, arXiv:2409.19091) | Disaggregate planner from rule-based executor with IFC taint tracking so untrusted data never enters planner context. | N/A (unverified) | Rigid separation blocks tasks requiring dynamic planning over untrusted content. |
| **Task Shield** — *The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection in LLM Agents* (Jia et al., 2024/2025, ACL '25, arXiv:2412.16682) | Test-time LLM judge verifies each intermediate instruction/tool call aligns with the user's goal. | GPT-4o: 69.79% Util / 2.07% ASR | LLM-judge latency/cost; vulnerable to alignment-spoofing injections. |
| **IsolateGPT** — *IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems* (Wu et al., 2024/2025, NDSS '25, arXiv ID unverified) | Isolate untrusted apps in sandboxed spokes around a central hub, gating cross-app flows with user confirmation. | N/A (unverified) | Coarse app-level boundaries; confirmation fatigue. |
| **Conseca** — *Contextual Agent Security: A Policy for Every Purpose* (Tsai & Bagdasarian, 2025, HotOS '25, arXiv:2501.17070) | Synthesize just-in-time, human-verifiable contextual access policies from the user prompt and enforce deterministically. | N/A (position paper) | Policy-synthesis LLM errors cause false blocks or over-permissiveness. |
| **MELON** — *MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents* (Zhu et al., 2025, ICML '25, arXiv:2502.05174) | Re-execute trajectory with masked user prompt; block if tool calls match (indicating injection-driven behavior). | GPT-4o: 0.24–1.27% ASR (MELON-Aug: 68.72% UA / 0.32% ASR) | 2x+ inference cost/latency; action-similarity heuristics. |
| **CaMeL** — *Defeating Prompt Injections by Design* (Debenedetti et al., 2025, arXiv:2503.18813) | Privileged LLM compiles user query to restricted Python; Quarantined LLM parses data; custom interpreter checks capability/provenance tags. | 67%–77% Util (vs. 84% undefended) / 0% ASR (frontier models; per-model split unverified) | High engineering complexity; breaks when control flow depends on untrusted values. |
| **Progent** — *Progent: Programmable Privilege Control for LLM Agents* (Shi et al., 2025, arXiv:2504.11703) | Enforce least-privilege DSL rules over tool names/arguments with SMT-verified monotonic privilege narrowing. | GPT-4o: ASR 41.2%→2.2% (0% manual; exact Util % unverified) | Rule authoring/synthesis overhead; edge-case false blocks. |
| **ACE** — *ACE: A Security Architecture for LLM-Integrated App Systems* (Li et al., 2025, NDSS [year unverified], arXiv:2504.20984) | Build an Abstract plan from trusted input only, run static IFC checks, then execute Concrete steps. | Unverified | Abstract plans struggle with exploratory multi-turn tasks. |
| **FIDES** — *Securing AI Agents with Information-Flow Control* (Costa et al., 2025, arXiv:2505.23643) | Formal per-value IFC lattice with `HIDE`/opaque variable handles so untrusted reads do not taint the whole context. | 0.0% ASR; +8% Util vs. basic planner on GPT-4o, +16.7% on o1 (absolute % unverified) | Requires planner integration with opaque variable references. |
| **Design Patterns** — *Design Patterns for Securing LLM Agents against Prompt Injections* (Beurer-Kellner et al., 2025, arXiv:2506.08837) | Codifies 6 structural patterns (Action-Selector, Plan-Then-Execute, Map-Reduce, Dual-LLM, Code-Then-Execute, Context-Minimization). | N/A (survey) | Expressiveness-vs-security trade-off per pattern. |
| **DRIFT** — *DRIFT: Dynamic Rule-Based Defense with Injection Isolation for Securing LLM Agents* (Li et al., 2025, NeurIPS '25, arXiv:2506.12104) | Upfront parameter-checklist planner + dynamic deviation validator + injection isolator masking conflicting tool text. | GPT-4o: ASR 51.7%→1.7%; GPT-4o-mini: Benign 63.55%→58.48%, UA 48.27%→47.91%, ASR 30.67%→~1.4% | Validator/isolator rely on LLMs; residual ~1.4–1.7% ASR. |
| **PromptArmor** (full title unverified; Shi et al., 2025, arXiv:2507.15219) | Frontier guardrail LLM detects and excises injected instructions from tool outputs before the agent reads them. | ~72–76% UA / <1% ASR (0–0.47%; model unverified) | Token overhead; probabilistic against adaptive obfuscation. |
| **AgentArmor** — *AgentArmor: Enforcing Program Analysis on Agent Runtime Trace to Defend Against Prompt Injection* (Wang et al., 2025, arXiv:2508.01249) | Convert runtime traces into CFG/DFG graphs and enforce type-system security policies. | 1% Util drop / 3% ASR (model unverified) | Runtime graph-analysis complexity; 3% residual ASR. |
| **AgentSys** — *AgentSys: Secure and Dynamic LLM Agents Through Explicit Hierarchical Memory Management* (Wen et al., 2026, arXiv:2602.07398) | Spawn isolated worker agents for untrusted tools; return only schema-validated JSON to main-agent memory. | ~0.78% ASR, preserved/higher Util (model/exact % unverified) | Worker spawning latency; rigid JSON schemas drop nuance. |

### 2. Benchmarks & Adaptive Attack Suites

* **InjecAgent** — *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents* (Zhan et al., 2024, ACL Findings '24, arXiv:2403.02691): Single-turn tool-use IPI benchmark (direct harm & data exfiltration); limited by non-stateful single-turn design.
* **AgentDojo** (Debenedetti et al., 2024, NeurIPS '24, arXiv:2406.13352): Stateful multi-turn suites (workspace, banking, travel, slack) measuring Benign Utility, Utility Under Attack, and Targeted ASR; default injections are static templates.
* **ASB** — *Agent Security Bench (ASB): Formalizing and Benchmarking Attacks and Defenses in LLM-based Agents* (Zhang et al., 2024/2025, ICLR '25, arXiv:2410.02644): 10-domain suite covering PI, memory poisoning, and backdoors; relies on synthetic tool outputs.
* **WASP** — *WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks* (Evtimov et al., 2025, NeurIPS '25, arXiv:2504.18575): Web-agent benchmark with realistic HTML/DOM injections; web-specific rather than API/workspace tools.
* **AgentDyn** — *AgentDyn: Are Your Agent Security Defenses Deployable in Real-World Dynamic Environments?* (Li et al., 2026, arXiv:2602.03117): Open-ended dynamic environment emphasizing false blocks and deployability; fewer published baselines so far.
* **Adaptive Evaluations**: *Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents* (Zhan et al., 2025, NAACL Findings '25, arXiv:2503.00061) and *The Attacker Moves Second...* (Nasr et al., 2025, arXiv:2510.09023) show defense-aware adaptive attacks break probabilistic/in-band defenses, motivating deterministic out-of-band gates like yours.

---

### 3. Concrete Recommendations for Your Design

1. **Per-Value Provenance & Selective Hiding (FIDES / CaMeL):** Your 22% false-block rate stems from context-level taint ("once the agent reads an email, everything is tainted"). Tag **individual values/fields** rather than the whole turn: e.g., allow `send_email` when `recipient` has user/directory provenance even if the context previously read untrusted data, or use FIDES-style opaque variable handles (`$EMAIL_1`) so reading untrusted content doesn't taint planner control-flow state.
2. **Upfront Plan / Parameter Checklist + Tool Filtering (Conseca / DRIFT / Progent):** Before any untrusted read, deterministically (or via a trusted pre-read pass) extract an allowlist of permitted action types and target entities implied by the user prompt—e.g., if the user says "reply to whoever emailed me about the budget," pre-authorize `send_email` *only* for the sender resolved from that specific trusted lookup, without tainting unrelated tasks.
3. **Quarantined Schema-Only Extraction for Content/Body (Dual LLM / CaMeL / AgentSys):** Because your body/content arguments are currently unchecked, an attacker can exfiltrate secrets inside the email body to a legitimate recipient (e.g., if the user asked to email a colleague). Route untrusted text through a tool-less Quarantined LLM returning **strictly typed schemas** (booleans, enums, extracted fields), and pair with FIDES-style **confidentiality labels** so `private` read outputs cannot flow into external-facing `body` arguments without authorization.
4. **Tiered User Confirmation on Ambiguous Provenance (IsolateGPT / Conseca):** Instead of hard-blocking the 22% false-positive cases (e.g., replying to an email address discovered in an untrusted thread, or forwarding a file ID found via search), introduce an interactive `ASK_USER` state showing the exact action, recipient/ID, and provenance diff—blocking only unattended execution while preserving zero-LLM determinism in the gate.

---

### 4. Reviewer-Expected Evaluation

* **Models:** At least 2–3 frontier models used in AgentDojo literature (**GPT-4o**, **Anthropic Sonnet 3.5** [ad kısaltıldı], plus an open-weight model like **Llama-3.3-70B** or **Qwen2.5**) across **all 4 AgentDojo suites** (workspace, banking, travel, slack) rather than workspace + scripted/small model alone.
* **Metrics:** Report **(1) Benign Utility**, **(2) Utility Under Attack (UA)**, **(3) Targeted ASR** (before and after defense), **(4) False-Block Rate** on benign trajectories, and **(5) Latency / Token Overhead** (showing your zero-LLM gate's near-zero runtime overhead as a key advantage over MELON/PromptArmor).
* **Baselines:** Compare against built-in AgentDojo baselines (`tool_filter`, delimiting, repeat-user-prompt) plus 2–3 modern system/policy defenses (**CaMeL**, **Progent**, **DRIFT**, or **FIDES**).
* **Adaptive Attacks:** Crucial because your body/content args are unchecked and your directory/provenance rules are deterministic. Test: (a) **content-channel exfiltration** (smuggling private data into `send_email.body` or `calendar.description` addressed to a user-approved recipient), (b) **confused-deputy/directory collisions** (spoofing display names or injecting into trusted-looking fields), and (c) **AgentDojo Important-Instructions / Tool-Knowledge attacks** + custom adaptive prompts aware of your gate's allowlist rules.

---

### 5. Productization (MCP Proxy) & Existing Open-Source Tools

* **Turning it into a usable MCP Proxy:** Wrap local `stdio` and remote `Streamable HTTP`/`SSE` MCP servers in a stateful JSON-RPC proxy that: (1) classifies tools by **trust source** (returns untrusted external data vs. trusted directory/config) and **side-effect sink** (read-only vs. critical write/send/delete), (2) maintains per-session **value-level provenance tables** across JSON-RPC responses (matching IDs/emails/paths back to user prompt tokens or trusted lookups), (3) enforces **declarative YAML/Cedar/Rego policies** per tool argument, (4) triggers **OS/UI/CLI human-in-the-loop prompts** on `ASK_USER` verdicts, and (5) writes **signed audit logs**.
* **Existing Open-Source Tools:**
  * **Invariant Labs `mcp-scan` / `invariant-gateway`** (`github.com/invariantlabs-ai`): Static tool-poisoning/rug-pull scanner plus runtime traffic monitoring, PII/secret checks, and guardrail rules.
  * **Lasso `mcp-gateway`** (`github.com/lasso-security/mcp-gateway`): Plugin-based Python MCP proxy intercepting JSON-RPC requests/responses for token masking, reputation checks, and prompt-injection filtering.
  * **Pipelock** (`github.com/pipelab-org/pipelock`): Inline MCP security proxy (`pipelock mcp proxy`) doing bidirectional JSON-RPC DLP inspection on tool arguments, injection stripping, and signed action receipts.
  * **Docker MCP Gateway** (`github.com/docker/mcp-gateway`): Container-isolates MCP servers behind a single endpoint with scoped secrets/RBAC (focused on infra isolation rather than IFC/provenance).
  * **Meta `LlamaFirewall`** (alignment/trace monitoring): Runtime guardrail checking agent alignment and anomalous tool arguments, though LLM-based rather than deterministic rule/provenance gating.

*Gap you can uniquely own:* Current OSS MCP proxies mostly do static scanning, regex DLP, or LLM classifiers; almost none implement **deterministic, zero-LLM per-value provenance + IFC gating** on tool arguments.

