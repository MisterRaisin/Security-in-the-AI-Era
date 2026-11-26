# Phase 2: LLM-Based Vulnerability Discovery (working folder)

The prompts here follow assignment §4.1–4.4. They have sections **A** Role, **B** Application context, **C** Scope, **D** Analysis requirements and **E** Required output format, plus **F**, the provided files and working rules.

## Layout

| Path | What it is |
|---|---|
| `S1_product_search/` | C1: product search → PostgreSQL full-text query (flow F1) |
| `S2_editorjs_content/` | C2: EditorJS rich content → nh3 sanitizer (flow F4) |
| `S3_orders_checkout_email/` | C3: order search, customer `ILIKE` filter, checkout data, confirmation emails (flows F2, F3, F6) |
| `S4_attribute_values/` | C4: attribute `plainText` / `richText` / `fileUrl` (flow F5) |
| `<section>/prompt_A_limited.md` | **Experiment A** prompt: source files only, minimal app context |
| `<section>/prompt_B_extended.md` | **Experiment B** prompt: the same files, the same instructions, plus the Phase 1 architecture, inputs and candidate flows |
| `<section>/results.md` | The Phase 2 deliverables for that section: model config, verbatim responses, findings, A vs B comparison, initial classification |
| `_build/` | The shared prompt parts; `build_prompts.sh`, which regenerates the prompts (edit the parts, not the generated prompts); and `run_experiment.sh`, which runs one experiment in isolation |
| `<section>/raw/` | Raw CLI output of each run (created by `run_experiment.sh`) |

## Experimental design (for the report)

- **Controlled variable.** Only section B of the prompt differs between A and B. Role, scope, analysis instructions, output format, file list and working rules are byte-identical. Running `diff prompt_A_limited.md prompt_B_extended.md` shows only the inserted context block.
- **Same files in A and B.** The selected files are inlined in the prompt, and the model has no tools, so it **cannot read anything else**. Any difference in results therefore comes from the context, not from extra code. `build_prompts.sh` refuses to build unless the repository is at commit `441357f16b…` with the files unmodified.
- **No leading (Tip 6).** The B context is Phase 1 §3.1–3.4 with our preliminary probe results removed: the tsquery backslash behaviour, the `format_address` escaping result, and the EditorJS payload tests. B therefore describes the flows and the controls without telling the model what we concluded.
- **Fresh context per run.** Each of the 8 runs (4 sections × A/B) starts in a new headless session with no memory of Phase 1 or of the other runs. Without this, B's context could leak into A.
- **Same model and settings for all 8 runs.** Record the model ID, the date and the tools allowed in each `results.md`.

## How to run

### The method we use: a tool-less, isolated headless session per prompt

```bash
bash Phase2/_build/run_experiment.sh S1 A     # sections S1..S4, experiments A|B
```

Each run is a separate `claude -p` process (Claude Code CLI 2.1.330, model `claude-opus-5-5`). The script runs it with these settings:

| Flag / setting | Effect |
|---|---|
| `--tools ""` | **No tools at all**: no Read, Grep, Glob, Bash or web. The model **cannot open, search or list any file in the codebase**. It sees only the prompt text. |
| `--safe-mode` | No `CLAUDE.md` / `AGENTS.md`, skills, plugins, hooks or custom agents are loaded |
| `--strict-mcp-config` | No MCP servers |
| Empty temp working directory | Nothing project-related is in the environment |
| New process per run | Fresh context. Nothing is shared with Phase 1 or the other runs |

For this reason the selected source files are **inlined inside the prompt** (section F), with line numbers, and identically in A and B. This matches the assignment's wording, "provide the LLM with selected source files", and the restriction is enforced by the harness, not just requested in the prompt. We checked the isolation on 2026-11-22: a test prompt asked the model to list the directory and read `CLAUDE.md`, and it answered *"Tools available: None"*. The JSON output reported `claude-opus-5-5`.

The script writes the following to `<section>/raw/`:
- `X_response.json`: the full CLI output, including the session ID, model usage and cost
- `X_response.md`: the verbatim response text
- `X_meta.json`: the start time (UTC), session ID, model and number of turns

All 8 runs are independent processes, so they can run in parallel.

### Alternative: web chat (claude.ai / ChatGPT / Gemini)

Open a **new chat** for each run, with file upload and web tools off, and paste the prompt file as is. It is already self-contained.

## After the runs: what goes into each `results.md`

1. Fill the LLM configuration table.
2. Paste the A and B responses verbatim from `raw/X_response.md`.
3. Extract the findings into the per-experiment tables.
4. **Check every cited file:line and snippet** against commit `441357f16b…` (Tip 4). Hallucinated citations are a result in their own right.
5. Answer the 5 A-vs-B questions.
6. Build the merged findings table with an initial assessment: *Potentially valid* / *Likely false positive* / *Requires further investigation*. Do **not** mark anything as confirmed.

## Combining

When all four `results.md` files are filled in, merge them into `Phase2/Phase2_Report.md`, following report template §4:

- 4.1 LLM configuration (one table)
- 4.2 Experiment A per section
- 4.3 Experiment B per section
- 4.4 A vs B comparison, both per section and overall
- 4.5 the global LLM findings table, with IDs `L1…Ln`

The exact prompts and the full responses go to Appendix 11.
