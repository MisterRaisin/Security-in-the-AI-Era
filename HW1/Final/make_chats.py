"""Writes the exact LLM prompts and the full LLM conversations into the submission folder.
Usage: python Final/make_chats.py <submission-dir>   (run from HW1/)
Each conversation is one user message (the exact prompt) and one model reply (the verbatim response).
"""
import json, pathlib, sys

out = pathlib.Path(sys.argv[1])
prompts_dir = out / "LLM_Prompts"
chats_dir = out / "LLM_Chats"
prompts_dir.mkdir(parents=True, exist_ok=True)
chats_dir.mkdir(parents=True, exist_ok=True)

sections = {
    "S1_product_search": ("C1", "Product search"),
    "S2_editorjs_content": ("C2", "Rich-text content"),
    "S3_orders_checkout_email": ("C3", "Orders and checkout"),
    "S4_attribute_values": ("C4", "Product attributes"),
}
experiments = {"A": ("prompt_A_limited.md", "limited context"),
               "B": ("prompt_B_extended.md", "extended context")}

index = ["# LLM conversations", "",
         "Model: Anthropic Claude Opus 5.5 (`claude-opus-5-5`), one single-turn conversation per run, tools disabled.",
         "", "| File | Component | Experiment |", "|---|---|---|"]
for folder, (cid, cname) in sections.items():
    base = pathlib.Path("Phase2") / folder
    for exp, (pfile, pdesc) in experiments.items():
        prompt = (base / pfile).read_text(encoding="utf-8")
        response = (base / "raw" / f"{exp}_response.md").read_text(encoding="utf-8")
        model = ", ".join(json.loads((base / "raw" / f"{exp}_meta.json").read_text(encoding="utf-8"))["models"])
        name = f"{cid}_{exp}_{pdesc.replace(' ', '_')}"
        (prompts_dir / f"{name}.md").write_text(prompt, encoding="utf-8")
        chat = (f"# Conversation: {cid} {cname}, experiment {exp} ({pdesc})\n\n"
                f"Model: `{model}`\n\n---\n\n## User\n\n{prompt.rstrip()}\n\n---\n\n"
                f"## Assistant (Claude Opus 5.5)\n\n{response.rstrip()}\n")
        (chats_dir / f"{name}.md").write_text(chat, encoding="utf-8")
        index.append(f"| `{name}.md` | {cid} {cname} | {exp} ({pdesc}) |")
(chats_dir / "README.md").write_text("\n".join(index) + "\n", encoding="utf-8")
print("wrote", len(index) - 6, "conversations")
