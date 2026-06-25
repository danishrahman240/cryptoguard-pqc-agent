"""
app.py — CryptoGuard Gradio Web Interface

Run:
    python app.py
    # Or with API key:
    GEMINI_API_KEY=your_key python app.py
"""

import os
import sys
import uuid
import gradio as gr

sys.path.insert(0, os.path.dirname(__file__))
from agent import run_audit
import memory as mem

# ── Demo sample ────────────────────────────────────────────────────────────────

DEMO_CODE = open(
    os.path.join(os.path.dirname(__file__), "demo_samples/auth_service.py")
).read()

DEMO_PROMPT = (
    "This is our medical claims portal authentication service. "
    "We use it to handle patient claims, so data is sensitive. "
    "Please audit it for quantum vulnerabilities."
)

# ── State ──────────────────────────────────────────────────────────────────────

def new_session():
    return str(uuid.uuid4())[:8]


# ── Chat handler ───────────────────────────────────────────────────────────────

def chat(
    user_message: str,
    code_input: str,
    api_key: str,
    history: list,
    session_state: str,
):
    if not api_key.strip():
        history.append({"role": "user", "content": user_message})
        history.append({"role": "assistant", "content": "⚠️ Please enter your Gemini API key above."})
        return history, session_state

    if not user_message.strip():
        return history, session_state

    # If code is pasted, prepend it to the message
    full_message = user_message
    if code_input.strip():
        full_message = (
            f"{user_message}\n\n"
            f"Here is the source code to audit:\n\n```python\n{code_input}\n```"
        )

    try:
        response = run_audit(
            user_message=full_message,
            session_id=session_state,
            api_key=api_key.strip(),
            verbose=False,
        )
    except Exception as e:
        response = f"❌ Error: {e}"

    history.append({"role": "user", "content": user_message})
    history.append({"role": "assistant", "content": response})
    return history, session_state


def load_demo(history, session_state):
    """Load demo sample and trigger the audit."""
    return DEMO_CODE, history, session_state


def clear_all(session_state):
    sid = new_session()
    mem.clear(session_state)
    return [], "", "", sid


# ── UI ─────────────────────────────────────────────────────────────────────────

DESCRIPTION = """
<h1 style="font-size: 3em; color: #00e5ff; text-align: left; margin-bottom: 0.2em;">CryptoGuard — PQC Vulnerability Audit Agent</h1>

An AI agent that scans your code for **quantum-vulnerable cryptography** (RSA, ECC, SHA-256, DH)
and produces a migration roadmap aligned with **NIST FIPS 203, 204, and 205** post-quantum standards.

Built for the **Kaggle 5-Day AI Agents: Intensive Vibe Coding Capstone**.
"""

# Glassmorphism Custom Theme
glass_theme = gr.themes.Default(
    primary_hue="slate",
    neutral_hue="slate",
).set(
    body_background_fill="linear-gradient(135deg, #0f0f11 0%, #1a1a24 100%)",
    body_background_fill_dark="linear-gradient(135deg, #0f0f11 0%, #1a1a24 100%)",
    background_fill_primary="rgba(30, 30, 35, 0.4)",
    background_fill_primary_dark="rgba(30, 30, 35, 0.4)",
    background_fill_secondary="rgba(10, 10, 12, 0.6)",
    background_fill_secondary_dark="rgba(10, 10, 12, 0.6)",
    border_color_primary="rgba(255, 255, 255, 0.1)",
    border_color_primary_dark="rgba(255, 255, 255, 0.1)",
    block_background_fill="rgba(30, 30, 35, 0.4)",
    block_background_fill_dark="rgba(30, 30, 35, 0.4)",
    block_border_color="rgba(255, 255, 255, 0.1)",
    block_border_color_dark="rgba(255, 255, 255, 0.1)",
    block_radius="16px",
    block_shadow="0 8px 32px 0 rgba(0, 0, 0, 0.3)",
    panel_background_fill="rgba(30, 30, 35, 0.4)",
    panel_background_fill_dark="rgba(30, 30, 35, 0.4)",
    input_background_fill="rgba(10, 10, 12, 0.6)",
    input_background_fill_dark="rgba(10, 10, 12, 0.6)",
    button_primary_background_fill="rgba(255, 255, 255, 0.1)",
    button_primary_background_fill_dark="rgba(255, 255, 255, 0.1)",
    button_secondary_background_fill="rgba(0, 0, 0, 0.4)",
    button_secondary_background_fill_dark="rgba(0, 0, 0, 0.4)",
    button_primary_text_color="white",
    button_secondary_text_color="#cbd5e1",
)

GLASS_CSS = """
.gradio-container {
    background-image: 
        radial-gradient(circle at 15% 50%, rgba(70, 70, 70, 0.15) 0%, transparent 50%),
        radial-gradient(circle at 85% 30%, rgba(100, 100, 100, 0.1) 0%, transparent 50%) !important;
}
.block, .panel, .form, fieldset, .box, .contain, .gr-box {
    backdrop-filter: blur(16px) !important;
    -webkit-backdrop-filter: blur(16px) !important;
}
.message-wrap { background: transparent !important; }
.message.user {
    background: rgba(255, 255, 255, 0.08) !important;
    border: 1px solid rgba(255, 255, 255, 0.12) !important;
    backdrop-filter: blur(12px) !important;
    border-radius: 16px 16px 0 16px !important;
}
.message.bot {
    background: rgba(0, 0, 0, 0.4) !important;
    border: 1px solid rgba(255, 255, 255, 0.05) !important;
    backdrop-filter: blur(12px) !important;
    border-radius: 16px 16px 16px 0 !important;
}
"""

with gr.Blocks(title="CryptoGuard — PQC Audit Agent", theme=glass_theme, css=GLASS_CSS) as demo:

    session_state = gr.State(new_session())

    gr.Markdown(DESCRIPTION)

    with gr.Row():
        api_key_input = gr.Textbox(
            label="Gemini API Key",
            placeholder="AIza...",
            type="password",
            scale=3,
        )
        gr.Markdown(
            "[Get a free key →](https://aistudio.google.com/apikey)",
            elem_id="key-link",
        )

    with gr.Row():
        with gr.Column(scale=1):
            gr.Markdown("### Source code (optional)")
            code_input = gr.Code(
                label="Paste code or config file here",
                language="python",
                lines=20,
                value="# Paste your source code here\n# or just describe your system in the chat →",
            )
            load_demo_btn = gr.Button("Load demo sample (medical claims portal)", variant="secondary")

        with gr.Column(scale=1):
            gr.Markdown("### Chat with CryptoGuard")
            chatbot = gr.Chatbot(height=420, show_label=False)
            with gr.Row():
                message_input = gr.Textbox(
                    placeholder="Describe your system, ask about findings, or paste code above and ask to audit it...",
                    label="Message",
                    lines=1,
                    scale=4,
                )
                send_btn = gr.Button("Send", variant="primary", scale=1)
            clear_btn = gr.Button("New session", variant="secondary")

    gr.Markdown("""
---
**Example prompts:**
- *"Audit the code above — it's a medical insurance claims portal"*
- *"What NIST standard replaces RSA for key exchange?"*
- *"Give me a Python code example for ML-KEM-768"*
- *"Which findings are at risk of Harvest-Now-Decrypt-Later attacks?"*
""")

    # ── Wiring ─────────────────────────────────────────────────────────────────

    send_btn.click(
        fn=chat,
        inputs=[message_input, code_input, api_key_input, chatbot, session_state],
        outputs=[chatbot, session_state],
    ).then(lambda: "", outputs=message_input)

    message_input.submit(
        fn=chat,
        inputs=[message_input, code_input, api_key_input, chatbot, session_state],
        outputs=[chatbot, session_state],
    ).then(lambda: "", outputs=message_input)

    load_demo_btn.click(
        fn=load_demo,
        inputs=[chatbot, session_state],
        outputs=[code_input, chatbot, session_state],
    )

    clear_btn.click(
        fn=clear_all,
        inputs=[session_state],
        outputs=[chatbot, code_input, message_input, session_state],
    )


    demo.launch(share=False, server_name="0.0.0.0", server_port=7860)