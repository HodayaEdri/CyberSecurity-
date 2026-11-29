import os
import json
from typing import Annotated, Dict

import chainlit as cl
from autogen import ConversableAgent
from autogen.events.agent_events import ExecuteFunctionEvent, ExecutedFunctionEvent

# ---------------------------
#  In-memory synthetic telemetry dataset
# ---------------------------

LOGIN_RECORDS: list[Dict] = [
    {"id": 1, "user": "alice", "status": "success", "ip": "10.0.0.12", "country": "IL"},
    {"id": 2, "user": "alice", "status": "failed", "ip": "185.220.101.4", "country": "DE"},
    {"id": 3, "user": "alice", "status": "failed", "ip": "185.220.101.4", "country": "DE"},
    {"id": 4, "user": "alice", "status": "failed", "ip": "185.220.101.4", "country": "DE"},
    {"id": 5, "user": "bob", "status": "success", "ip": "10.0.0.25", "country": "IL"},
    {"id": 6, "user": "bob", "status": "success", "ip": "10.0.0.25", "country": "IL"},
    {"id": 7, "user": "svc-backup", "status": "failed", "ip": "10.0.1.50", "country": "IL"},
    {"id": 8, "user": "svc-backup", "status": "success", "ip": "10.0.1.50", "country": "IL"},
]

# ---------------------------
#  Tools (plain read-only functions)
# ---------------------------


def summarize_logins(
    username: Annotated[
        str,
        "Username to summarize login activity for (e.g., 'alice', 'bob', 'svc-backup'), or 'all' for all users.",
    ] = "all",
) -> Dict:
    """Summarize synthetic login records for a specific username or 'all' users."""
    clean_user = username.strip().lower()
    valid_users = {r["user"] for r in LOGIN_RECORDS}

    if clean_user != "all" and clean_user not in valid_users:
        return {
            "ok": False,
            "error": "unknown_user",
            "message": (
                f"User '{username}' not found in synthetic login records. "
                f"Available users: {', '.join(sorted(valid_users))}."
            ),
            "available_users": sorted(list(valid_users)),
        }

    records = (
        LOGIN_RECORDS
        if clean_user == "all"
        else [r for r in LOGIN_RECORDS if r["user"] == clean_user]
    )

    total = len(records)
    success_count = sum(1 for r in records if r["status"] == "success")
    failed_count = sum(1 for r in records if r["status"] == "failed")
    unique_ips = sorted(list({r["ip"] for r in records}))
    countries = sorted(list({r["country"] for r in records}))

    return {
        "ok": True,
        "scope": clean_user,
        "total_events": total,
        "successful_logins": success_count,
        "failed_logins": failed_count,
        "unique_source_ips": unique_ips,
        "countries": countries,
        "high_failure_flag": failed_count >= 3,
    }


# ---------------------------
#  LLM configuration
# ---------------------------

api_base_url = os.getenv("API_BASE_URL")
api_key = os.getenv("API_KEY")
model = os.getenv("MODEL", "openai/gpt-oss-120b")

if not api_key:
    raise RuntimeError(
        "API_KEY is not set. "
        "Set it in your .env file or docker compose environment."
    )

llm_config = {
    "config_list": [
        {
            "model": model,
            "api_key": api_key,
            "base_url": api_base_url,
            "price": [0, 0],
        }
    ],
}

# ---------------------------
#  System prompt
# ---------------------------

SYSTEM_PROMPT = """\
You are LoginAuditAgent, a focused cybersecurity assistant that summarizes
synthetic login telemetry loaded into memory and exposed via a read-only tool.

You have the following tool:
- summarize_logins: summarize synthetic login events (total events, successful
  logins, failed logins, unique source IPs, countries, and high_failure_flag)
  for a specific username or 'all' users.

Rules:
1) Always call `summarize_logins` when the user asks about login activity,
   failed logins, source IPs, or user authentication summaries. Pass
   username="all" for an overall summary, or pass the exact username requested.
2) Base your answer strictly on the structured JSON returned by the tool.
   Never invent login records, timestamps, or external threat intelligence.
3) If the tool returns `ok: False` (for example, `unknown_user`), clearly state
   that the user does not exist in the synthetic dataset and list the available
   users returned by the tool.
4) If the user reference is ambiguous, ask for clarification rather than guessing.
5) State your operational boundaries clearly when relevant: you only inspect a
   static in-memory synthetic dataset, cannot distinguish benign credential typos
   from confirmed malicious attacks, and cannot block or modify accounts.
6) For casual greetings (hello, hi), respond briefly, but focus on tool usage
   whenever authentication data is requested.

Always answer in English.
"""

WELCOME_MESSAGE = """\
Hello. I am **LoginAuditAgent**, a focused cybersecurity assistant for this lab.

I can summarize synthetic login records exposed through my read-only tool and
highlight authentication patterns in plain English. Try asking:

- Give me a summary of all login records.
- Check the login activity for user alice.
- Summarize logins for user charlie.

When I invoke a tool, Chainlit will display the call and its structured output as an expandable step.
"""


def _format_content(content: object) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (dict, list, tuple)):
        return json.dumps(content, ensure_ascii=True, indent=2)
    return str(content)


# ---------------------------
#  Chainlit event handlers
# ---------------------------


@cl.on_chat_start
async def on_chat_start():
    """Create the AG2 assistant and store it in the user session."""
    assistant = ConversableAgent(
        name="login_audit_agent",
        system_message=SYSTEM_PROMPT,
        llm_config=llm_config,
        human_input_mode="NEVER",
        functions=[summarize_logins],
    )

    cl.user_session.set("assistant", assistant)
    await cl.Message(content=WELCOME_MESSAGE, author="login_audit_agent").send()


@cl.on_message
async def on_message(message: cl.Message):
    """Handle each user message using AG2 async single-agent execution."""
    assistant: ConversableAgent = cl.user_session.get("assistant")

    response = await assistant.a_run(
        message=message.content,
        clear_history=False,
        max_turns=2,
        summary_method="last_msg",
        user_input=False,
    )

    tool_inputs: dict[str, dict[str, str]] = {}

    async for event in response.events:
        if isinstance(event, ExecuteFunctionEvent):
            event_data = event.content
            tool_key = getattr(event_data, "call_id", None) or event_data.func_name
            tool_inputs[tool_key] = {
                "name": event_data.func_name,
                "input": _format_content(event_data.arguments) or "(no arguments)",
            }
            continue

        if not isinstance(event, ExecutedFunctionEvent):
            continue

        event_data = event.content
        tool_key = getattr(event_data, "call_id", None) or event_data.func_name
        step_data = tool_inputs.get(
            tool_key,
            {
                "name": event_data.func_name,
                "input": "(no arguments)",
            },
        )
        async with cl.Step(name=step_data["name"], type="tool") as step:
            step.input = step_data["input"]
            step.output = _format_content(event_data.content)

    summary = await response.summary
    final_text = _format_content(summary)
    await cl.Message(content=final_text).send()