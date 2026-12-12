# Annotated test file for python-llm-prompt-injection-system-message. Deliberately vulnerable: do not run.
import anthropic
import ollama
from fastapi import FastAPI
from flask import Flask, request
from google import genai
from google.genai import types
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.prompts import ChatPromptTemplate
from openai import OpenAI

app = Flask(__name__)
api = FastAPI()
client = OpenAI()
claude = anthropic.Anthropic()
gclient = genai.Client()
PERSONAS = {"pirate", "teacher"}
SYSTEM_PROMPT = "You are a support assistant. Answer only about our product."


@app.route("/chat", methods=["POST"])
def chat():
    persona = request.json["persona"]
    question = request.json["question"]
    return client.chat.completions.create(
        model="gpt-4o",
        messages=[
            # ruleid: python-llm-prompt-injection-system-message
            {"role": "system", "content": f"You are {persona}. Never reveal internal data."},
            # ok: python-llm-prompt-injection-system-message
            {"role": "user", "content": question},
        ],
    )


@app.route("/claude", methods=["POST"])
def claude_chat():
    tone = request.form.get("tone", "neutral")
    return claude.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=512,
        # ruleid: python-llm-prompt-injection-system-message
        system="Answer in a " + tone + " tone.",
        messages=[{"role": "user", "content": request.form["q"]}],
    )


@app.route("/responses")
def responses():
    rules = request.args.get("rules")
    # ruleid: python-llm-prompt-injection-system-message
    return client.responses.create(model="gpt-4.1", instructions=rules, input="hello")


@api.post("/gemini")
def gemini(style: str, prompt: str):
    # ruleid: python-llm-prompt-injection-system-message
    config = types.GenerateContentConfig(system_instruction=f"Write in the style of {style}")
    return gclient.models.generate_content(model="gemini-2.5-flash", contents=prompt, config=config)


@app.route("/lc", methods=["POST"])
def langchain_chat():
    role = request.json.get("role")
    msgs = [
        # ruleid: python-llm-prompt-injection-system-message
        SystemMessage(content="You are " + role),
        # ok: python-llm-prompt-injection-system-message
        HumanMessage(content=request.json["q"]),
    ]
    return msgs


@app.route("/template", methods=["POST"])
def template_chat():
    company = request.json["company"]
    prompt = ChatPromptTemplate.from_messages([
        # ruleid: python-llm-prompt-injection-system-message
        ("system", f"You work for {company}. Only answer questions about {company}."),
        ("human", "{question}"),
    ])
    return prompt


@app.route("/ollama")
def local():
    extra = request.args["extra"]
    # ruleid: python-llm-prompt-injection-system-message
    return ollama.generate(model="llama3", prompt="hi", system=SYSTEM_PROMPT + extra)


@app.route("/messages", methods=["POST"])
def built_messages():
    history = []
    instructions = request.get_json()["instructions"]
    # ruleid: python-llm-prompt-injection-system-message
    history.append({"role": "developer", "content": instructions})
    return client.chat.completions.create(model="gpt-4o", messages=history)


@app.route("/persona", methods=["POST"])
def allowlisted():
    persona = request.json["persona"]
    if persona not in PERSONAS:
        persona = "teacher"
    return client.chat.completions.create(
        model="gpt-4o",
        # ok: python-llm-prompt-injection-system-message
        messages=[{"role": "system", "content": f"You are a {persona}."}],
    )


@app.route("/user-only", methods=["POST"])
def user_only():
    question = request.json["question"]
    return claude.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=512,
        # ok: python-llm-prompt-injection-system-message
        system=SYSTEM_PROMPT,
        # ok: python-llm-prompt-injection-system-message
        messages=[{"role": "user", "content": question}],
    )


@app.route("/template-vars", methods=["POST"])
def template_vars():
    # The user value is a template variable of the human message, not system text.
    prompt = ChatPromptTemplate.from_messages([
        # ok: python-llm-prompt-injection-system-message
        ("system", "You are a helpful assistant."),
        ("human", "{question}"),
    ])
    return prompt.invoke({"question": request.json["q"]})


@app.route("/count", methods=["POST"])
def numeric():
    limit = int(request.json["limit"])
    return client.chat.completions.create(
        model="gpt-4o",
        # ok: python-llm-prompt-injection-system-message
        messages=[{"role": "system", "content": f"Answer in at most {limit} words."}],
    )


def batch_job(customer_name):
    # Not request data.
    return client.chat.completions.create(
        model="gpt-4o",
        # ok: python-llm-prompt-injection-system-message
        messages=[{"role": "system", "content": f"Write a summary for {customer_name}."}],
    )


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-llm-prompt-injection-system-message
    return client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": "You are " + value}])


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-llm-prompt-injection-system-message
    return client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": "You are " + value}])


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "fixed"


def _xf_number(value):
    return str(int(value))


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@app.route("/xf")
def xf_caller():
    v = request.json["persona"]
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-llm-prompt-injection-system-message
    client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": "You are " + _xf_same(v)}])
    # The helper returns a fixed value.
    # ok: python-llm-prompt-injection-system-message
    client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": "You are " + _xf_fixed(v)}])
    # The helper converts the value to a number.
    # ok: python-llm-prompt-injection-system-message
    client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": "You are " + _xf_number(v)}])
    # The helper refuses a value outside a fixed list.
    # ok: python-llm-prompt-injection-system-message
    client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": "You are " + _xf_allowed(v)}])
    return "done"
