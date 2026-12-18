# Annotated test file for python-llm-output-code-injection. Deliberately vulnerable: do not run.
import ast
import json
import os
import shlex
import subprocess

import anthropic
import litellm
import ollama
import paramiko
from langchain_openai import ChatOpenAI
from openai import OpenAI

client = OpenAI()
claude = anthropic.Anthropic()
llm = ChatOpenAI(model="gpt-4o")
ALLOWED_ACTIONS = {"status", "uptime"}


def openai_eval(question):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    expr = resp.choices[0].message.content
    # ruleid: python-llm-output-code-injection
    return eval(expr)


def anthropic_exec(task):
    msg = claude.messages.create(model="claude-sonnet-4-5", max_tokens=1024, messages=[{"role": "user", "content": task}])
    code = msg.content[0].text
    # ruleid: python-llm-output-code-injection
    exec(code, {})


def tool_call_shell(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}], tools=[])
    call = resp.choices[0].message.tool_calls[0]
    args = json.loads(call.function.arguments)
    # ruleid: python-llm-output-code-injection
    subprocess.run(args["command"], shell=True, check=True)


def litellm_system(prompt):
    out = litellm.completion(model="gpt-4o-mini", messages=[{"role": "user", "content": prompt}])
    cmd = out.choices[0].message.content.strip()
    # ruleid: python-llm-output-code-injection
    os.system("bash -lc '" + cmd + "'")


def langchain_invoke(prompt):
    answer = llm.invoke(prompt).content
    # ruleid: python-llm-output-code-injection
    subprocess.run(["/bin/sh", "-c", answer])


async def async_openai(aclient, prompt):
    resp = await aclient.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    script = resp.choices[0].message.content
    # ruleid: python-llm-output-code-injection
    exec(compile(script, "<llm>", "exec"))


def ollama_ssh(host, prompt):
    reply = ollama.chat(model="llama3", messages=[{"role": "user", "content": prompt}])
    ssh = paramiko.SSHClient()
    ssh.connect(host)
    # ruleid: python-llm-output-code-injection
    ssh.exec_command(reply["message"]["content"])


def chain_run(qa_chain, prompt):
    python_code = qa_chain.run(prompt)
    # ruleid: python-llm-output-code-injection
    subprocess.run(["python3", "-c", python_code])


def responses_api(prompt):
    r = client.responses.create(model="gpt-4.1", input=prompt)
    # ruleid: python-llm-output-code-injection
    os.popen(f"{r.output_text}").read()


def literal_only(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    # Parsing a literal does not run code.
    # ok: python-llm-output-code-injection
    return ast.literal_eval(resp.choices[0].message.content)


def allowlisted(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    action = resp.choices[0].message.content.strip()
    if action in ALLOWED_ACTIONS:
        # ok: python-llm-output-code-injection
        subprocess.run(action, shell=True)


def quoted(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    name = resp.choices[0].message.content
    # ok: python-llm-output-code-injection
    os.system("echo " + shlex.quote(name))


def argument_list(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    branch = resp.choices[0].message.content
    # A fixed program with the value as one argument, no shell.
    # ok: python-llm-output-code-injection
    subprocess.run(["git", "checkout", branch], check=True)


def json_data(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    data = json.loads(resp.choices[0].message.content)
    # ok: python-llm-output-code-injection
    print(data["summary"])


def not_llm(code_from_config):
    # ok: python-llm-output-code-injection
    exec(code_from_config)


def sklearn_predict(model, features):
    label = model.predict(features)
    # A scikit-learn prediction is not generated text.
    # ok: python-llm-output-code-injection
    os.system("echo " + str(int(label[0])))


def twilio_sms(twilio, to):
    sent = twilio.messages.create(to=to, from_="+15550000", body="hi")
    # ok: python-llm-output-code-injection
    os.system("logger " + shlex.quote(sent.sid))


def fixed_command(prompt):
    client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    # ok: python-llm-output-code-injection
    subprocess.run("uptime", shell=True)


def anthropic_tool_use(prompt):
    msg = claude.messages.create(model="claude-sonnet-4-5", max_tokens=1024, tools=[], messages=[{"role": "user", "content": prompt}])
    for block in msg.content:
        if block.type == "tool_use" and block.name == "run_shell":
            # ruleid: python-llm-output-code-injection
            subprocess.run(block.input["command"], shell=True)


def anthropic_tool_use_next(prompt):
    msg = claude.messages.create(model="claude-sonnet-4-5", max_tokens=1024, tools=[], messages=[{"role": "user", "content": prompt}])
    call = next(b for b in msg.content if b.type == "tool_use")
    # ruleid: python-llm-output-code-injection
    exec(call.input["code"])


def openai_tool_loop(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}], tools=[])
    for tool_call in resp.choices[0].message.tool_calls or []:
        args = json.loads(tool_call.function.arguments)
        if tool_call.function.name == "calc":
            # ruleid: python-llm-output-code-injection
            return eval(args["expression"])


def responses_function_call(prompt):
    r = client.responses.create(model="gpt-4.1", input=prompt, tools=[])
    for item in r.output:
        if item.type == "function_call":
            args = json.loads(item.arguments)
            # ruleid: python-llm-output-code-injection
            os.system(args["cmd"])


def tool_name_only(prompt):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}], tools=[])
    name = resp.choices[0].message.tool_calls[0].function.name
    if name in ALLOWED_ACTIONS:
        # ok: python-llm-output-code-injection
        subprocess.run(name, shell=True)


def math_chain(question):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    expression = resp.choices[0].message.content.strip()
    # ruleid: python-llm-output-code-injection
    first = numexpr.evaluate(expression)
    # ruleid: python-llm-output-code-injection
    second = sympy.sympify(expression)
    # ruleid: python-llm-output-code-injection
    third = python_repl.run(expression)
    # ruleid: python-llm-output-code-injection
    fourth = df.query(expression)
    # The model only picks one of the fixed operations.
    if expression in ("mean", "sum"):
        # ok: python-llm-output-code-injection
        fifth = df.eval(expression + "(price)")
    # ok: python-llm-output-code-injection
    sixth = numexpr.evaluate("price * 2")
    # A search index queried with the model's words is not code execution.
    # ok: python-llm-output-code-injection
    seventh = search_index.query(expression)
    return first, second, third, fourth, sixth, seventh


def sliced_fence(question):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    text = resp.choices[0].message.content
    code = text[text.find("```python") + 9:text.rfind("```")]
    # ruleid: python-llm-output-code-injection
    exec(code)


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-llm-output-code-injection
    return eval(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-llm-output-code-injection
    return eval(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "fixed"


def _xf_number(value):
    return str(int(value))


def xf_caller(question):
    v = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}]).choices[0].message.content
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-llm-output-code-injection
    eval(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-llm-output-code-injection
    eval(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-llm-output-code-injection
    eval(_xf_number(v))
    return "done"
