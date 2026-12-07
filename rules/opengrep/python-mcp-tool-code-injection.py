# Annotated test file for python-mcp-tool-code-injection. Deliberately vulnerable: do not run.
import ast
import json

from fastmcp import FastMCP
from mcp.server import Server
from pydantic_ai import Agent, RunContext

mcp = FastMCP("calc")
server = Server("calc")
agent = Agent("openai:gpt-4o")
FUNCTIONS = {"sum": sum, "max": max}


@mcp.tool()
def calculate(expression: str) -> str:
    # ruleid: python-mcp-tool-code-injection
    return str(eval(expression))


@mcp.tool
async def run_python(code: str) -> str:
    scope = {}
    # ruleid: python-mcp-tool-code-injection
    exec(code, scope)
    return str(scope.get("result"))


@server.call_tool()
async def call_tool(name: str, arguments: dict):
    src = "lambda x: " + arguments["body"]
    # ruleid: python-mcp-tool-code-injection
    fn = eval(compile(src, "<tool>", "eval"))
    return fn(1)


@agent.tool
def transform(ctx: RunContext[None], formula: str) -> float:
    # ruleid: python-mcp-tool-code-injection
    return eval(formula, {"__builtins__": {}})


@agent.tool_plain
def apply(code: str) -> str:
    wrapped = f"result = {code}"
    # ruleid: python-mcp-tool-code-injection
    exec(wrapped)
    return "ok"


@mcp.tool()
def literal(value: str) -> str:
    # ok: python-mcp-tool-code-injection
    return str(ast.literal_eval(value))


@mcp.tool()
def parse(payload: str) -> str:
    data = json.loads(payload)
    # ok: python-mcp-tool-code-injection
    return str(eval(repr(len(data))))


@mcp.tool()
def dispatch(fn_name: str, numbers: list[int]) -> int:
    if fn_name in FUNCTIONS:
        # ok: python-mcp-tool-code-injection
        return eval("FUNCTIONS[fn_name](numbers)")
    return 0


@mcp.tool()
def double(x: float) -> float:
    # ok: python-mcp-tool-code-injection
    return eval(f"{x} * 2")


def not_a_tool(source):
    # ok: python-mcp-tool-code-injection
    return eval(source)


@mcp.tool()
def calculate(expression: str) -> str:
    """Evaluate a formula."""
    # ruleid: python-mcp-tool-code-injection
    first = sympy.sympify(expression)
    # ruleid: python-mcp-tool-code-injection
    second = numexpr.evaluate(expression)
    # ruleid: python-mcp-tool-code-injection
    third = sales_df.query(expression)
    # ok: python-mcp-tool-code-injection
    fourth = sales_df.query("region == @region", local_dict={"region": expression})
    return str([first, second, third, fourth])


@mcp.tool()
def calculate_checked(expression: str) -> str:
    """Only digits and operators reach the evaluator."""
    if not re.fullmatch(r"[0-9+*/() .-]+", expression):
        return "invalid"
    # ok: python-mcp-tool-code-injection
    return str(numexpr.evaluate(expression))
