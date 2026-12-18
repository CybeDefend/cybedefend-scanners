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


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-mcp-tool-code-injection
    return eval(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-mcp-tool-code-injection
    return eval(value)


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


@mcp.tool()
def xf_caller(v: str) -> str:
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-mcp-tool-code-injection
    eval(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-mcp-tool-code-injection
    eval(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-mcp-tool-code-injection
    eval(_xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-mcp-tool-code-injection
    eval(_xf_allowed(v))
    return "done"


# --- Tools written as a class: the model fills in the arguments of _run / forward ---

from smolagents import Tool


class CalcTool(Tool):
    def forward(self, expression: str) -> str:
        # ruleid: python-mcp-tool-code-injection
        return str(eval(expression))


class CalcLiteralTool(Tool):
    def forward(self, expression: str) -> str:
        # ok: python-mcp-tool-code-injection
        return str(ast.literal_eval(expression))
