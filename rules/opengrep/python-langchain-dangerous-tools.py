# Annotated test file for python-langchain-dangerous-tools. Deliberately vulnerable: do not run.
from langchain.agents import load_tools
from langchain_community.agent_toolkits import OpenAPIToolkit
from langchain_community.tools import ShellTool
from langchain_community.vectorstores import FAISS
from langchain_experimental.agents import create_pandas_dataframe_agent
from langchain_experimental.tools import PythonAstREPLTool, PythonREPLTool
from langchain_experimental.utilities import PythonREPL


def build(llm, df, spec, requests_wrapper, embeddings):
    # ruleid: python-langchain-dangerous-tools
    agent = create_pandas_dataframe_agent(llm, df, verbose=True, allow_dangerous_code=True)
    # ruleid: python-langchain-dangerous-tools
    toolkit = OpenAPIToolkit.from_llm(llm, spec, requests_wrapper, allow_dangerous_requests=True)
    # ruleid: python-langchain-dangerous-tools
    repl = PythonREPLTool()
    # ruleid: python-langchain-dangerous-tools
    ast_repl = PythonAstREPLTool(locals={"df": df})
    # ruleid: python-langchain-dangerous-tools
    shell = ShellTool()
    # ruleid: python-langchain-dangerous-tools
    raw = PythonREPL()
    # ruleid: python-langchain-dangerous-tools
    tools = load_tools(["serpapi", "terminal"], llm=llm)
    # ruleid: python-langchain-dangerous-tools
    store = FAISS.load_local("index", embeddings, allow_dangerous_deserialization=True)
    return agent, toolkit, repl, ast_repl, shell, raw, tools, store


def safe(llm, df, embeddings):
    # ok: python-langchain-dangerous-tools
    agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=False)
    # ok: python-langchain-dangerous-tools
    tools = load_tools(["serpapi", "llm-math"], llm=llm)
    # ok: python-langchain-dangerous-tools
    store = FAISS.load_local("index", embeddings)
    return agent, tools, store
