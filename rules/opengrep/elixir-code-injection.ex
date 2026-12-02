# Annotated test file for elixir-code-injection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.CalcController do
  use MyAppWeb, :controller

  def eval(conn, %{"expr" => expr}) do
    # ruleid: elixir-code-injection
    {result, _binding} = Code.eval_string(expr)
    json(conn, %{result: result})
  end

  def template(conn, params) do
    # ruleid: elixir-code-injection
    html = EEx.eval_string(params["template"], assigns: [user: conn.assigns.current_user])
    html(conn, html)
  end

  def quoted(conn, _params) do
    {:ok, ast} = Code.string_to_quoted(conn.body_params["code"])
    # ruleid: elixir-code-injection
    Code.eval_quoted(ast)
    send_resp(conn, 204, "")
  end

  def greeting(conn, %{"name" => name}) do
    # The template is constant; the value is only an assign.
    # ok: elixir-code-injection
    html = EEx.eval_string("<p>Hello <%= @name %></p>", assigns: [name: name])
    html(conn, html)
  end

  def constant(conn, _params) do
    # ok: elixir-code-injection
    {result, _} = Code.eval_string("1 + 2")
    json(conn, %{result: result})
  end
end

defmodule MyApp.Plugins do
  def load(source) do
    # Not reached by the request in this function.
    # ok: elixir-code-injection
    Code.compile_string(source)
  end
end
