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

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesCodeInjectionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-code-injection
    res = Code.eval_string(v)
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-code-injection
    res = Code.eval_string(v)
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-code-injection
    res = Code.eval_string(v)
    text(conn, inspect(res))
  end

  # ruleid: elixir-code-injection
  defp lookup(conn, %{"v" => v}), do: Code.eval_string(v)
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-code-injection
      res = Code.eval_string(v)
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-code-injection
    res = Code.eval_string(v)
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-code-injection
    res = Code.eval_string(v)
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-code-injection
      res = Code.eval_string(v)
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesCodeInjectionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-code-injection
    Code.eval_string(v)
  end

  def run(job, _other) do
    :noop
  end
end

defmodule MyAppWeb.GuardedCodeInjectionController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"expr" => expr}) when expr in @allowed do
    # ok: elixir-code-injection
    {result, _binding} = Code.eval_string(expr)
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"expr" => expr}) when is_binary(expr) do
    # ruleid: elixir-code-injection
    {result, _binding} = Code.eval_string(expr)
    send_resp(conn, 204, "")
  end
end
