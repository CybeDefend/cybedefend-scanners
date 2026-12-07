# Annotated test file for elixir-unsafe-reflection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.RpcController do
  use MyAppWeb, :controller

  def call(conn, %{"module" => mod, "fun" => fun, "args" => args}) do
    module = String.to_existing_atom("Elixir." <> mod)
    # ruleid: elixir-unsafe-reflection
    result = apply(module, String.to_existing_atom(fun), args)
    json(conn, result)
  end

  def kernel(conn, params) do
    # ruleid: elixir-unsafe-reflection
    result = Kernel.apply(Module.concat([params["handler"]]), :run, [])
    json(conn, result)
  end

  def dispatch(conn, %{"action" => action}) do
    # The module is fixed; only a mapped function name is chosen.
    # ok: elixir-unsafe-reflection
    result = apply(MyApp.Actions, Map.fetch!(%{"a" => :a, "b" => :b}, action), [])
    json(conn, result)
  end

  def mapped(conn, %{"kind" => kind}) do
    handler =
      case kind do
        "pdf" -> MyApp.Export.Pdf
        _ -> MyApp.Export.Csv
      end

    # ok: elixir-unsafe-reflection
    json(conn, apply(handler, :run, []))
  end
end

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesUnsafeReflectionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-unsafe-reflection
    res = apply(Module.concat([v]), :run, [])
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-unsafe-reflection
    res = apply(Module.concat([v]), :run, [])
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-unsafe-reflection
    res = apply(Module.concat([v]), :run, [])
    text(conn, inspect(res))
  end

  # ruleid: elixir-unsafe-reflection
  defp lookup(conn, %{"v" => v}), do: apply(Module.concat([v]), :run, [])
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-unsafe-reflection
      res = apply(Module.concat([v]), :run, [])
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-unsafe-reflection
    res = apply(Module.concat([v]), :run, [])
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-unsafe-reflection
    res = apply(Module.concat([v]), :run, [])
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-unsafe-reflection
      res = apply(Module.concat([v]), :run, [])
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesUnsafeReflectionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-unsafe-reflection
    apply(Module.concat([v]), :run, [])
  end

  def run(job, _other) do
    :noop
  end
end

defmodule MyAppWeb.GuardedUnsafeReflectionController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"module" => mod}) when mod in @allowed do
    # ok: elixir-unsafe-reflection
    result = apply(String.to_existing_atom("Elixir." <> mod), :run, [])
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"module" => mod}) when is_binary(mod) do
    # ruleid: elixir-unsafe-reflection
    result = apply(String.to_existing_atom("Elixir." <> mod), :run, [])
    send_resp(conn, 204, "")
  end
end
