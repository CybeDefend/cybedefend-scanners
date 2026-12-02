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
