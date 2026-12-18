# Annotated test file for elixir-regex-injection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.SearchController do
  use MyAppWeb, :controller

  def search(conn, %{"pattern" => pattern}) do
    # ruleid: elixir-regex-injection
    {:ok, re} = Regex.compile(pattern)
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end

  def prefix(conn, params) do
    # ruleid: elixir-regex-injection
    re = Regex.compile!("^" <> params["prefix"], "i")
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end

  def escaped(conn, %{"term" => term}) do
    # ok: elixir-regex-injection
    re = Regex.compile!("\\b" <> Regex.escape(term) <> "\\b", "i")
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end

  def constant(conn, _params) do
    # ok: elixir-regex-injection
    re = Regex.compile!("^[a-z]+$")
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end
end

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesRegexInjectionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-regex-injection
    res = Regex.compile!(v)
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-regex-injection
    res = Regex.compile!(v)
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-regex-injection
    res = Regex.compile!(v)
    text(conn, inspect(res))
  end

  # ruleid: elixir-regex-injection
  defp lookup(conn, %{"v" => v}), do: Regex.compile!(v)
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-regex-injection
      res = Regex.compile!(v)
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-regex-injection
    res = Regex.compile!(v)
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-regex-injection
    res = Regex.compile!(v)
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-regex-injection
      res = Regex.compile!(v)
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesRegexInjectionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-regex-injection
    Regex.compile!(v)
  end

  def run(job, _other) do
    :noop
  end
end

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.RegexInjectionFlowController do
  use MyAppWeb, :controller

  alias MyApp.RegexInjectionFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-regex-injection
    Regex.compile!(v)
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-regex-injection
    Regex.compile!(v)
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-regex-injection
    Regex.compile!(v)
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    RegexInjectionFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> RegexInjectionFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    RegexInjectionFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-regex-injection
    Regex.compile!(v)
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.RegexInjectionFlow do
  def run(conn, v) do
    # ruleid: elixir-regex-injection
    Regex.compile!(v)
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-regex-injection
    Regex.compile!(v)
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-regex-injection
    Regex.compile!(v)
    conn
  end
end
