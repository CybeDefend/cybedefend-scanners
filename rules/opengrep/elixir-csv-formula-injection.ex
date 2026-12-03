# Annotated test file for elixir-csv-formula-injection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.ExportController do
  use MyAppWeb, :controller

  NimbleCSV.define(MyApp.CSV, separator: ",", escape: "\"")

  def index(conn, %{"name" => name} = params) do
    # ruleid: elixir-csv-formula-injection
    body = MyApp.CSV.dump_to_iodata([["Name", name]])
    # ruleid: elixir-csv-formula-injection
    other = MyApp.CSV.dump_to_iodata([["Title", "Report for #{name}"]])
    # ok: elixir-csv-formula-injection
    safe = MyApp.CSV.dump_to_iodata([["Name", MyApp.Export.escape_csv_cell(name)]])
    # ok: elixir-csv-formula-injection
    count = MyApp.CSV.dump_to_iodata([["Count", String.to_integer(params["count"])]])
    # ok: elixir-csv-formula-injection
    const = MyApp.CSV.dump_to_iodata([["Name", "Email"]])
    # ok: elixir-csv-formula-injection
    quoted = MyApp.CSV.dump_to_iodata([["Name", "'" <> name]])
    send_download(conn, {:binary, [body, other, safe, count, const, quoted]}, filename: "export.csv")
  end

  def piped(conn, %{"note" => note}) do
    # ruleid: elixir-csv-formula-injection
    data = [[note]] |> CSV.encode() |> Enum.to_list()
    # Stored rows are not request text (known limit of this rule).
    rows = MyApp.Orders.list_for_customer(note)
    # ok: elixir-csv-formula-injection
    stored = rows |> Enum.map(&[&1.reference, &1.note]) |> MyApp.CSV.dump_to_iodata()
    send_download(conn, {:binary, [data, stored]}, filename: "export.csv")
  end
end

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesCsvFormulaInjectionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-csv-formula-injection
    res = MyApp.CSV.dump_to_iodata([["Name", v]])
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-csv-formula-injection
    res = MyApp.CSV.dump_to_iodata([["Name", v]])
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-csv-formula-injection
    res = MyApp.CSV.dump_to_iodata([["Name", v]])
    text(conn, inspect(res))
  end

  # ruleid: elixir-csv-formula-injection
  defp lookup(conn, %{"v" => v}), do: MyApp.CSV.dump_to_iodata([["Name", v]])
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-csv-formula-injection
      res = MyApp.CSV.dump_to_iodata([["Name", v]])
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-csv-formula-injection
    res = MyApp.CSV.dump_to_iodata([["Name", v]])
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-csv-formula-injection
    res = MyApp.CSV.dump_to_iodata([["Name", v]])
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-csv-formula-injection
      res = MyApp.CSV.dump_to_iodata([["Name", v]])
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesCsvFormulaInjectionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-csv-formula-injection
    MyApp.CSV.dump_to_iodata([["Name", v]])
  end

  def run(job, _other) do
    :noop
  end
end
