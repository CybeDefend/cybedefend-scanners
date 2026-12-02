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
