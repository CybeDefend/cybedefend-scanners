# Annotated test file for elixir-atom-exhaustion. Deliberately vulnerable: do not run.
defmodule MyAppWeb.ItemController do
  use MyAppWeb, :controller

  def index(conn, %{"sort" => sort}) do
    # ruleid: elixir-atom-exhaustion
    order = String.to_atom(sort)
    json(conn, MyApp.Items.list(order_by: order))
  end

  def filter(conn, params) do
    # ruleid: elixir-atom-exhaustion
    field = :"filter_#{params["field"]}"
    json(conn, MyApp.Items.list(field))
  end

  def json_body(conn, _params) do
    {:ok, body, conn} = read_body(conn)
    # ruleid: elixir-atom-exhaustion
    data = Jason.decode!(body, keys: :atoms)
    json(conn, data)
  end

  def header(conn, _params) do
    [lang | _] = get_req_header(conn, "accept-language")
    # ruleid: elixir-atom-exhaustion
    locale = lang |> String.downcase() |> String.to_atom()
    json(conn, %{locale: locale})
  end

  def existing(conn, %{"sort" => sort}) do
    # ok: elixir-atom-exhaustion
    order = String.to_existing_atom(sort)
    json(conn, MyApp.Items.list(order_by: order))
  end

  def mapped(conn, %{"sort" => sort}) do
    order = Map.get(%{"name" => :name, "date" => :inserted_at}, sort, :id)
    json(conn, MyApp.Items.list(order_by: order))
  end

  def safe_json(conn, _params) do
    {:ok, body, conn} = read_body(conn)
    # ok: elixir-atom-exhaustion
    data = Jason.decode!(body, keys: :atoms!)
    json(conn, data)
  end

  def constant(conn, _params) do
    # ok: elixir-atom-exhaustion
    key = String.to_atom("default_sort")
    json(conn, MyApp.Items.list(order_by: key))
  end
end

defmodule MyAppWeb.BoardLive do
  use MyAppWeb, :live_view

  def handle_event("move", %{"column" => column}, socket) do
    # ruleid: elixir-atom-exhaustion
    {:noreply, assign(socket, column: String.to_atom(column))}
  end
end

defmodule MyApp.Config do
  def key(name) do
    # Not reached by the request in this function.
    # ok: elixir-atom-exhaustion
    String.to_atom(name)
  end
end
