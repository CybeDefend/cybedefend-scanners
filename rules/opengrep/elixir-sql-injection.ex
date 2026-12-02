# Annotated test file for elixir-sql-injection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.UserController do
  use MyAppWeb, :controller

  alias MyApp.Repo
  alias Ecto.Adapters.SQL

  def index(conn, %{"name" => name}) do
    # ruleid: elixir-sql-injection
    {:ok, result} = Repo.query("SELECT * FROM users WHERE name = '#{name}'")
    json(conn, result.rows)
  end

  def search(conn, params) do
    sql = "SELECT * FROM users WHERE email LIKE '%" <> params["q"] <> "%'"
    # ruleid: elixir-sql-injection
    result = Ecto.Adapters.SQL.query!(Repo, sql, [])
    json(conn, result.rows)
  end

  def sorted(conn, %{"sort" => sort} = params) do
    # ruleid: elixir-sql-injection
    result = SQL.query!(MyApp.Repo, "SELECT * FROM users ORDER BY #{sort} LIMIT #{params["limit"]}", [])
    json(conn, result.rows)
  end

  def piped(conn, %{"filter" => %{"status" => status}}) do
    # ruleid: elixir-sql-injection
    "SELECT id FROM orders WHERE status = '#{status}'" |> Repo.query!()
    send_resp(conn, 204, "")
  end

  def guarded(conn, %{"id" => id}) when is_binary(id) do
    # ruleid: elixir-sql-injection
    {:ok, _} = Repo.query("DELETE FROM sessions WHERE user_id = " <> id)
    send_resp(conn, 204, "")
  end

  def header(conn, _params) do
    [tenant | _] = get_req_header(conn, "x-tenant")
    # ruleid: elixir-sql-injection
    Repo.query!("SET search_path TO #{tenant}")
    send_resp(conn, 204, "")
  end

  def plug_params(conn, _params) do
    # ruleid: elixir-sql-injection
    Postgrex.query!(:pg, "SELECT * FROM t WHERE a = '#{conn.query_params["a"]}'", [])
    send_resp(conn, 204, "")
  end

  def bound(conn, %{"name" => name}) do
    # ok: elixir-sql-injection
    {:ok, result} = Repo.query("SELECT * FROM users WHERE name = $1", [name])
    json(conn, result.rows)
  end

  def numeric(conn, %{"limit" => limit}) do
    n = String.to_integer(limit)
    # ok: elixir-sql-injection
    {:ok, result} = Repo.query("SELECT * FROM users LIMIT #{n}")
    json(conn, result.rows)
  end

  def constant(conn, _params) do
    table = "users"
    # ok: elixir-sql-injection
    {:ok, result} = Repo.query("SELECT count(*) FROM #{table}")
    json(conn, result.rows)
  end

  defp render_count(conn, label) do
    # Not a request parameter: label is chosen by the caller.
    # ok: elixir-sql-injection
    {:ok, result} = Repo.query("SELECT count(*) FROM #{label}")
    json(conn, result.rows)
  end
end

defmodule MyAppWeb.SearchLive do
  use MyAppWeb, :live_view

  def handle_event("search", %{"q" => q}, socket) do
    # ruleid: elixir-sql-injection
    {:ok, result} = MyApp.Repo.query("SELECT * FROM posts WHERE title LIKE '%#{q}%'")
    {:noreply, assign(socket, rows: result.rows)}
  end

  def handle_event("page", %{"page" => page}, socket) do
    {n, _} = Integer.parse(page)
    # ok: elixir-sql-injection
    {:ok, result} = MyApp.Repo.query("SELECT * FROM posts OFFSET #{n * 20}")
    {:noreply, assign(socket, rows: result.rows)}
  end
end

defmodule MyApp.Reports do
  alias MyApp.Repo

  def run(params) do
    # Not a controller: params here is a plain argument.
    # ok: elixir-sql-injection
    Repo.query!("SELECT * FROM reports WHERE kind = '#{params["kind"]}'")
  end
end
