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

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesSqlInjectionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-sql-injection
    res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-sql-injection
    res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-sql-injection
    res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
    text(conn, inspect(res))
  end

  # ruleid: elixir-sql-injection
  defp lookup(conn, %{"v" => v}), do: MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-sql-injection
      res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-sql-injection
    res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-sql-injection
    res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-sql-injection
      res = MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesSqlInjectionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-sql-injection
    MyApp.Repo.query!("SELECT * FROM items WHERE name = '" <> v <> "'")
  end

  def run(job, _other) do
    :noop
  end
end

defmodule MyAppWeb.ExtraSqlController do
  use MyAppWeb, :controller
  import Ecto.Query
  alias MyApp.Repo

  def piped(conn, %{"q" => q}) do
    # ruleid: elixir-sql-injection
    res = "SELECT * FROM items WHERE name = '" <> q <> "'" |> Repo.query!()
    json(conn, res.rows)
  end

  def sorted(conn, %{"sort" => sort}) do
    col = if sort in ["name", "price"], do: sort, else: "id"
    # ok: elixir-sql-injection
    res = Repo.query!("SELECT id FROM items ORDER BY #{col}", [])
    json(conn, res.rows)
  end

  def fragment_bound(conn, %{"q" => q}) do
    # ok: elixir-sql-injection
    items = Repo.all(from i in Item, where: fragment("lower(?) = ?", i.name, ^q))
    json(conn, items)
  end
end

defmodule MyAppWeb.GuardedSqlInjectionController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"column" => column}) when column in @allowed do
    # ok: elixir-sql-injection
    {:ok, result} = MyApp.Repo.query("SELECT #{column} FROM reports")
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"column" => column}) when is_binary(column) do
    # ruleid: elixir-sql-injection
    {:ok, result} = MyApp.Repo.query("SELECT #{column} FROM reports")
    send_resp(conn, 204, "")
  end
end

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.SqlInjectionFlowController do
  use MyAppWeb, :controller

  alias MyApp.SqlInjectionFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    SqlInjectionFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> SqlInjectionFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    SqlInjectionFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.SqlInjectionFlow do
  def run(conn, v) do
    # ruleid: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-sql-injection
    Repo.query("SELECT * FROM users WHERE name = '#{v}'")
    conn
  end
end

# The query runs inside a counting call: the count is clean, the statement is not.
defmodule MyAppWeb.SqlCountController do
  use MyAppWeb, :controller

  def index(conn, %{"owner" => owner, "id" => id}) do
    # ruleid: elixir-sql-injection
    total = length(Repo.query!("SELECT id FROM reports WHERE owner = '#{owner}'").rows)
    # ok: elixir-sql-injection
    mine = length(Repo.query!("SELECT id FROM reports WHERE owner_id = #{String.to_integer(id)}").rows)
    json(conn, %{total: total, mine: mine})
  end
end

# Absinthe resolvers: the arguments come from the client's GraphQL query.
defmodule MyAppWeb.Resolvers.SqlReports do
  def list_reports(_parent, %{"order" => order}, _resolution) do
    # ruleid: elixir-sql-injection
    Ecto.Adapters.SQL.query(Repo, "SELECT * FROM reports ORDER BY #{order}", [])
  end

  def find_report(_parent, args, %{context: %{current_user: user}}) do
    # ruleid: elixir-sql-injection
    Ecto.Adapters.SQL.query(Repo, "SELECT * FROM reports WHERE title = '#{args.title}'", [])
    # ok: elixir-sql-injection
    Ecto.Adapters.SQL.query(Repo, "SELECT * FROM reports WHERE owner_id = $1", [user.id])
  end

  def bound_report(_parent, args, _resolution) do
    # ok: elixir-sql-injection
    Ecto.Adapters.SQL.query(Repo, "SELECT * FROM reports WHERE title = $1", [args.title])
  end

  def format_report(report, column, opts) do
    # ok: elixir-sql-injection
    Ecto.Adapters.SQL.query(Repo, "SELECT #{column} FROM reports WHERE id = $1", [report.id])
  end
end

# A value bound by a clause of `with` is the value on the right of the arrow.
defmodule MyAppWeb.SqlWithController do
  use MyAppWeb, :controller

  def fetched(conn, params) do
    with {:ok, q} <- Map.fetch(params, "q") do
      # ruleid: elixir-sql-injection
      Ecto.Adapters.SQL.query(Repo, "SELECT * FROM t WHERE a = '#{q}'", [])
    end
  end

  def guarded(conn, params) do
    with q when is_binary(q) <- params["q"] do
      # ruleid: elixir-sql-injection
      Ecto.Adapters.SQL.query(Repo, "SELECT * FROM t WHERE a = '#{q}'", [])
    end
  end

  def matched(conn, params) do
    with %{"q" => q} <- params do
      # ruleid: elixir-sql-injection
      Ecto.Adapters.SQL.query(Repo, "SELECT * FROM t WHERE a = '#{q}'", [])
    end
  end

  def cast(conn, params) do
    with {:ok, n} <- Ecto.Type.cast(:integer, params["n"]) do
      # ok: elixir-sql-injection
      Ecto.Adapters.SQL.query(Repo, "SELECT * FROM t LIMIT #{n}", [])
    end
  end
end
