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

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesAtomExhaustionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-atom-exhaustion
    res = String.to_atom(v)
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-atom-exhaustion
    res = String.to_atom(v)
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-atom-exhaustion
    res = String.to_atom(v)
    text(conn, inspect(res))
  end

  # ruleid: elixir-atom-exhaustion
  defp lookup(conn, %{"v" => v}), do: String.to_atom(v)
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-atom-exhaustion
      res = String.to_atom(v)
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-atom-exhaustion
    res = String.to_atom(v)
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-atom-exhaustion
    res = String.to_atom(v)
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-atom-exhaustion
      res = String.to_atom(v)
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesAtomExhaustionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-atom-exhaustion
    String.to_atom(v)
  end

  def run(job, _other) do
    :noop
  end
end

defmodule MyAppWeb.GuardedAtomExhaustionController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"sort" => sort}) when sort in @allowed do
    # ok: elixir-atom-exhaustion
    order = String.to_atom(sort)
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"sort" => sort}) when is_binary(sort) do
    # ruleid: elixir-atom-exhaustion
    order = String.to_atom(sort)
    send_resp(conn, 204, "")
  end
end

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.AtomExhaustionFlowController do
  use MyAppWeb, :controller

  alias MyApp.AtomExhaustionFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-atom-exhaustion
    String.to_atom(v)
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-atom-exhaustion
    String.to_atom(v)
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-atom-exhaustion
    String.to_atom(v)
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    AtomExhaustionFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> AtomExhaustionFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    AtomExhaustionFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-atom-exhaustion
    String.to_atom(v)
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.AtomExhaustionFlow do
  def run(conn, v) do
    # ruleid: elixir-atom-exhaustion
    String.to_atom(v)
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-atom-exhaustion
    String.to_atom(v)
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-atom-exhaustion
    String.to_atom(v)
    conn
  end
end

# A GenServer that dispatches its own events through a private handle_event/3:
# the event is an atom and the payload a struct decoded from a trusted peer.
defmodule MyApp.Hub.Client do
  use GenServer

  def handle_info({:event, name, payload}, state) do
    {:noreply, handle_event(name, payload, state)}
  end

  defp handle_event(:deployment_created, %MyApp.Proto.Deployment{} = deployment, state) do
    # ok: elixir-atom-exhaustion
    mode = String.to_atom(deployment.mode)
    Map.put(state, :mode, mode)
  end

  defp handle_event(:deployment_updated, deployment, state) do
    build(state, deployment)
  end

  defp build(state, deployment) do
    # ok: elixir-atom-exhaustion
    Map.put(state, :mode, String.to_atom(deployment.mode))
  end
end

# The value is allowlisted inside the function it is handed to.
defmodule MyAppWeb.AtomAllowlistController do
  use MyAppWeb, :controller

  @sorts ~w(name inserted_at)

  def index(conn, %{"sort" => sort}) do
    json(conn, MyApp.AtomAllowlist.safe_to_atom(sort, @sorts))
  end
end

defmodule MyApp.AtomAllowlist do
  def safe_to_atom(binary, allowed) when is_binary(binary) do
    # ok: elixir-atom-exhaustion
    if binary in allowed, do: String.to_atom(binary)
  end

  def unsafe_to_atom(binary) when is_binary(binary) do
    String.to_atom(binary)
  end
end

# A LiveView written as several handle_event clauses.
defmodule MyAppWeb.AtomClausesLive do
  use MyAppWeb, :live_view

  def handle_event("sort", %{"by" => by}, socket) do
    # ruleid: elixir-atom-exhaustion
    {:noreply, assign(socket, :sort, String.to_atom(by))}
  end

  def handle_event("filter", %{"field" => field}, socket) do
    # ruleid: elixir-atom-exhaustion
    {:noreply, assign(socket, :field, String.to_atom(field))}
  end
end
