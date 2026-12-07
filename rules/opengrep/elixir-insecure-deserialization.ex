# Annotated test file for elixir-insecure-deserialization. Deliberately vulnerable: do not run.
defmodule MyAppWeb.CartController do
  use MyAppWeb, :controller

  def restore(conn, %{"cart" => cart}) do
    # ruleid: elixir-insecure-deserialization
    items = :erlang.binary_to_term(Base.decode64!(cart))
    json(conn, items)
  end

  def cookie(conn, _params) do
    conn = fetch_cookies(conn)
    raw = conn.cookies["prefs"]
    # ruleid: elixir-insecure-deserialization
    prefs = raw |> Base.url_decode64!() |> :erlang.binary_to_term([:used])
    json(conn, prefs)
  end

  def body(conn, _params) do
    {:ok, body, conn} = read_body(conn)
    # ruleid: elixir-insecure-deserialization
    term = :erlang.binary_to_term(body)
    json(conn, %{ok: is_map(term)})
  end

  def safe_option(conn, %{"cart" => cart}) do
    # ok: elixir-insecure-deserialization
    items = :erlang.binary_to_term(Base.decode64!(cart), [:safe])
    json(conn, items)
  end

  def plug_crypto(conn, %{"cart" => cart}) do
    # ok: elixir-insecure-deserialization
    items = Plug.Crypto.non_executable_binary_to_term(Base.decode64!(cart), [:safe])
    json(conn, items)
  end
end

defmodule MyApp.Cache do
  def read(path) do
    # Not reached by the request in this function.
    # ok: elixir-insecure-deserialization
    path |> File.read!() |> :erlang.binary_to_term()
  end
end

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesInsecureDeserializationController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-insecure-deserialization
    res = :erlang.binary_to_term(Base.decode64!(v))
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-insecure-deserialization
    res = :erlang.binary_to_term(Base.decode64!(v))
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-insecure-deserialization
    res = :erlang.binary_to_term(Base.decode64!(v))
    text(conn, inspect(res))
  end

  # ruleid: elixir-insecure-deserialization
  defp lookup(conn, %{"v" => v}), do: :erlang.binary_to_term(Base.decode64!(v))
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-insecure-deserialization
      res = :erlang.binary_to_term(Base.decode64!(v))
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-insecure-deserialization
    res = :erlang.binary_to_term(Base.decode64!(v))
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-insecure-deserialization
    res = :erlang.binary_to_term(Base.decode64!(v))
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-insecure-deserialization
      res = :erlang.binary_to_term(Base.decode64!(v))
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesInsecureDeserializationWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-insecure-deserialization
    :erlang.binary_to_term(Base.decode64!(v))
  end

  def run(job, _other) do
    :noop
  end
end
