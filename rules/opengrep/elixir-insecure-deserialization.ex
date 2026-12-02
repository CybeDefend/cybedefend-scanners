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
