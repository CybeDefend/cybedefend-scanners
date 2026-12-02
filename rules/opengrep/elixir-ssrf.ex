# Annotated test file for elixir-ssrf. Deliberately vulnerable: do not run.
defmodule MyAppWeb.ProxyController do
  use MyAppWeb, :controller

  def fetch(conn, %{"url" => url}) do
    # ruleid: elixir-ssrf
    {:ok, resp} = HTTPoison.get(url)
    text(conn, resp.body)
  end

  def preview(conn, params) do
    # ruleid: elixir-ssrf
    resp = Req.get!(params["link"])
    text(conn, resp.body)
  end

  def webhook(conn, %{"hook" => %{"callback" => callback}}) do
    # ruleid: elixir-ssrf
    Finch.build(:post, callback, [], "{}") |> Finch.request(MyApp.Finch)
    send_resp(conn, 204, "")
  end

  def req_opts(conn, %{"target" => target}) do
    # ruleid: elixir-ssrf
    resp = Req.request!(method: :get, url: "https://" <> target <> "/status")
    text(conn, resp.body)
  end

  def header(conn, _params) do
    [host | _] = get_req_header(conn, "x-upstream")
    # ruleid: elixir-ssrf
    {:ok, resp} = HTTPoison.request(:get, "http://#{host}/health")
    text(conn, resp.body)
  end

  def avatar(conn, %{"user" => user}) do
    # The host is fixed; only the path changes.
    # ok: elixir-ssrf
    resp = Req.get!("https://avatars.example.com/u/" <> URI.encode_www_form(user))
    send_resp(conn, 200, resp.body)
  end

  def item(conn, %{"id" => id}) do
    n = String.to_integer(id)
    # ok: elixir-ssrf
    {:ok, resp} = HTTPoison.get("https://api.example.com/items/#{n}")
    text(conn, resp.body)
  end

  def const(conn, _params) do
    # ok: elixir-ssrf
    {:ok, resp} = HTTPoison.get("https://api.example.com/health")
    text(conn, resp.body)
  end
end

defmodule MyApp.Feeds do
  def refresh(feed_url) do
    # Not reached by the request in this function.
    # ok: elixir-ssrf
    HTTPoison.get(feed_url)
  end
end
