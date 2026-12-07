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

defmodule MyAppWeb.ExtraSsrfController do
  use MyAppWeb, :controller

  def clauses(conn, %{"url" => url}) do
    # ruleid: elixir-ssrf
    {:ok, resp} = HTTPoison.get(url)
    text(conn, resp.body)
  end

  def clauses(conn, _params), do: send_resp(conn, 400, "")

  def tesla_client(conn, %{"url" => url}) do
    client = Tesla.client([])
    # ruleid: elixir-ssrf
    {:ok, resp} = Tesla.get(client, url)
    text(conn, resp.body)
  end

  def hackney(conn, %{"url" => url}) do
    # ruleid: elixir-ssrf
    {:ok, _status, _headers, _ref} = :hackney.get(url, [], "", [])
    text(conn, "ok")
  end

  def piped(conn, %{"url" => url}) do
    # ruleid: elixir-ssrf
    resp = url |> Req.get!()
    text(conn, resp.body)
  end

  # A configured base followed by a path: the request value cannot change the host.
  def base_concat(conn, %{"id" => id}) do
    base = Application.fetch_env!(:my_app, :api_base)
    # ok: elixir-ssrf
    {:ok, resp} = HTTPoison.get(base <> "/items/" <> id)
    text(conn, resp.body)
  end

  def base_interpolated(conn, %{"id" => id}) do
    base = Application.fetch_env!(:my_app, :api_base)
    # ok: elixir-ssrf
    {:ok, resp} = HTTPoison.get("#{base}/items/#{id}")
    # ok: elixir-ssrf
    {:ok, _} = HTTPoison.get("#{base}/search?q=#{id}&page=1")
    text(conn, resp.body)
  end

  # The base itself comes from the request.
  def tainted_base(conn, %{"url" => url, "id" => id}) do
    # ruleid: elixir-ssrf
    {:ok, resp} = HTTPoison.get(url <> "/items/" <> id)
    # ruleid: elixir-ssrf
    {:ok, _} = HTTPoison.get("#{url}/items/#{id}")
    text(conn, resp.body)
  end

  def tainted_host(conn, %{"host" => host}) do
    # ruleid: elixir-ssrf
    {:ok, resp} = HTTPoison.get("https://#{host}/items")
    # ruleid: elixir-ssrf
    {:ok, _} = HTTPoison.get("https://" <> host <> "/items")
    text(conn, resp.body)
  end

  # The host of the parsed URL is checked before the request.
  def host_allowlist(conn, %{"url" => url}) do
    uri = URI.parse(url)

    if uri.host in ["img.example.com", "cdn.example.com"] do
      # ok: elixir-ssrf
      {:ok, resp} = HTTPoison.get(url)
      text(conn, resp.body)
    else
      send_resp(conn, 400, "")
    end
  end

  def host_equal(conn, %{"url" => url}) do
    if URI.parse(url).host == "app.example.com" do
      # ok: elixir-ssrf
      {:ok, resp} = HTTPoison.get(url)
      text(conn, resp.body)
    else
      send_resp(conn, 400, "")
    end
  end

  # A scheme check does not restrict the host.
  def scheme_only(conn, %{"url" => url}) do
    uri = URI.parse(url)

    if uri.scheme in ["http", "https"] do
      # ruleid: elixir-ssrf
      {:ok, resp} = HTTPoison.get(url)
      text(conn, resp.body)
    else
      send_resp(conn, 400, "")
    end
  end

  # Known limit: the host taken apart with a pattern match and checked in a
  # guard clause is not linked back to the URL string.
  def host_destructured(conn, %{"url" => url}) do
    %URI{host: host} = URI.parse(url)
    unless host in @allowed_hosts, do: raise(ArgumentError, "host")
    # todook: elixir-ssrf
    {:ok, resp} = HTTPoison.get(url)
    text(conn, resp.body)
  end
end

defmodule MyAppWeb.GuardedSsrfController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"url" => url}) when url in @allowed do
    # ok: elixir-ssrf
    {:ok, resp} = HTTPoison.get(url)
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"url" => url}) when is_binary(url) do
    # ruleid: elixir-ssrf
    {:ok, resp} = HTTPoison.get(url)
    send_resp(conn, 204, "")
  end
end
