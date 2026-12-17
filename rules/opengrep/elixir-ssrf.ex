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

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.SsrfFlowController do
  use MyAppWeb, :controller

  alias MyApp.SsrfFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-ssrf
    HTTPoison.get(v)
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-ssrf
    HTTPoison.get(v)
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-ssrf
    HTTPoison.get(v)
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    SsrfFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> SsrfFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    SsrfFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-ssrf
    HTTPoison.get(v)
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.SsrfFlow do
  def run(conn, v) do
    # ruleid: elixir-ssrf
    HTTPoison.get(v)
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-ssrf
    HTTPoison.get(v)
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-ssrf
    HTTPoison.get(v)
    conn
  end
end

# An option list sends the request to its url: value; the request value in the
# form of a token exchange does not choose the host.
defmodule MyAppWeb.SsrfOptionListController do
  use MyAppWeb, :controller

  def callback(conn, %{"code" => code}) do
    config = Application.fetch_env!(:my_app, :oauth)
    form = %{code: code, client_id: config.client_id}

    # ok: elixir-ssrf
    [url: config.token_endpoint, form: form]
    |> Req.post()

    # ok: elixir-ssrf
    Req.post(url: config.token_endpoint, form: form)
    json(conn, %{})
  end

  def fetch(conn, %{"target" => target}) do
    # ruleid: elixir-ssrf
    [url: target, form: %{a: 1}]
    |> Req.post()

    # ruleid: elixir-ssrf
    Req.post(url: target)
    json(conn, %{})
  end
end

# A request value appended to a base the application chose stays on that host.
defmodule MyAppWeb.SsrfConcatFlowController do
  use MyAppWeb, :controller

  def show(conn, %{"id" => id, "host" => host}) do
    json(conn, %{item: MyApp.SsrfConcatFlow.item(id), ping: MyApp.SsrfConcatFlow.ping(host)})
  end
end

defmodule MyApp.SsrfConcatFlow do
  def item(id) do
    url = MyApp.Config.api_base() <> "/items/" <> id
    # ok: elixir-ssrf
    Req.get!(url)
  end

  def ping(host) do
    url = "https://" <> host <> "/ping"
    # ruleid: elixir-ssrf
    Req.get!(url)
  end
end

# The host a client or a socket connects to comes from the request.
defmodule MyAppWeb.SsrfConnectController do
  use MyAppWeb, :controller

  def probe(conn, %{"host" => host}) do
    # ruleid: elixir-ssrf
    {:ok, mint} = Mint.HTTP.connect(:https, host, 443)
    # ruleid: elixir-ssrf
    {:ok, socket} = :gen_tcp.connect(String.to_charlist(host), 80, [])
    # ruleid: elixir-ssrf
    req = Req.new(base_url: host)
    # ok: elixir-ssrf
    {:ok, fixed} = Mint.HTTP.connect(:https, "status.example.com", 443)
    json(conn, %{ok: true})
  end
end

defmodule MyAppWeb.SsrfMojitoController do
  use MyAppWeb, :controller

  def fetch(conn, %{"url" => url}) do
    # ruleid: elixir-ssrf
    Mojito.get(url)
    # ok: elixir-ssrf
    Mojito.get("https://api.example.com/status")
    json(conn, %{})
  end
end
