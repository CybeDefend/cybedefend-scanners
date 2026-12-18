# Annotated test file for elixir-open-redirect. Deliberately vulnerable: do not run.
defmodule MyAppWeb.SessionController do
  use MyAppWeb, :controller

  def create(conn, %{"user" => user_params, "return_to" => return_to}) do
    _ = user_params
    # ruleid: elixir-open-redirect
    redirect(conn, external: return_to)
  end

  def go(conn, params) do
    # ruleid: elixir-open-redirect
    conn |> put_flash(:info, "Bye") |> redirect(external: params["url"])
  end

  def header(conn, _params) do
    [ref | _] = get_req_header(conn, "referer")
    # ruleid: elixir-open-redirect
    conn |> put_resp_header("location", ref) |> send_resp(302, "")
  end

  def local(conn, %{"return_to" => return_to}) do
    # to: only accepts local paths and raises on an external URL.
    # ok: elixir-open-redirect
    redirect(conn, to: return_to)
  end

  def post(conn, %{"slug" => slug}) do
    # ok: elixir-open-redirect
    redirect(conn, external: "/posts/#{slug}")
  end

  def short(conn, %{"code" => code}) do
    url = MyApp.ShortUrls.target!(code)
    # The target is read back from the database, not taken from the request.
    # ok: elixir-open-redirect
    redirect(conn, external: url)
  end

  def verified(conn, %{"id" => id}) do
    # ok: elixir-open-redirect
    conn |> put_resp_header("location", ~p"/items/#{id}") |> send_resp(201, "")
  end

  def own_host(conn, %{"path" => path}) do
    # ok: elixir-open-redirect
    redirect(conn, external: MyAppWeb.Endpoint.url() <> "/" <> path)
  end

  def configured(conn, _params) do
    # ok: elixir-open-redirect
    redirect(conn, external: Application.get_env(:my_app, :logout_url))
  end
end

defmodule MyAppWeb.LinkLive do
  use MyAppWeb, :live_view

  def handle_event("open", %{"href" => href}, socket) do
    # ruleid: elixir-open-redirect
    {:noreply, redirect(socket, external: href)}
  end
end

defmodule MyAppWeb.ExtraRedirectController do
  use MyAppWeb, :controller

  def clauses(conn, %{"next" => next}) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: next)
  end

  def clauses(conn, _params), do: redirect(conn, to: "/")

  def piped(conn, %{"next" => next}) do
    # ruleid: elixir-open-redirect
    conn |> put_flash(:info, "ok") |> redirect(external: next)
  end

  def host_checked(conn, %{"next" => next}) do
    if URI.parse(next).host == "app.example.com" do
      # ok: elixir-open-redirect
      redirect(conn, external: next)
    else
      redirect(conn, to: "/")
    end
  end

  def host_allowlist(conn, %{"next" => next}) do
    uri = URI.parse(next)

    if uri.host in @allowed_hosts do
      # ok: elixir-open-redirect
      redirect(conn, external: next)
    else
      redirect(conn, to: "/")
    end
  end

  def base_then_path(conn, %{"id" => id}) do
    base = Application.fetch_env!(:my_app, :docs_url)
    # ok: elixir-open-redirect
    conn = redirect(conn, external: base <> "/articles/" <> id)
    # ok: elixir-open-redirect
    redirect(conn, external: "#{base}/articles/#{id}")
  end

  def tainted_base(conn, %{"site" => site, "id" => id}) do
    # ruleid: elixir-open-redirect
    conn = redirect(conn, external: site <> "/articles/" <> id)
    # ruleid: elixir-open-redirect
    redirect(conn, external: "#{site}/articles/#{id}")
  end

  def allowlisted(conn, %{"next" => next}) do
    if next in ["https://docs.example.com", "https://status.example.com"] do
      # ok: elixir-open-redirect
      redirect(conn, external: next)
    else
      redirect(conn, to: "/")
    end
  end
end

defmodule MyAppWeb.ExtraOauthController do
  use MyAppWeb, :controller

  # The URL is built by the module's own function from the provider name.
  def request(conn, %{"provider" => provider}) do
    # ok: elixir-open-redirect
    redirect(conn, external: authorize_url!(provider))
  end

  def raw(conn, %{"next" => next}) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: to_string(next))
  end

  defp authorize_url!("github"), do: "https://github.com/login/oauth/authorize"
end

defmodule MyAppWeb.GuardedOpenRedirectController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"return_to" => return_to}) when return_to in @allowed do
    # ok: elixir-open-redirect
    redirect(conn, external: return_to)
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"return_to" => return_to}) when is_binary(return_to) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: return_to)
    send_resp(conn, 204, "")
  end
end

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.OpenRedirectFlowController do
  use MyAppWeb, :controller

  alias MyApp.OpenRedirectFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-open-redirect
    redirect(conn, external: v)
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-open-redirect
    redirect(conn, external: v)
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-open-redirect
    redirect(conn, external: v)
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    OpenRedirectFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> OpenRedirectFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    OpenRedirectFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: v)
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.OpenRedirectFlow do
  def run(conn, v) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: v)
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: v)
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-open-redirect
    redirect(conn, external: v)
    conn
  end
end

# The context is followed: the target is a stored record.
defmodule MyApp.ShortUrls do
  def target!(code) do
    MyApp.Repo.get_by!(MyApp.ShortUrl, code: code).target
  end
end

# The request value only travels in the query string of a URL the server chose.
defmodule MyAppWeb.RedirectQueryFlowController do
  use MyAppWeb, :controller

  def start(conn, %{"redirect_to" => redirect_to}) do
    handle(conn, redirect_to)
  end

  def leave(conn, %{"redirect_to" => redirect_to}) do
    leave_site(conn, redirect_to)
  end

  defp handle(conn, redirect_to) do
    {:ok, %{"authorize_uri" => authorize_uri}} = MyApp.Teams.create_auth_request()

    uri =
      authorize_uri
      |> URI.new!()
      |> URI.append_query(URI.encode_query(%{"redirect_to" => redirect_to}))

    # ok: elixir-open-redirect
    redirect(conn, external: URI.to_string(uri))
  end

  defp leave_site(conn, redirect_to) do
    # ruleid: elixir-open-redirect
    redirect(conn, external: redirect_to)
  end
end

# The redirect URI of an OAuth client, checked by a function of the application.
defmodule MyAppWeb.RedirectValidatedFlowController do
  use MyAppWeb, :controller

  def authorize(conn, params) do
    with {:ok, client} <- MyApp.OAuth.fetch_client(params["client_id"]),
         {:ok, redirect_uri} <- validate_redirect_uri(client, params["redirect_uri"]) do
      # ok: elixir-open-redirect
      redirect(conn, external: redirect_uri)
    else
      _ -> send_resp(conn, 400, "invalid request")
    end
  end

  defp validate_redirect_uri(client, uri) do
    if uri in client.redirect_uris, do: {:ok, uri}, else: {:error, :invalid_redirect_uri}
  end
end

# A request value appended to a base the application chose stays on that host.
defmodule MyAppWeb.RedirectConcatFlowController do
  use MyAppWeb, :controller

  def region(conn, %{"path" => path}) do
    case MyApp.Regions.other_region_url(path) do
      nil -> conn
      # ok: elixir-open-redirect
      url -> conn |> redirect(external: url) |> halt()
    end
  end

  def host(conn, %{"host" => host}) do
    url = MyApp.Regions.on_host(host)
    # ruleid: elixir-open-redirect
    redirect(conn, external: url)
  end
end

defmodule MyApp.Regions do
  def other_region_url(path) do
    with {:ok, base} <- MyApp.Config.cloud_url() do
      base <> path
    else
      _ -> nil
    end
  end

  def on_host(host) do
    "https://" <> host <> "/welcome"
  end
end
