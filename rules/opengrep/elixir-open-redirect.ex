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
