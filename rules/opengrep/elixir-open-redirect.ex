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
