# Annotated test file for elixir-phoenix-xss. Deliberately vulnerable: do not run.
defmodule MyAppWeb.PageController do
  use MyAppWeb, :controller
  import Phoenix.HTML

  def show(conn, %{"msg" => msg}) do
    # ruleid: elixir-phoenix-xss
    render(conn, :show, message: raw(msg))
  end

  def hello(conn, params) do
    # ruleid: elixir-phoenix-xss
    html(conn, "<h1>Hello #{params["name"]}</h1>")
  end

  def legacy(conn, %{"q" => q}) do
    # ruleid: elixir-phoenix-xss
    conn |> put_resp_content_type("text/html") |> send_resp(200, "<p>No results for #{q}</p>")
  end

  def tuple(conn, %{"bio" => bio}) do
    # ruleid: elixir-phoenix-xss
    render(conn, :bio, bio: {:safe, bio})
  end

  def escaped(conn, %{"name" => name}) do
    # ok: elixir-phoenix-xss
    render(conn, :show, message: raw(Phoenix.HTML.html_escape(name) |> Phoenix.HTML.safe_to_string()))
  end

  def sanitized(conn, %{"bio" => bio}) do
    # ok: elixir-phoenix-xss
    render(conn, :bio, bio: raw(HtmlSanitizeEx.basic_html(bio)))
  end

  def plain(conn, %{"q" => q}) do
    # A template escapes the value.
    # ok: elixir-phoenix-xss
    render(conn, :search, query: q)
  end

  def text_resp(conn, %{"q" => q}) do
    # ok: elixir-phoenix-xss
    conn |> put_resp_content_type("text/plain") |> send_resp(200, "No results for #{q}")
  end

  def constant(conn, _params) do
    # ok: elixir-phoenix-xss
    html(conn, "<h1>Welcome</h1>")
  end
end

defmodule MyAppWeb.CommentLive do
  use MyAppWeb, :live_view

  def handle_event("preview", %{"body" => body}, socket) do
    # ruleid: elixir-phoenix-xss
    {:noreply, assign(socket, preview: Phoenix.HTML.raw(body))}
  end
end
