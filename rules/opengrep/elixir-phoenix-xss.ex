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

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesPhoenixXssController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-phoenix-xss
    res = html(conn, "<p>" <> v <> "</p>")
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-phoenix-xss
    res = html(conn, "<p>" <> v <> "</p>")
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-phoenix-xss
    res = html(conn, "<p>" <> v <> "</p>")
    text(conn, inspect(res))
  end

  # ruleid: elixir-phoenix-xss
  defp lookup(conn, %{"v" => v}), do: html(conn, "<p>" <> v <> "</p>")
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-phoenix-xss
      res = html(conn, "<p>" <> v <> "</p>")
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-phoenix-xss
    res = html(conn, "<p>" <> v <> "</p>")
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-phoenix-xss
    res = html(conn, "<p>" <> v <> "</p>")
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-phoenix-xss
      res = html(conn, "<p>" <> v <> "</p>")
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesPhoenixXssWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-phoenix-xss
    html(job, "<p>" <> v <> "</p>")
  end

  def run(job, _other) do
    :noop
  end
end
