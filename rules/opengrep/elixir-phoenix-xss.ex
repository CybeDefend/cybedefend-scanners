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

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.PhoenixXssFlowController do
  use MyAppWeb, :controller

  alias MyApp.PhoenixXssFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    PhoenixXssFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> PhoenixXssFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    PhoenixXssFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.PhoenixXssFlow do
  def run(conn, v) do
    # ruleid: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-phoenix-xss
    html(conn, "<h1>Hello #{v}</h1>")
    conn
  end
end
