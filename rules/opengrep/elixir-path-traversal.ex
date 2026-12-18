# Annotated test file for elixir-path-traversal. Deliberately vulnerable: do not run.
defmodule MyAppWeb.FileController do
  use MyAppWeb, :controller

  @uploads "/var/app/uploads"

  def show(conn, %{"name" => name}) do
    # ruleid: elixir-path-traversal
    send_file(conn, 200, Path.join(@uploads, name))
  end

  def read(conn, params) do
    # ruleid: elixir-path-traversal
    body = File.read!(@uploads <> "/" <> params["path"])
    text(conn, body)
  end

  def download(conn, %{"file" => file}) do
    # ruleid: elixir-path-traversal
    send_download(conn, {:file, Path.join([@uploads, "exports", file])}, filename: "export.csv")
  end

  def delete(conn, %{"file" => %{"path" => path}}) do
    # ruleid: elixir-path-traversal
    File.rm!(Path.join(@uploads, path))
    send_resp(conn, 204, "")
  end

  def copy(conn, %{"to" => to}) do
    # ruleid: elixir-path-traversal
    File.cp!(Path.join(@uploads, "template.txt"), "/var/app/public/#{to}")
    send_resp(conn, 204, "")
  end

  def upload(conn, %{"upload" => %Plug.Upload{filename: filename, path: tmp}}) do
    # ruleid: elixir-path-traversal
    File.cp!(tmp, Path.join(@uploads, filename))
    send_resp(conn, 201, "")
  end

  def safe(conn, %{"name" => name}) do
    # ok: elixir-path-traversal
    send_file(conn, 200, Path.join(@uploads, Path.basename(name)))
  end

  def checked(conn, %{"name" => name}) do
    case Path.safe_relative(name) do
      {:ok, rel} ->
        # ok: elixir-path-traversal
        send_file(conn, 200, Path.join(@uploads, Path.safe_relative(rel)))

      :error ->
        send_resp(conn, 400, "bad path")
    end
  end

  def by_id(conn, %{"id" => id}) do
    n = String.to_integer(id)
    # ok: elixir-path-traversal
    send_file(conn, 200, Path.join(@uploads, "#{n}.pdf"))
  end

  def stored(conn, %{"id" => id}) do
    path = MyApp.Attachments.stored_path!(id)
    # The path comes from a lookup, not from the request.
    # ok: elixir-path-traversal
    send_file(conn, 200, path)
  end

  def asset(conn, %{"hash" => hash, "file" => file}) do
    with {:ok, local} <- lookup_asset(hash, file) do
      # ok: elixir-path-traversal
      send_file(conn, 200, local)
    end
  end

  defp lookup_asset(hash, file), do: MyApp.Assets.find(hash, file)

  def static(conn, _params) do
    # ok: elixir-path-traversal
    send_file(conn, 200, Path.join(@uploads, "index.html"))
  end
end

defmodule MyApp.Cleaner do
  def run(name) do
    # Not reached by the request in this function.
    # ok: elixir-path-traversal
    File.rm!(Path.join("/var/app/uploads", name))
  end
end

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesPathTraversalController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-path-traversal
    res = File.read!("priv/docs/" <> v)
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-path-traversal
    res = File.read!("priv/docs/" <> v)
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-path-traversal
    res = File.read!("priv/docs/" <> v)
    text(conn, inspect(res))
  end

  # ruleid: elixir-path-traversal
  defp lookup(conn, %{"v" => v}), do: File.read!("priv/docs/" <> v)
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-path-traversal
      res = File.read!("priv/docs/" <> v)
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-path-traversal
    res = File.read!("priv/docs/" <> v)
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-path-traversal
    res = File.read!("priv/docs/" <> v)
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-path-traversal
      res = File.read!("priv/docs/" <> v)
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesPathTraversalWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-path-traversal
    File.read!("priv/docs/" <> v)
  end

  def run(job, _other) do
    :noop
  end
end

defmodule MyAppWeb.ExtraPathController do
  use MyAppWeb, :controller

  def piped(conn, %{"file" => file}) do
    # ruleid: elixir-path-traversal
    body = "priv/uploads" |> Path.join(file) |> File.read!()
    text(conn, body)
  end

  # Containment check on the expanded path.
  def contained(conn, %{"file" => file}) do
    root = Path.expand("priv/uploads")
    full = Path.expand(file, root)

    if String.starts_with?(full, root <> "/") do
      # ok: elixir-path-traversal
      send_file(conn, 200, full)
    else
      send_resp(conn, 403, "")
    end
  end

  # A prefix test on a path that was not expanded proves nothing.
  def prefix_only(conn, %{"file" => file}) do
    if String.starts_with?(file, "docs/") do
      # ruleid: elixir-path-traversal
      send_file(conn, 200, Path.join("priv", file))
    else
      send_resp(conn, 403, "")
    end
  end

  def safe_relative(conn, %{"file" => file}) do
    case Path.safe_relative(file) do
      {:ok, rel} ->
        # ok: elixir-path-traversal
        send_file(conn, 200, Path.join("priv/uploads", rel))

      :error ->
        send_resp(conn, 403, "")
    end
  end

  # The temporary path of an upload is chosen by the server, its file name by the client.
  def upload_tmp(conn, %{"doc" => doc}) do
    # ok: elixir-path-traversal
    body = File.read!(doc.path)
    # ruleid: elixir-path-traversal
    File.cp!(doc.path, Path.join("priv/uploads", doc.filename))
    text(conn, body)
  end

  # Known limit: the temporary path taken apart in the function head is still
  # seen as request data.
  def upload_head(conn, %{"doc" => %Plug.Upload{path: tmp}}) do
    # todook: elixir-path-traversal
    body = File.read!(tmp)
    text(conn, body)
  end

  # The path component of a parsed URL is request text.
  def uri_path(conn, %{"url" => url}) do
    uri = URI.parse(url)
    # ruleid: elixir-path-traversal
    body = File.read!(Path.join("priv/static", uri.path))
    text(conn, body)
  end
end

defmodule MyAppWeb.GuardedPathTraversalController do
  use MyAppWeb, :controller

  @allowed ~w(first second)

  # An allowlist written as a guard of the action covers the whole body.
  def allowlisted(conn, %{"name" => name}) when name in @allowed do
    # ok: elixir-path-traversal
    send_file(conn, 200, Path.join("/var/app/docs", name))
    send_resp(conn, 204, "")
  end

  # A guard on the type is not an allowlist.
  def typed(conn, %{"name" => name}) when is_binary(name) do
    # ruleid: elixir-path-traversal
    send_file(conn, 200, Path.join("/var/app/docs", name))
    send_resp(conn, 204, "")
  end
end

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.PathTraversalFlowController do
  use MyAppWeb, :controller

  alias MyApp.PathTraversalFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    PathTraversalFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> PathTraversalFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    PathTraversalFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.PathTraversalFlow do
  def run(conn, v) do
    # ruleid: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-path-traversal
    File.read!("/srv/uploads/" <> v)
    conn
  end
end

# The context is followed: the path is a stored record.
defmodule MyApp.Attachments do
  def stored_path!(id) do
    MyApp.Repo.get!(MyApp.Attachment, id).path
  end
end

# Parameters cast to atom keys (OpenApiSpex.Plug.CastAndValidate) and a pack
# loaded by name in another module.
defmodule MyAppWeb.PathAtomKeyParamsController do
  use MyAppWeb, :controller

  def create(%{body_params: params} = conn, %{name: pack_name}) do
    shortcode = params[:shortcode]
    {:ok, pack} = MyApp.PathAtomKeyPack.load_named_pack(pack_name)
    json(conn, %{pack: pack, shortcode: shortcode})
  end

  def show(conn, %{name: pack_name}) do
    {:ok, pack} = MyApp.PathAtomKeyPack.load_base_named_pack(pack_name)
    json(conn, %{pack: pack})
  end
end

defmodule MyApp.PathAtomKeyPack do
  def load_named_pack(name) do
    pack_file = Path.join(["/srv/emoji", name, "pack.json"])
    # ruleid: elixir-path-traversal
    File.read(pack_file)
  end

  def load_base_named_pack(name) do
    name = Path.basename(name)
    pack_file = Path.join(["/srv/emoji", name, "pack.json"])
    # ok: elixir-path-traversal
    File.read(pack_file)
  end
end

# Phoenix channel payload.
defmodule MyAppWeb.PathFileChannel do
  use Phoenix.Channel

  def handle_in("read", %{"name" => name}, socket) do
    # ruleid: elixir-path-traversal
    {:reply, {:ok, File.read!("/srv/shared/" <> name)}, socket}
  end

  def handle_in("read_base", %{"name" => name}, socket) do
    # ok: elixir-path-traversal
    {:reply, {:ok, File.read!("/srv/shared/" <> Path.basename(name))}, socket}
  end
end

# Erlang's file module called directly.
defmodule MyAppWeb.PathErlangFileController do
  use MyAppWeb, :controller

  def show(conn, %{"name" => name}) do
    # ruleid: elixir-path-traversal
    {:ok, body} = :file.read_file("/srv/reports/" <> name)
    # ok: elixir-path-traversal
    {:ok, safe} = :file.read_file("/srv/reports/" <> Path.basename(name))
    send_resp(conn, 200, body <> safe)
  end

  def delete(conn, %{"name" => name}) do
    # ruleid: elixir-path-traversal
    :file.delete(Path.join("/srv/reports", name))
    send_resp(conn, 204, "")
  end
end

defmodule MyAppWeb.PathDirsController do
  use MyAppWeb, :controller

  def remove(conn, %{"dir" => dir}) do
    # ruleid: elixir-path-traversal
    File.rmdir(Path.join("/var/app/uploads", dir))
    # ok: elixir-path-traversal
    File.rmdir(Path.join("/var/app/uploads", Path.basename(dir)))
    json(conn, %{})
  end
end
