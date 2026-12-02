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
