# Annotated test file for elixir-decompression-bomb. Deliberately vulnerable: do not run.
defmodule MyAppWeb.UploadController do
  use MyAppWeb, :controller

  @max_bytes 10_485_760

  def gunzip(conn, _params) do
    {:ok, body, conn} = read_body(conn)
    # ruleid: elixir-decompression-bomb
    data = :zlib.gunzip(body)
    text(conn, byte_size(data))
  end

  def piped(conn, %{"payload" => payload}) do
    # ruleid: elixir-decompression-bomb
    data = payload |> Base.decode64!() |> :zlib.uncompress()
    json(conn, Jason.decode!(data))
  end

  def inflate_stream(conn, %{"payload" => payload}) do
    z = :zlib.open()
    :zlib.inflateInit(z)
    # ruleid: elixir-decompression-bomb
    out = :zlib.inflate(z, payload)
    :zlib.close(z)
    text(conn, IO.iodata_length(out))
  end

  def zip_memory(conn, %{"file" => %Plug.Upload{path: path}}) do
    # ruleid: elixir-decompression-bomb
    {:ok, files} = :zip.unzip(String.to_charlist(path), [:memory])
    json(conn, %{count: length(files)})
  end

  def zip_extract(conn, %{"file" => upload}) do
    binary = File.read!(upload.path)
    # ruleid: elixir-decompression-bomb
    {:ok, _} = :zip.extract(binary, cwd: ~c"/tmp/uploads")
    send_resp(conn, 204, "")
  end

  def tar_gz(conn, %{"file" => upload}) do
    binary = File.read!(upload.path)
    # ruleid: elixir-decompression-bomb
    :ok = :erl_tar.extract({:binary, binary}, [:compressed, {:cwd, ~c"/tmp/uploads"}])
    send_resp(conn, 204, "")
  end

  def safe_inflate(conn, %{"payload" => payload}) do
    z = :zlib.open()
    :ok = :zlib.inflateInit(z)
    # ok: elixir-decompression-bomb
    result = :zlib.safeInflate(z, payload)
    :zlib.close(z)
    json(conn, %{done: match?({:finished, _}, result)})
  end

  def checked_zip(conn, %{"file" => upload}) do
    archive = File.read!(upload.path)

    with {:ok, [_comment | entries]} <- :zip.list_dir(archive),
         true <- Enum.sum(for {:zip_file, _, info, _, _, _} <- entries, do: elem(info, 1)) < @max_bytes do
      # ok: elixir-decompression-bomb
      {:ok, files} = :zip.unzip(archive, [:memory])
      json(conn, %{count: length(files)})
    end
  end

  def plain_tar(conn, %{"file" => upload}) do
    # An uncompressed tar is not a decompression.
    # ok: elixir-decompression-bomb
    :ok = :erl_tar.extract(upload.path, [{:cwd, ~c"/tmp/uploads"}])
    send_resp(conn, 204, "")
  end

  def compress(conn, %{"data" => data}) do
    # ok: elixir-decompression-bomb
    send_resp(conn, 200, :zlib.gzip(data))
  end
end
