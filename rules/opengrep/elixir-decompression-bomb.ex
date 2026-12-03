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

# Adversarial cases (evasions and their safe twins).
defmodule Round5DecompressionBomb.Crypto do
  @secret "hardcoded-signing-secret-value-123"

  def ciphers(key, iv, data) do
    a = :crypto.crypto_one_time(:aes_256_ecb, key, data, true)
    b = :crypto.crypto_one_time(:des_ede3_cbc, key, iv, data, true)
    c = :crypto.crypto_one_time(:rc4, key, data, true)
    d = :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, data, "", true)
    e = :crypto.crypto_one_time(:aes_256_cbc, key, iv, data, true)
    {a, b, c, d, e}
  end

  def hashes(password, body) do
    h1 = :crypto.hash(:sha256, password)
    h2 = :crypto.hash(:md5, password) |> Base.encode16()
    h3 = :crypto.hash(:md5, body)
    h4 = :crypto.hash(:sha, body)
    h5 = :crypto.hash(:sha256, body)
    h6 = Bcrypt.hash_pwd_salt(password)
    h7 = Argon2.hash_pwd_salt(password)
    {h1, h2, h3, h4, h5, h6, h7}
  end

  def tokens(user) do
    token = :rand.uniform(1_000_000_000) |> Integer.to_string()
    reset_token = Enum.random(100_000..999_999)
    token2 = :crypto.strong_rand_bytes(32) |> Base.url_encode64()
    jitter = :rand.uniform(500)
    {token, reset_token, token2, jitter, user}
  end

  def jwt(claims) do
    signer = Joken.Signer.create("HS256", "hardcoded-signing-secret-value-123")
    signer2 = Joken.Signer.create("HS256", System.fetch_env!("JWT_SECRET"))
    signer3 = Joken.Signer.create("HS256", Application.fetch_env!(:probe, :jwt_secret))
    {signer, signer2, signer3, claims}
  end

  def tls(url) do
    HTTPoison.get(url, [], ssl: [verify: :verify_none])
    :hackney.request(:get, url, [], "", [:insecure])
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_none]])
    :ssl.connect(~c"example.com", 443, verify: :verify_none)
    HTTPoison.get(url, [], ssl: [verify: :verify_peer, cacertfile: CAStore.file_path()])
    :ssl.connect(~c"example.com", 443, versions: [:tlsv1, :"tlsv1.1"])
    :ssl.connect(~c"example.com", 443, versions: [:"tlsv1.2", :"tlsv1.3"])
  end

  def compare(conn, given, expected) do
    if given == @secret, do: :ok
    if get_req_header(conn, "x-api-key") == [expected_api_key()], do: :ok
    if Plug.Crypto.secure_compare(given, expected), do: :ok
    if given == nil, do: :error
  end

  def unzip(body) do
    # ruleid: elixir-decompression-bomb
    data = :zlib.gunzip(body)
    # ruleid: elixir-decompression-bomb
    {:ok, files} = :zip.unzip(body, [:memory])
    {data, files}
  end

  def ssh(host) do
    :ssh.connect(host, 22, silently_accept_hosts: true, user: ~c"deploy")
    :ssh.connect(host, 22, silently_accept_hosts: false, user: ~c"deploy")
  end
end
