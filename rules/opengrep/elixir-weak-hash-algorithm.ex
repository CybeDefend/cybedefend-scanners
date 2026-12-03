# Annotated test file for elixir-weak-hash-algorithm. Deliberately vulnerable: do not run.
defmodule MyApp.Fingerprint do
  def of(data) do
    # ruleid: elixir-weak-hash-algorithm
    md5 = :crypto.hash(:md5, data)
    # ruleid: elixir-weak-hash-algorithm
    sha1 = :crypto.hash(:sha, data)
    # ruleid: elixir-weak-hash-algorithm
    mac = :crypto.mac(:hmac, :sha, "key", data)
    # ok: elixir-weak-hash-algorithm
    sha256 = :crypto.hash(:sha256, data)
    {md5, sha1, mac, sha256}
  end

  def stream(chunks) do
    # ruleid: elixir-weak-hash-algorithm
    ctx = :crypto.hash_init(:md5)
    Enum.reduce(chunks, ctx, &:crypto.hash_update(&2, &1)) |> :crypto.hash_final()
  end
end

# Adversarial cases (evasions and their safe twins).
defmodule Round5WeakHashAlgorithm.Crypto do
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
    # ruleid: elixir-weak-hash-algorithm
    h2 = :crypto.hash(:md5, password) |> Base.encode16()
    # ruleid: elixir-weak-hash-algorithm
    h3 = :crypto.hash(:md5, body)
    # ruleid: elixir-weak-hash-algorithm
    h4 = :crypto.hash(:sha, body)
    # ok: elixir-weak-hash-algorithm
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
    data = :zlib.gunzip(body)
    {:ok, files} = :zip.unzip(body, [:memory])
    {data, files}
  end

  def ssh(host) do
    :ssh.connect(host, 22, silently_accept_hosts: true, user: ~c"deploy")
    :ssh.connect(host, 22, silently_accept_hosts: false, user: ~c"deploy")
  end
end
