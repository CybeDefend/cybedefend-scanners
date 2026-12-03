# Annotated test file for elixir-tls-verification-disabled. Deliberately vulnerable: do not run.
defmodule MyApp.Clients do
  def raw_ssl(host) do
    # ruleid: elixir-tls-verification-disabled
    :ssl.connect(String.to_charlist(host), 443, verify: :verify_none)
  end

  def tuple_opts(host) do
    # ruleid: elixir-tls-verification-disabled
    :ssl.connect(String.to_charlist(host), 443, [{:verify, :verify_none}, {:depth, 2}])
  end

  def poison(url) do
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url, [], ssl: [verify: :verify_none])
  end

  def hackney(url) do
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url, [], hackney: [:insecure])
  end

  def req(url) do
    # ruleid: elixir-tls-verification-disabled
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_none]])
  end

  def verified(url) do
    # ok: elixir-tls-verification-disabled
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_peer, cacerts: :public_key.cacerts_get()]])
  end

  def default(url) do
    # ok: elixir-tls-verification-disabled
    HTTPoison.get(url, [], ssl: [verify: :verify_peer, cacertfile: CAStore.file_path()])
  end

  def not_insecure(url) do
    # ok: elixir-tls-verification-disabled
    HTTPoison.get(url, [], hackney: [pool: :default])
  end
end

defmodule OptInTls do
  def mqtt_opts(opts) do
    verify =
      if opts[:accept_invalid_certs],
        # ok: elixir-tls-verification-disabled
        do: :verify_none,
        else: :verify_peer

    [verify: verify]
  end

  def repo_ssl do
    case System.get_env("DATABASE_SSL") do
      "noverify" ->
        # ok: elixir-tls-verification-disabled
        [ssl: true, ssl_opts: [verify: :verify_none]]

      _ ->
        [ssl: false]
    end
  end

  def always_off do
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url(), [], ssl: [verify: :verify_none])
  end
end

# Adversarial cases (evasions and their safe twins).
defmodule Round5TlsVerificationDisabled.Crypto do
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
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url, [], ssl: [verify: :verify_none])
    # ruleid: elixir-tls-verification-disabled
    :hackney.request(:get, url, [], "", [:insecure])
    # ruleid: elixir-tls-verification-disabled
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_none]])
    # ruleid: elixir-tls-verification-disabled
    :ssl.connect(~c"example.com", 443, verify: :verify_none)
    # ok: elixir-tls-verification-disabled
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
