# Annotated test file for elixir-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
defmodule MyAppWeb.WebhookController do
  use MyAppWeb, :controller
  import Ecto.Query

  def github(conn, _params) do
    [signature] = get_req_header(conn, "x-hub-signature-256")
    expected = "sha256=" <> Base.encode16(:crypto.mac(:hmac, :sha256, secret(), conn.assigns.raw_body), case: :lower)
    # ruleid: elixir-timing-unsafe-secret-comparison
    if signature == expected do
      send_resp(conn, 204, "")
    end
  end

  def inline(secret, body, provided) do
    # ruleid: elixir-timing-unsafe-secret-comparison
    :crypto.mac(:hmac, :sha256, secret, body) != provided
  end

  def reset(user, token) do
    # ruleid: elixir-timing-unsafe-secret-comparison
    user.reset_token === token
  end

  def api_key(conn) do
    # ruleid: elixir-timing-unsafe-secret-comparison
    conn.params["api_key"] == Application.get_env(:my_app, :api_key)
  end

  # --- safe shapes ---

  def safe(signature, expected) do
    # ok: elixir-timing-unsafe-secret-comparison
    Plug.Crypto.secure_compare(signature, expected)
  end

  def presence(token, signature, token_type) do
    # ok: elixir-timing-unsafe-secret-comparison
    if token == nil, do: false
    # ok: elixir-timing-unsafe-secret-comparison
    if signature == "", do: false
    # ok: elixir-timing-unsafe-secret-comparison
    token_type == :bearer
  end

  def lookup(token) do
    # ok: elixir-timing-unsafe-secret-comparison
    Repo.one(from t in UserToken, where: t.reset_token == ^token)
  end

  def checksum(digest, expected_digest) do
    # ok: elixir-timing-unsafe-secret-comparison
    digest == expected_digest
  end

  def changed(old_token, access_token) do
    # ok: elixir-timing-unsafe-secret-comparison
    access_token != old_token
  end
end

# Adversarial cases (evasions and their safe twins).
defmodule Round5TimingUnsafeSecretComparison.Crypto do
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
    # ruleid: elixir-timing-unsafe-secret-comparison
    if given == @secret, do: :ok
    # ruleid: elixir-timing-unsafe-secret-comparison
    if get_req_header(conn, "x-api-key") == [expected_api_key()], do: :ok
    # ok: elixir-timing-unsafe-secret-comparison
    if Plug.Crypto.secure_compare(given, expected), do: :ok
    # ok: elixir-timing-unsafe-secret-comparison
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
