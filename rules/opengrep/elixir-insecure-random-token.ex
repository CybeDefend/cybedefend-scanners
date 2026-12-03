# Annotated test file for elixir-insecure-random-token. Deliberately vulnerable: do not run.
defmodule MyApp.Tokens do
  @alphabet ~c"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

  def reset_link(user) do
    # ruleid: elixir-insecure-random-token
    token = Integer.to_string(:rand.uniform(1_000_000_000), 36)
    "https://example.com/reset/#{user.id}/#{token}"
  end

  def generate_otp do
    # ruleid: elixir-insecure-random-token
    :rand.uniform(999_999) |> Integer.to_string() |> String.pad_leading(6, "0")
  end

  def make_invite_code do
    # ruleid: elixir-insecure-random-token
    for _ <- 1..10, into: "", do: <<Enum.random(@alphabet)>>
  end

  def api_key do
    # ruleid: elixir-insecure-random-token
    api_key = Enum.take_random(@alphabet, 32) |> to_string()
    api_key
  end

  def secure_token do
    # ok: elixir-insecure-random-token
    token = :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
    token
  end

  def jitter(base_ms) do
    # ok: elixir-insecure-random-token
    delay = base_ms + :rand.uniform(500)
    delay
  end

  def pick_server(servers) do
    # ok: elixir-insecure-random-token
    Enum.random(servers)
  end
end

# Adversarial cases (evasions and their safe twins).
defmodule Round5InsecureRandomToken.Crypto do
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
    # ruleid: elixir-insecure-random-token
    token = :rand.uniform(1_000_000_000) |> Integer.to_string()
    # ruleid: elixir-insecure-random-token
    reset_token = Enum.random(100_000..999_999)
    # ok: elixir-insecure-random-token
    token2 = :crypto.strong_rand_bytes(32) |> Base.url_encode64()
    # ok: elixir-insecure-random-token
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

# Names that only look like secrets.
defmodule MyApp.Round5Partitions do
  def insert(id, tags, partitions) do
    # A partition or cache key is not a secret.
    # ok: elixir-insecure-random-token
    key = {id, tags, :rand.uniform(partitions)}
    # ok: elixir-insecure-random-token
    cache_key = Enum.random(1..partitions)
    :ets.insert(:metrics, {key, cache_key})
  end

  def generate_key do
    # Only the length is random; the bytes come from the secure generator.
    # ok: elixir-insecure-random-token
    key_length = 48 + :rand.uniform(16)
    :crypto.strong_rand_bytes(key_length)
  end

  def generate_api_key do
    # ruleid: elixir-insecure-random-token
    for _ <- 1..32, into: "", do: <<Enum.random(?a..?z)>>
  end

  def signing(user) do
    # ruleid: elixir-insecure-random-token
    signing_key = :rand.uniform(1_000_000_000_000)
    # ruleid: elixir-insecure-random-token
    pin = Enum.random(1000..9999)
    {user, signing_key, pin}
  end
end
