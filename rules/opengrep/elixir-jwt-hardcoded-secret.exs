# Annotated test file for elixir-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
import Config

# ruleid: elixir-jwt-hardcoded-secret
config :my_app, MyApp.Guardian, issuer: "my_app", secret_key: "guardian-hardcoded-secret"

# ok: elixir-jwt-hardcoded-secret
config :my_app, MyApp.Guardian, issuer: "my_app", secret_key: System.fetch_env!("GUARDIAN_SECRET")

# A payment provider key is not a JWT signing key.
# ok: elixir-jwt-hardcoded-secret
config :my_app, MyApp.Billing, enabled: true, secret_key: "pay_test_1111"

# ruleid: elixir-jwt-hardcoded-secret
config :joken, default_signer: "joken-hardcoded-secret"

# ok: elixir-jwt-hardcoded-secret
config :joken, default_signer: System.get_env("JOKEN_SECRET")

defmodule MyApp.Token do
  def signer do
    # ruleid: elixir-jwt-hardcoded-secret
    Joken.Signer.create("HS256", "inline-signing-secret")
  end

  def jwk do
    # ruleid: elixir-jwt-hardcoded-secret
    JOSE.JWK.from_oct("inline-oct-key-material")
  end

  def runtime_signer do
    # ok: elixir-jwt-hardcoded-secret
    Joken.Signer.create("HS256", Application.fetch_env!(:my_app, :jwt_secret))
  end

  def rsa_signer(pem) do
    # ok: elixir-jwt-hardcoded-secret
    Joken.Signer.create("RS256", %{"pem" => pem})
  end
end

# Adversarial cases (evasions and their safe twins).
defmodule Round5JwtHardcodedSecret.Crypto do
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
    # ruleid: elixir-jwt-hardcoded-secret
    signer = Joken.Signer.create("HS256", "hardcoded-signing-secret-value-123")
    # ok: elixir-jwt-hardcoded-secret
    signer2 = Joken.Signer.create("HS256", System.fetch_env!("JWT_SECRET"))
    # ok: elixir-jwt-hardcoded-secret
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
