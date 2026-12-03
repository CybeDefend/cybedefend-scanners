# Annotated test file for ruby-ssl-verify-disabled. Deliberately vulnerable: do not run.
require "net/http"
require "openssl"

class StatusClient
  def net_http
    http = Net::HTTP.new("api.example.com", 443)
    http.use_ssl = true
    # ruleid: ruby-ssl-verify-disabled
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http.get("/status")
  end

  def start_options
    # ruleid: ruby-ssl-verify-disabled
    Net::HTTP.start("api.example.com", 443, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE) do |h|
      h.get("/")
    end
  end

  def ssl_context
    ctx = OpenSSL::SSL::SSLContext.new
    # ruleid: ruby-ssl-verify-disabled
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
  end

  def faraday
    # ruleid: ruby-ssl-verify-disabled
    Faraday.new(url: "https://api.example.com", ssl: { verify: false })
  end

  def httparty
    # ruleid: ruby-ssl-verify-disabled
    HTTParty.get("https://api.example.com", verify: false)
  end

  def rest_client
    # ruleid: ruby-ssl-verify-disabled
    RestClient::Request.execute(method: :get, url: "https://api.example.com", verify_ssl: false)
  end

  def excon_global
    # ruleid: ruby-ssl-verify-disabled
    Excon.defaults[:ssl_verify_peer] = false
  end

  def verified
    http = Net::HTTP.new("api.example.com", 443)
    # ok: ruby-ssl-verify-disabled
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
  end

  def opt_in_setting(skip_verify)
    # ok: ruby-ssl-verify-disabled
    mode = skip_verify ? OpenSSL::SSL::VERIFY_NONE : OpenSSL::SSL::VERIFY_PEER
    mode
  end

  def opt_in_modifier(ctx)
    # ok: ruby-ssl-verify-disabled
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE if ENV["INSECURE_SMTP"] == "1"
  end

  def comparison(ctx)
    # ok: ruby-ssl-verify-disabled
    warn "insecure" if ctx.verify_mode == OpenSSL::SSL::VERIFY_NONE
  end

  def spec_assertion(subject)
    # ok: ruby-ssl-verify-disabled
    expect(subject[:tls_options][:verify_mode]).to eq OpenSSL::SSL::VERIFY_NONE
  end

  def faraday_verified
    # ok: ruby-ssl-verify-disabled
    Faraday.new(url: "https://api.example.com", ssl: { verify: true, ca_file: "/etc/ssl/ca.pem" })
  end

  def unrelated_verify_option(token)
    # ok: ruby-ssl-verify-disabled
    Signature.check(token, verify: false)
  end
end

# Adversarial cases (evasions and their safe twins).
class Round5CryptoProbe
  SECRET = "0123456789abcdef0123456789abcdef"

  def keys(data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = "0123456789abcdef0123456789abcdef"
    c2 = OpenSSL::Cipher::AES.new(256, :CBC)
    c2.key = SECRET
    enc = ActiveSupport::MessageEncryptor.new("an-application-secret-of-32-bytes!")
    c3 = OpenSSL::Cipher.new("aes-256-gcm")
    c3.key = ENV.fetch("DATA_KEY")
    c3.key = Rails.application.credentials.data_key
    c3.key = OpenSSL::Random.random_bytes(32)
    enc2 = ActiveSupport::MessageEncryptor.new(Rails.application.key_generator.generate_key("salt", 32))
    [cipher, c2, enc, c3, enc2]
  end

  def ciphers
    a = OpenSSL::Cipher.new("des-ede3-cbc")
    b = OpenSSL::Cipher.new("AES-128-ECB")
    c = OpenSSL::Cipher::DES.new
    d = OpenSSL::Cipher.new("rc4")
    e = OpenSSL::Cipher::AES.new(128, :ECB)
    f = OpenSSL::Cipher.new("aes-256-gcm")
    g = OpenSSL::Cipher::AES.new(256, :CBC)
    h = OpenSSL::Cipher.new("chacha20-poly1305")
    [a, b, c, d, e, f, g, h]
  end

  def jwt(token, user)
    t = JWT.encode({ sub: user.id }, "my-signing-secret", "HS256")
    p = JWT.decode(token, "my-signing-secret", true, algorithm: "HS256")
    t2 = JWT.encode({ sub: user.id }, ENV["JWT_SECRET"], "HS256")
    t3 = JWT.encode({ sub: user.id }, Rails.application.secret_key_base, "HS256")
    c = JWT.decode(token, nil, false)
    c2 = JWT.decode(token, key, true, algorithms: ["none", "HS256"])
    c3 = JWT.decode(token, key, true, algorithm: "RS256")
    # Reading the header to pick the key, then verifying: the usual two-step.
    _, header = JWT.decode(token, nil, false)
    [t, p, t2, t3, c, c2, c3, header]
  end

  def random
    token = rand(36**16).to_s(36)
    reset_token = Random.rand(10**8).to_s
    api_key = Array.new(32) { ("a".."z").to_a.sample }.join
    token2 = SecureRandom.hex(32)
    delay = rand(5)
    color = %w[red green].sample
    [token, reset_token, api_key, token2, delay, color]
  end

  def tls(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    # ruleid: ruby-ssl-verify-disabled
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    # ruleid: ruby-ssl-verify-disabled
    r = HTTParty.get(uri.to_s, verify: false)
    # ruleid: ruby-ssl-verify-disabled
    f = Faraday.new(url: uri.to_s, ssl: { verify: false })
    # ruleid: ruby-ssl-verify-disabled
    rc = RestClient::Resource.new(uri.to_s, verify_ssl: false)
    # ruleid: ruby-ssl-verify-disabled
    ctx = OpenSSL::SSL::SSLContext.new.tap { |c| c.verify_mode = OpenSSL::SSL::VERIFY_NONE }
    # ok: ruby-ssl-verify-disabled
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    # ok: ruby-ssl-verify-disabled
    r2 = HTTParty.get(uri.to_s, verify: true)
    http.ssl_version = :TLSv1
    http.min_version = OpenSSL::SSL::TLS1_VERSION
    http.min_version = OpenSSL::SSL::TLS1_2_VERSION
    [r, f, rc, ctx, r2]
  end

  def passwords(password, user)
    user.password_digest = Digest::SHA1.hexdigest(password)
    # Known limit (documented in this rule): a single fast SHA-2 is not reported.
    user.encrypted_password = Digest::SHA256.hexdigest(user.salt + password)
    ok = user.password_hash == OpenSSL::Digest::MD5.hexdigest(password)
    user.password_digest = BCrypt::Password.create(password)
    etag = Digest::MD5.hexdigest(user.avatar_url)
    cache_key = Digest::SHA1.hexdigest("users/#{user.id}")
    [ok, etag, cache_key]
  end

  def rsa
    k = OpenSSL::PKey::RSA.new(1024)
    k2 = OpenSSL::PKey::RSA.generate(512)
    k3 = OpenSSL::PKey::RSA.new(4096)
    k4 = OpenSSL::PKey::RSA.new(File.read("key.pem"))
    [k, k2, k3, k4]
  end

  def compare(given, user)
    return true if given == user.api_token
    return true if params[:signature] == expected_signature
    return true if ActiveSupport::SecurityUtils.secure_compare(given, user.api_token)
    return true if Rack::Utils.secure_compare(given, user.api_token)
    return false if user.api_token.nil?
    return false if token_type == "bearer"
    false
  end

  def unzip(path, dest)
    Zip::File.open(path) do |zip|
      zip.each do |entry|
        entry.extract(File.join(dest, entry.name))
      end
    end
    Zip::File.open(path) do |zip|
      zip.each do |entry|
        target = File.expand_path(entry.name, dest)
        next unless target.start_with?(File.expand_path(dest) + "/")
        entry.extract(target)
      end
    end
  end

  def ssh(host)
    Net::SSH.start(host, "deploy", verify_host_key: :never)
    Net::SSH.start(host, "deploy", paranoid: false)
    Net::SSH.start(host, "deploy", verify_host_key: :always)
  end
end
