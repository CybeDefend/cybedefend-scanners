# Annotated test file for ruby-weak-password-hash. Deliberately vulnerable: do not run.
require "digest"
require "openssl"

class Account
  def store_md5(password)
    # ruleid: ruby-weak-password-hash
    self.password_hash = Digest::MD5.hexdigest(password)
  end

  def store_salted_sha1(password)
    # ruleid: ruby-weak-password-hash
    self.crypted = Digest::SHA1.hexdigest("#{salt}--#{password}--")
  end

  def store_sha1_param
    # ruleid: ruby-weak-password-hash
    Digest::SHA1.hexdigest(params[:user][:password])
  end

  def openssl_digest(new_password)
    # ruleid: ruby-weak-password-hash
    OpenSSL::Digest::MD5.hexdigest(new_password)
  end

  def sha256_password(password)
    # Fast SHA-2 password hashing is not reported: SHA-2 is also used for lookups
    # and cache keys that are not password storage.
    # todoruleid: ruby-weak-password-hash
    Digest::SHA256.hexdigest(password)
  end

  def session_fingerprint(user)
    # ok: ruby-weak-password-hash
    Digest::SHA1.hexdigest(user.encrypted_password)
  end

  def bcrypt(password)
    # ok: ruby-weak-password-hash
    BCrypt::Password.create(password)
  end

  def reset_token_digest(reset_password_token)
    # ok: ruby-weak-password-hash
    Digest::SHA256.hexdigest(reset_password_token)
  end

  def file_checksum(path)
    # ok: ruby-weak-password-hash
    Digest::MD5.hexdigest(File.read(path))
  end

  def etag(body)
    # ok: ruby-weak-password-hash
    Digest::SHA1.hexdigest(body)
  end

  def api_key_lookup(api_key)
    # ok: ruby-weak-password-hash
    Digest::SHA256.hexdigest(api_key)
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
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    r = HTTParty.get(uri.to_s, verify: false)
    f = Faraday.new(url: uri.to_s, ssl: { verify: false })
    rc = RestClient::Resource.new(uri.to_s, verify_ssl: false)
    ctx = OpenSSL::SSL::SSLContext.new.tap { |c| c.verify_mode = OpenSSL::SSL::VERIFY_NONE }
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    r2 = HTTParty.get(uri.to_s, verify: true)
    http.ssl_version = :TLSv1
    http.min_version = OpenSSL::SSL::TLS1_VERSION
    http.min_version = OpenSSL::SSL::TLS1_2_VERSION
    [r, f, rc, ctx, r2]
  end

  def passwords(password, user)
    # ruleid: ruby-weak-password-hash
    user.password_digest = Digest::SHA1.hexdigest(password)
    # Known limit (documented in this rule): a single fast SHA-2 is not reported.
    # todoruleid: ruby-weak-password-hash
    user.encrypted_password = Digest::SHA256.hexdigest(user.salt + password)
    # ruleid: ruby-weak-password-hash
    ok = user.password_hash == OpenSSL::Digest::MD5.hexdigest(password)
    # ok: ruby-weak-password-hash
    user.password_digest = BCrypt::Password.create(password)
    # ok: ruby-weak-password-hash
    etag = Digest::MD5.hexdigest(user.avatar_url)
    # ok: ruby-weak-password-hash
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
