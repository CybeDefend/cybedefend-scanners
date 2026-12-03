# Annotated test file for ruby-hardcoded-crypto-key. Deliberately vulnerable: do not run.
require "openssl"
require "base64"

class TokenBox
  SIGNING_KEY = "webhook-signing-secret-value"

  def encrypt(data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    # ruleid: ruby-hardcoded-crypto-key
    cipher.key = "0123456789abcdef0123456789abcdef"
    cipher.iv = cipher.random_iv
    cipher.update(data) + cipher.final
  end

  def sign(payload)
    # A fixed HMAC key is often a domain-separation label, not a secret: not reported.
    # ok: ruby-hardcoded-crypto-key
    OpenSSL::HMAC.hexdigest("SHA256", SIGNING_KEY, payload)
  end

  def sign_literal(payload)
    # ok: ruby-hardcoded-crypto-key
    OpenSSL::HMAC.digest("SHA256", "another-hardcoded-key", payload)
  end

  def verifier
    # ruleid: ruby-hardcoded-crypto-key
    ActiveSupport::MessageVerifier.new(SIGNING_KEY)
  end

  def encryptor
    # ruleid: ruby-hardcoded-crypto-key
    ActiveSupport::MessageEncryptor.new(Base64.strict_decode64("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA="))
  end

  def from_env(data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    # ok: ruby-hardcoded-crypto-key
    cipher.key = Base64.strict_decode64(ENV.fetch("APP_KEY"))
    # ok: ruby-hardcoded-crypto-key
    cipher.key = cipher.random_key
    cipher.update(data)
  end

  def credentials(payload)
    # ok: ruby-hardcoded-crypto-key
    OpenSSL::HMAC.hexdigest("SHA256", Rails.application.credentials.webhook_secret, payload)
  end

  def setting(record)
    # ok: ruby-hardcoded-crypto-key
    record.key = "site_title_setting"
  end
end

# The key is a constant of the class, used inside a method.
class Round5Vault
  MASTER_KEY = "0123456789abcdef0123456789abcdef"
  KEY_FROM_ENV = ENV.fetch("VAULT_KEY")

  def seal(data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    # ruleid: ruby-hardcoded-crypto-key
    cipher.key = MASTER_KEY
    cipher.update(data) + cipher.final
  end

  def open(data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.decrypt
    # ok: ruby-hardcoded-crypto-key
    cipher.key = KEY_FROM_ENV
    # ok: ruby-hardcoded-crypto-key
    cipher.key = OpenSSL::Random.random_bytes(32)
    cipher.update(data) + cipher.final
  end
end

module Round5Signing
  SIGNING_SECRET = "an-application-secret-of-32-bytes!"

  def self.verifier
    # ruleid: ruby-hardcoded-crypto-key
    ActiveSupport::MessageVerifier.new(SIGNING_SECRET)
  end
end
