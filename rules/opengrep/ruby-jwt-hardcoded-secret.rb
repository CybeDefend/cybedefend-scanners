# Annotated test file for ruby-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
require "jwt"

class SessionToken
  SECRET_FROM_ENV = ENV.fetch("JWT_SECRET")

  def issue(user)
    # ruleid: ruby-jwt-hardcoded-secret
    JWT.encode({ sub: user.id }, "my-super-secret-key", "HS256")
  end

  def read(token)
    # ruleid: ruby-jwt-hardcoded-secret
    JWT.decode(token, "my-super-secret-key", true, algorithm: "HS256")
  end

  def read_single_quoted(token)
    # ruleid: ruby-jwt-hardcoded-secret
    JWT.decode(token, 'changeme123', true, algorithm: "HS512")
  end

  def interpolated_secret(user)
    # ok: ruby-jwt-hardcoded-secret
    JWT.encode({ sub: user.id }, "#{ENV["JWT_PREFIX"]}-key", "HS256")
  end

  def from_env(user)
    # ok: ruby-jwt-hardcoded-secret
    JWT.encode({ sub: user.id }, SECRET_FROM_ENV, "HS256")
  end

  def from_credentials(token)
    # ok: ruby-jwt-hardcoded-secret
    JWT.decode(token, Rails.application.credentials.jwt_secret, true, algorithm: "HS256")
  end

  def unsigned_peek(token)
    # ok: ruby-jwt-hardcoded-secret
    JWT.decode(token, nil, false)
  end

  def rsa(user)
    # ok: ruby-jwt-hardcoded-secret
    JWT.encode({ sub: user.id }, OpenSSL::PKey::RSA.new(File.read("key.pem")), "RS256")
  end
end
