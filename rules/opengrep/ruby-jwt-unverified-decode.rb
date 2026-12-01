# Annotated test file for ruby-jwt-unverified-decode. Deliberately vulnerable: do not run.
require "jwt"

class TokenAuth
  def no_verification(token)
    # ruleid: ruby-jwt-unverified-decode
    payload, _header = JWT.decode(token, nil, false)
    payload["sub"]
  end

  def no_verification_with_key(token)
    # ruleid: ruby-jwt-unverified-decode
    JWT.decode(token, secret, false, algorithm: "HS256")
  end

  def none_algorithm(token)
    # ruleid: ruby-jwt-unverified-decode
    JWT.decode(token, nil, true, algorithm: "none")
  end

  def none_in_list(token)
    # ruleid: ruby-jwt-unverified-decode
    JWT.decode(token, secret, true, algorithms: ["HS256", "none"])
  end

  def header_peek(token)
    # ok: ruby-jwt-unverified-decode
    _, header = JWT.decode(token, nil, false)
    keys.fetch(header["kid"])
  end

  def verified(token)
    # ok: ruby-jwt-unverified-decode
    JWT.decode(token, secret, true, algorithm: "HS256")
  end

  def verified_default(token)
    # ok: ruby-jwt-unverified-decode
    JWT.decode(token, public_key, true, algorithms: ["RS256"])
  end

  def verified_two_args(token)
    # ok: ruby-jwt-unverified-decode
    JWT.decode(token, secret)
  end

  def other_decode(data)
    # ok: ruby-jwt-unverified-decode
    Base64.decode(data, nil, false)
  end
end
