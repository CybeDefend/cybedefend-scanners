# Annotated test file for ruby-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
require "openssl"

class WebhooksController < ApplicationController
  def github
    signature = request.headers["X-Hub-Signature-256"]
    expected = "sha256=" + OpenSSL::HMAC.hexdigest("SHA256", ENV.fetch("GITHUB_SECRET"), request.raw_post)
    # ruleid: ruby-timing-unsafe-secret-comparison
    head :unauthorized unless signature == expected
  end

  def inline(secret, body, provided)
    # ruleid: ruby-timing-unsafe-secret-comparison
    OpenSSL::HMAC.hexdigest("SHA256", secret, body) != provided
  end

  def api_key
    # ruleid: ruby-timing-unsafe-secret-comparison
    head :unauthorized if request.headers["X-Api-Key"] != Rails.application.credentials.api_key
  end

  def reset(user)
    # ruleid: ruby-timing-unsafe-secret-comparison
    user.reset_password_token == params[:token]
  end

  def computed(computed_signature, header)
    # ruleid: ruby-timing-unsafe-secret-comparison
    computed_signature.eql?(header)
  end

  # --- safe shapes ---

  def safe(signature, expected, token, user)
    # ok: ruby-timing-unsafe-secret-comparison
    return false unless ActiveSupport::SecurityUtils.secure_compare(signature, expected)
    # ok: ruby-timing-unsafe-secret-comparison
    Rack::Utils.secure_compare(user.api_token, token)
  end

  def presence(token, api_key, signature, token_type)
    # ok: ruby-timing-unsafe-secret-comparison
    return false if token == nil
    # ok: ruby-timing-unsafe-secret-comparison
    return false if api_key == ""
    # ok: ruby-timing-unsafe-secret-comparison
    return false if signature.length != 64
    # ok: ruby-timing-unsafe-secret-comparison
    token_type == :bearer
  end

  def checksum(path, expected_digest)
    digest = Digest::SHA256.file(path).hexdigest
    # ok: ruby-timing-unsafe-secret-comparison
    digest == expected_digest
  end

  def changed(old_token, access_token)
    # ok: ruby-timing-unsafe-secret-comparison
    access_token != old_token
  end
end
