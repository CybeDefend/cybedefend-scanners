# Annotated test file for ruby-insecure-random-token. Deliberately vulnerable: do not run.
require "securerandom"

class PasswordResetsController < ApplicationController
  CHARS = ("a".."z").to_a + ("0".."9").to_a

  def create
    user = User.find_by(email: params[:email])
    # ruleid: ruby-insecure-random-token
    token = rand(36**32).to_s(36)
    # ruleid: ruby-insecure-random-token
    user.reset_password_token = Array.new(32) { CHARS.sample }.join
    # ruleid: ruby-insecure-random-token
    @otp = Random.rand(100_000..999_999)
    # A hash key is not followed (only variables and attributes are).
    # todoruleid: ruby-insecure-random-token
    code = { verification_code: Random.new.rand(1_000_000) }
    # ruleid: ruby-insecure-random-token
    api_key = CHARS.shuffle.first(40).join
    user.update!(token: token, code: code)
  end

  def secure
    # ok: ruby-insecure-random-token
    token = SecureRandom.urlsafe_base64(32)
    # ok: ruby-insecure-random-token
    otp = SecureRandom.random_number(1_000_000)
    # ok: ruby-insecure-random-token
    pin_code = Array.new(6) { CHARS.sample(random: SecureRandom) }.join
    [token, otp, pin_code]
  end

  def not_a_secret
    # ok: ruby-insecure-random-token
    delay = rand(5)
    # ok: ruby-insecure-random-token
    color = %w[red green blue].sample
    # ok: ruby-insecure-random-token
    token_count = Token.count
    [delay, color, token_count]
  end
end
