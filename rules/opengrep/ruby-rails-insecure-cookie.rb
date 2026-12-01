# Annotated test file for ruby-rails-insecure-cookie. Deliberately vulnerable: do not run.

class SessionsController < ApplicationController
  def remember
    # ruleid: ruby-rails-insecure-cookie
    cookies[:auth_token] = { value: current_user.token, httponly: false }
  end

  def remember_permanent
    # ruleid: ruby-rails-insecure-cookie
    cookies.permanent.signed[:remember] = { value: current_user.id, secure: false, httponly: true }
  end

  def rack_response
    # ruleid: ruby-rails-insecure-cookie
    response.set_cookie("session", { value: "x", httponly: false })
  end

  def rocket_syntax
    # ruleid: ruby-rails-insecure-cookie
    cookies[:remember_me] = { :value => "1", :httponly => false }
  end

  def safe_cookie
    # ok: ruby-rails-insecure-cookie
    cookies[:auth_token] = { value: current_user.token, httponly: true, secure: true }
  end

  def default_flags
    # ok: ruby-rails-insecure-cookie
    cookies.encrypted[:prefs] = { value: "dark", expires: 1.year }
  end

  def plain_value
    # ok: ruby-rails-insecure-cookie
    cookies[:locale] = "fr"
  end

  def unrelated_hash
    # ok: ruby-rails-insecure-cookie
    settings[:banner] = { value: "x", secure: false }
  end
end

# ruleid: ruby-rails-insecure-cookie
Rails.application.config.session_store :cookie_store, key: "_app_session", httponly: false

# ok: ruby-rails-insecure-cookie
Rails.application.config.session_store :cookie_store, key: "_app_session", secure: Rails.env.production?
