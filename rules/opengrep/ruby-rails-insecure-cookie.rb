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

# Adversarial cases (evasions and their safe twins).
class Round5ConfigProbeController < ApplicationController
  skip_before_action :verify_authenticity_token
  http_basic_authenticate_with name: "admin", password: "s3cret-pass"

  def ldap
    f = Net::LDAP::Filter.construct("(uid=#{params[:user]})")
    r = ldap_conn.search(base: "dc=example,dc=com", filter: "(&(objectClass=person)(cn=#{params[:name]}))")
    f2 = Net::LDAP::Filter.eq("uid", params[:user])
    f3 = Net::LDAP::Filter.construct("(uid=#{Net::LDAP::Filter.escape(params[:user])})")
    render json: [f, r, f2, f3]
  end

  def xpath
    doc = Nokogiri::XML(File.read("users.xml"))
    n = doc.xpath("//user[name='#{params[:name]}']")
    n2 = doc.at_xpath("//user[@id=" + params[:id] + "]")
    n3 = doc.xpath("//user[name=$name]", nil, name: params[:name])
    n4 = doc.xpath("//user[@id=#{params[:id].to_i}]")
    render json: [n, n2, n3, n4]
  end

  def cookies_cfg
    # ruleid: ruby-rails-insecure-cookie
    cookies[:session_token] = { value: token, httponly: false }
    # ok: ruby-rails-insecure-cookie
    cookies[:session_token] = { value: token, httponly: true, secure: true }
    # ok: ruby-rails-insecure-cookie
    cookies[:theme] = "dark"
  end
end
