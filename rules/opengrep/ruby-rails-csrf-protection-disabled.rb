# Annotated test file for ruby-rails-csrf-protection-disabled. Deliberately vulnerable: do not run.

class AccountsController < ApplicationController
  # ruleid: ruby-rails-csrf-protection-disabled
  skip_forgery_protection

  def update; end
end

class TransfersController < ApplicationController
  # ruleid: ruby-rails-csrf-protection-disabled
  skip_before_action :verify_authenticity_token

  def create; end
end

class LegacyController < ApplicationController
  # ruleid: ruby-rails-csrf-protection-disabled
  skip_before_filter :authenticate_user!, :verify_authenticity_token
end

class ProfilesController < ApplicationController
  # ruleid: ruby-rails-csrf-protection-disabled
  skip_forgery_protection raise: false
end

Rails.application.configure do
  # ruleid: ruby-rails-csrf-protection-disabled
  config.action_controller.allow_forgery_protection = false
end

class WebhooksController < ApplicationController
  # ok: ruby-rails-csrf-protection-disabled
  skip_before_action :verify_authenticity_token, only: [:stripe]

  def stripe; end
end

class OauthController < ApplicationController
  # ok: ruby-rails-csrf-protection-disabled
  skip_forgery_protection if: -> { request.format.json? }
end

class StripeWebhooksController < ApplicationController
  # ok: ruby-rails-csrf-protection-disabled
  skip_before_action :verify_authenticity_token
end

module Api
  class UsersController < Api::BaseController
    # ok: ruby-rails-csrf-protection-disabled
    skip_forgery_protection
  end
end

class SecureController < ApplicationController
  # ok: ruby-rails-csrf-protection-disabled
  protect_from_forgery with: :exception
end

class OtherFilterController < ApplicationController
  # ok: ruby-rails-csrf-protection-disabled
  skip_before_action :authenticate_user!
end

Rails.application.configure do
  # ok: ruby-rails-csrf-protection-disabled
  config.action_controller.allow_forgery_protection = true
end

# Adversarial cases (evasions and their safe twins).
class Round5ConfigProbeController < ApplicationController
  # ruleid: ruby-rails-csrf-protection-disabled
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
    cookies[:session_token] = { value: token, httponly: false }
    cookies[:session_token] = { value: token, httponly: true, secure: true }
    cookies[:theme] = "dark"
  end
end
