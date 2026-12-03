# Annotated test file for ruby-rails-hardcoded-http-basic-auth. Deliberately vulnerable: do not run.

class AdminController < ApplicationController
  # ruleid: ruby-rails-hardcoded-http-basic-auth
  http_basic_authenticate_with name: "admin", password: "s3cret!", except: :index
end

class ReportsController < ApplicationController
  before_action :authenticate

  def authenticate
    authenticate_or_request_with_http_basic("Reports") do |username, password|
      # ruleid: ruby-rails-hardcoded-http-basic-auth
      username == "reports" && password == "hunter2"
    end
  end
end

class MetricsController < ApplicationController
  def authenticate
    authenticate_or_request_with_http_basic do |user, pass|
      # ruleid: ruby-rails-hardcoded-http-basic-auth
      ActiveSupport::SecurityUtils.secure_compare(pass, "metrics-pass")
    end
  end
end

class SecureAdminController < ApplicationController
  # ok: ruby-rails-hardcoded-http-basic-auth
  http_basic_authenticate_with name: ENV.fetch("ADMIN_USER"), password: ENV.fetch("ADMIN_PASSWORD")
end

class SecureReportsController < ApplicationController
  def authenticate
    authenticate_or_request_with_http_basic do |username, password|
      # ok: ruby-rails-hardcoded-http-basic-auth
      ActiveSupport::SecurityUtils.secure_compare(password, Rails.application.credentials.reports_password)
    end
  end

  def empty_check(password)
    # ok: ruby-rails-hardcoded-http-basic-auth
    password == ""
  end
end

# Adversarial cases (evasions and their safe twins).
class Round5ConfigProbeController < ApplicationController
  skip_before_action :verify_authenticity_token
  # ruleid: ruby-rails-hardcoded-http-basic-auth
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
