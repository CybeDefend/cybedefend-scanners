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
