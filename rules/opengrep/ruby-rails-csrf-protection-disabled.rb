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
