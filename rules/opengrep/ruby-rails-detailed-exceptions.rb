# Annotated test file for ruby-rails-detailed-exceptions. Deliberately vulnerable: do not run.
# This file stands for config/environments/production.rb.
require "active_support/core_ext/integer/time"

Rails.application.configure do
  config.enable_reloading = false
  config.eager_load = true
  # ruleid: ruby-rails-detailed-exceptions
  config.consider_all_requests_local = true
  config.action_controller.perform_caching = true
end

# A production file that lists the setting before eager loading.
Rails.application.configure do
  # ruleid: ruby-rails-detailed-exceptions
  config.consider_all_requests_local = true
  config.eager_load = true
end

# Safe production setting.
Rails.application.configure do
  config.eager_load = true
  # ok: ruby-rails-detailed-exceptions
  config.consider_all_requests_local = false
end

# config/environments/development.rb: no eager loading, the debug page is expected.
Rails.application.configure do
  config.eager_load = false
  # ok: ruby-rails-detailed-exceptions
  config.consider_all_requests_local = true
end

class Admin::BaseController < ApplicationController
  # ruleid: ruby-rails-detailed-exceptions
  def show_detailed_exceptions?
    true
  end
end

class SupportController < ApplicationController
  # ok: ruby-rails-detailed-exceptions
  def show_detailed_exceptions?
    current_user&.admin?
  end
end
