# Annotated test file for ruby-rails-force-ssl-disabled. Deliberately vulnerable: do not run.
# This file stands for config/environments/production.rb.
Rails.application.configure do
  config.eager_load = true
  # ruleid: ruby-rails-force-ssl-disabled
  config.force_ssl = false
end

Rails.application.configure do
  # ruleid: ruby-rails-force-ssl-disabled
  config.force_ssl = false
  config.eager_load = true
end

Rails.application.configure do
  config.eager_load = true
  # ok: ruby-rails-force-ssl-disabled
  config.force_ssl = true
end

# config/environments/development.rb
Rails.application.configure do
  config.eager_load = false
  # ok: ruby-rails-force-ssl-disabled
  config.force_ssl = false
end
