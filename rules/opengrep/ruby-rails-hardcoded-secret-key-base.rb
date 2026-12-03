# Annotated test file for ruby-rails-hardcoded-secret-key-base. Deliberately vulnerable: do not run.

# config/initializers/secret_token.rb of an old application.
# ruleid: ruby-rails-hardcoded-secret-key-base
Shop::Application.config.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6"

# Rails 3 name of the same secret.
# ruleid: ruby-rails-hardcoded-secret-key-base
Shop::Application.config.secret_token = 'c0ffee1234567890c0ffee1234567890c0ffee1234567890'

# ruleid: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1"

# ruleid: ruby-rails-hardcoded-secret-key-base
Rails.application.secrets.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1"

Rails.application.configure do
  config.eager_load = true
  # ruleid: ruby-rails-hardcoded-secret-key-base
  config.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6"
end

module Shop
  class Application < Rails::Application
    # ruleid: ruby-rails-hardcoded-secret-key-base
    config.secret_key_base = '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928'
  end
end

# Read from the environment or from encrypted credentials.
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = ENV.fetch("SECRET_KEY_BASE")
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = ENV["SECRET_KEY_BASE"]
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = Rails.application.credentials.secret_key_base
# ok: ruby-rails-hardcoded-secret-key-base
Shop::Application.config.secret_key_base = File.read("/run/secrets/secret_key_base").strip
# ok: ruby-rails-hardcoded-secret-key-base
Shop::Application.config.secret_key_base = SecureRandom.hex(64)

# A fallback next to the environment variable is not a pure literal (other tools
# and a review decide whether the fallback can reach production).
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = ENV["SECRET_KEY_BASE"] || "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1"

# Placeholders that the installer replaces, and short demo values.
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = "CHANGE_ME_please_replace_this_value_before_deploying"
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = "your-secret-key-base-goes-here-0000000000"
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = "short"

# Only for the development and test environments.
if Rails.env.development? || Rails.env.test?
  # ok: ruby-rails-hardcoded-secret-key-base
  Rails.application.config.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1"
end

unless Rails.env.production?
  # ok: ruby-rails-hardcoded-secret-key-base
  Rails.application.config.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1"
end

# Another object's attribute with the same name, and an interpolated value.
# ok: ruby-rails-hardcoded-secret-key-base
settings.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3b5c7d9e1"
# ok: ruby-rails-hardcoded-secret-key-base
Rails.application.config.secret_key_base = "#{ENV['KEY_PREFIX']}5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3"

# A comment that mentions config.secret_key_base = "5b1c7a0e9d2f4c6b8a1e3d5f7092b4c6d8e0f1a3" is not code.
