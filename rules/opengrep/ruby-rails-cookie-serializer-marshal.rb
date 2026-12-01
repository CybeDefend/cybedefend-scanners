# Annotated test file for ruby-rails-cookie-serializer-marshal. Deliberately vulnerable: do not run.

# ruleid: ruby-rails-cookie-serializer-marshal
Rails.application.config.action_dispatch.cookies_serializer = :marshal

Rails.application.configure do
  # ruleid: ruby-rails-cookie-serializer-marshal
  config.action_dispatch.cookies_serializer = :hybrid
end

# ok: ruby-rails-cookie-serializer-marshal
Rails.application.config.action_dispatch.cookies_serializer = :json

# ok: ruby-rails-cookie-serializer-marshal
Rails.application.config.action_dispatch.cookies_serializer = :message_pack

# ok: ruby-rails-cookie-serializer-marshal
Rails.cache.write("x", 1, serializer: :marshal)
