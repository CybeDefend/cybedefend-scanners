# Annotated test file for elixir-phoenix-hardcoded-secret-key-base. Deliberately vulnerable: do not run.
import Config

# ruleid: elixir-phoenix-hardcoded-secret-key-base
config :my_app, MyAppWeb.Endpoint,
  url: [host: "example.com", port: 443],
  secret_key_base: "Zx8m2kq9QvT7pL4wR1sN6yB3cF0dH5jK8gA2eU7iO9rY4tW6zX1vC3bN5mQ8lP0s"

# ok: elixir-phoenix-hardcoded-secret-key-base
config :my_app, MyAppWeb.AdminEndpoint, secret_key_base: System.fetch_env!("SECRET_KEY_BASE")

# ok: elixir-phoenix-hardcoded-secret-key-base
config :my_app, MyAppWeb.ApiEndpoint, secret_key_base: "#{System.get_env("SECRET_KEY_BASE")}"

# ok: elixir-phoenix-hardcoded-secret-key-base
config :my_app, MyAppWeb.Endpoint, live_view: [signing_salt: "abcdefgh12345678"]
