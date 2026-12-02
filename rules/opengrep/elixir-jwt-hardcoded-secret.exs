# Annotated test file for elixir-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
import Config

# ruleid: elixir-jwt-hardcoded-secret
config :my_app, MyApp.Guardian, issuer: "my_app", secret_key: "guardian-hardcoded-secret"

# ok: elixir-jwt-hardcoded-secret
config :my_app, MyApp.Guardian, issuer: "my_app", secret_key: System.fetch_env!("GUARDIAN_SECRET")

# A payment provider key is not a JWT signing key.
# ok: elixir-jwt-hardcoded-secret
config :my_app, MyApp.Billing, enabled: true, secret_key: "pay_test_1111"

# ruleid: elixir-jwt-hardcoded-secret
config :joken, default_signer: "joken-hardcoded-secret"

# ok: elixir-jwt-hardcoded-secret
config :joken, default_signer: System.get_env("JOKEN_SECRET")

defmodule MyApp.Token do
  def signer do
    # ruleid: elixir-jwt-hardcoded-secret
    Joken.Signer.create("HS256", "inline-signing-secret")
  end

  def jwk do
    # ruleid: elixir-jwt-hardcoded-secret
    JOSE.JWK.from_oct("inline-oct-key-material")
  end

  def runtime_signer do
    # ok: elixir-jwt-hardcoded-secret
    Joken.Signer.create("HS256", Application.fetch_env!(:my_app, :jwt_secret))
  end

  def rsa_signer(pem) do
    # ok: elixir-jwt-hardcoded-secret
    Joken.Signer.create("RS256", %{"pem" => pem})
  end
end
