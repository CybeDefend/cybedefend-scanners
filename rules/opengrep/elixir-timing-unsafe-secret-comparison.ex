# Annotated test file for elixir-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
defmodule MyAppWeb.WebhookController do
  use MyAppWeb, :controller
  import Ecto.Query

  def github(conn, _params) do
    [signature] = get_req_header(conn, "x-hub-signature-256")
    expected = "sha256=" <> Base.encode16(:crypto.mac(:hmac, :sha256, secret(), conn.assigns.raw_body), case: :lower)
    # ruleid: elixir-timing-unsafe-secret-comparison
    if signature == expected do
      send_resp(conn, 204, "")
    end
  end

  def inline(secret, body, provided) do
    # ruleid: elixir-timing-unsafe-secret-comparison
    :crypto.mac(:hmac, :sha256, secret, body) != provided
  end

  def reset(user, token) do
    # ruleid: elixir-timing-unsafe-secret-comparison
    user.reset_token === token
  end

  def api_key(conn) do
    # ruleid: elixir-timing-unsafe-secret-comparison
    conn.params["api_key"] == Application.get_env(:my_app, :api_key)
  end

  # --- safe shapes ---

  def safe(signature, expected) do
    # ok: elixir-timing-unsafe-secret-comparison
    Plug.Crypto.secure_compare(signature, expected)
  end

  def presence(token, signature, token_type) do
    # ok: elixir-timing-unsafe-secret-comparison
    if token == nil, do: false
    # ok: elixir-timing-unsafe-secret-comparison
    if signature == "", do: false
    # ok: elixir-timing-unsafe-secret-comparison
    token_type == :bearer
  end

  def lookup(token) do
    # ok: elixir-timing-unsafe-secret-comparison
    Repo.one(from t in UserToken, where: t.reset_token == ^token)
  end

  def checksum(digest, expected_digest) do
    # ok: elixir-timing-unsafe-secret-comparison
    digest == expected_digest
  end

  def changed(old_token, access_token) do
    # ok: elixir-timing-unsafe-secret-comparison
    access_token != old_token
  end
end
