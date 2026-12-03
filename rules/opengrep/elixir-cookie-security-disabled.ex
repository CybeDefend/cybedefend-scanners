# Annotated test file for elixir-cookie-security-disabled. Deliberately vulnerable: do not run.
defmodule MyAppWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :my_app

  # ruleid: elixir-cookie-security-disabled
  @session_options [store: :cookie, key: "_my_app_key", signing_salt: "abc", http_only: false]

  # ok: elixir-cookie-security-disabled
  @other_options [store: :cookie, key: "_my_app_key", signing_salt: "abc", same_site: "Lax"]

  # ruleid: elixir-cookie-security-disabled
  plug Plug.Session, store: :cookie, key: "_legacy", signing_salt: "xyz", secure: false

  # ok: elixir-cookie-security-disabled
  plug Plug.Session, store: :cookie, key: "_safe", signing_salt: "xyz", secure: true
end

defmodule MyAppWeb.PrefsController do
  use MyAppWeb, :controller

  def remember(conn, %{"token" => token}) do
    # ruleid: elixir-cookie-security-disabled
    conn = put_resp_cookie(conn, "remember_token", token, http_only: false, max_age: 86_400)
    send_resp(conn, 204, "")
  end

  def theme(conn, %{"theme" => theme}) do
    conn
    # ok: elixir-cookie-security-disabled
    |> put_resp_cookie("theme", theme, max_age: 86_400, secure: true)
    |> send_resp(204, "")
  end
end

# Adversarial cases (evasions and their safe twins).
defmodule Round5CookieSecurityDisabledWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :probe

  # ruleid: elixir-cookie-security-disabled
  plug Plug.Session, store: :cookie, key: "_probe_key", signing_salt: "abc", http_only: false
end
