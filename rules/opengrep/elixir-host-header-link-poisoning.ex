# Annotated test file for elixir-host-header-link-poisoning. Deliberately vulnerable: do not run.
defmodule MyAppWeb.PasswordController do
  use MyAppWeb, :controller
  import Swoosh.Email

  def create(conn, %{"email" => email}) do
    token = Accounts.reset_token(email)
    link = "#{conn.scheme}://#{conn.host}/reset/#{token}"
    # ruleid: elixir-host-header-link-poisoning
    email_struct = new() |> to(email) |> subject("Reset") |> html_body("<a href=\"#{link}\">Reset</a>")
    Mailer.deliver(email_struct)
    confirm_url = request_url(conn) <> "/confirm/" <> token
    # ruleid: elixir-host-header-link-poisoning
    UserNotifier.deliver_confirmation_instructions(email, confirm_url)
    [host | _] = get_req_header(conn, "x-forwarded-host")
    # ruleid: elixir-host-header-link-poisoning
    Accounts.deliver_user_reset_password_instructions(email, "https://#{host}/reset/#{token}")
    # ok: elixir-host-header-link-poisoning
    Accounts.deliver_user_reset_password_instructions(email, url(~p"/users/reset_password/#{token}"))
    # ok: elixir-host-header-link-poisoning
    new() |> to(email) |> text_body("Hello #{email}")
    # ok: elixir-host-header-link-poisoning
    Logger.info("reset from #{conn.host}")
    # ok: elixir-host-header-link-poisoning
    redirect(conn, external: "https://#{conn.host}/done")
  end
end
