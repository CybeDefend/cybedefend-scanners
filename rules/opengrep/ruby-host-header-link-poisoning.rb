# Annotated test file for ruby-host-header-link-poisoning. Deliberately vulnerable: do not run.
class PasswordResetsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    token = user.generate_reset_token!
    reset_url = "#{request.base_url}/password_resets/#{token}/edit"
    # ruleid: ruby-host-header-link-poisoning
    UserMailer.with(user: user, url: reset_url).password_reset.deliver_later
    link = "https://#{request.host_with_port}/confirm?token=#{token}"
    # ruleid: ruby-host-header-link-poisoning
    UserMailer.confirmation(user, link).deliver_now
    host = request.headers["X-Forwarded-Host"]
    # ruleid: ruby-host-header-link-poisoning
    send_invitation_email(user, "https://#{host}/join/#{token}")
    # ok: ruby-host-header-link-poisoning
    UserMailer.with(user: user, url: "#{ENV.fetch('APP_URL')}/password_resets/#{token}/edit").password_reset.deliver_later
    # ok: ruby-host-header-link-poisoning
    UserMailer.with(user: user).password_reset.deliver_later
    # ok: ruby-host-header-link-poisoning
    Rails.logger.info("reset from #{request.host}")
    # ok: ruby-host-header-link-poisoning
    redirect_to "#{request.base_url}/done"
  end
end

class UserMailer < ApplicationMailer
  def magic_link(user, request)
    # ruleid: ruby-host-header-link-poisoning
    mail(to: user.email, subject: "Sign in", body: "Sign in: #{request.url}/login?token=#{user.login_token}")
  end
end
