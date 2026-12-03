# Annotated test file for ruby-rails-open-redirect. Deliberately vulnerable: do not run.

class SessionsController < ApplicationController
  def create_direct
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:return_to]
  end

  def with_notice
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:next], notice: "Signed in"
  end

  def referer
    # ruleid: ruby-rails-open-redirect
    redirect_to request.referer
  end

  def through_variable
    target = cookies[:after_login]
    # ruleid: ruby-rails-open-redirect
    redirect_to(target, status: :see_other)
  end

  def interpolated_host
    # ruleid: ruby-rails-open-redirect
    redirect_to "https://#{params[:host]}/welcome"
  end

  def omniauth_origin
    # ruleid: ruby-rails-open-redirect
    redirect_to request.env["omniauth.origin"] || root_path
  end

  def allow_other_host_explicit
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:url], allow_other_host: true
  end

  def refused_other_host
    # ok: ruby-rails-open-redirect
    redirect_to params[:return_to], allow_other_host: false
  end

  def route_helper
    # ok: ruby-rails-open-redirect
    redirect_to user_path(params[:id])
  end

  def record
    # ok: ruby-rails-open-redirect
    redirect_to Post.find(params[:id])
  end

  def path_only
    # ok: ruby-rails-open-redirect
    redirect_to URI.parse(params[:return_to]).path
  end

  def hash_options
    # ok: ruby-rails-open-redirect
    redirect_to action: :show, id: params[:id]
  end

  def allowlisted
    tab = params[:tab].presence_in(%w[/inbox /archive]) || "/inbox"
    # ok: ruby-rails-open-redirect
    redirect_to tab
  end

  def constant
    # ok: ruby-rails-open-redirect
    redirect_to "/dashboard"
  end

  def local_path_prefix
    # ok: ruby-rails-open-redirect
    redirect_to "/c/#{params[:path]}"
  end

  def record_attribute
    permalink = Permalink.lookup(params[:url])
    # ok: ruby-rails-open-redirect
    redirect_to permalink.target_url
  end

  def validated_by_helper
    # ok: ruby-rails-open-redirect
    redirect_to validate_back_url(params[:back_url])
  end

  def protocol_relative
    # ruleid: ruby-rails-open-redirect
    redirect_to "//#{params[:host]}/x"
  end

  def fixed_host
    # ok: ruby-rails-open-redirect
    redirect_to "https://accounts.example.com/login?return=#{params[:return_to]}"
  end

  def query_string_on_fixed_url
    # ok: ruby-rails-open-redirect
    redirect_to "#{new_branch_path}?#{request.query_string}"
  end

  def request_path_rewritten
    target = request.fullpath.sub(%r{\A/o/[^/]+}, "")
    # Values returned by methods are not followed (this rule assumes method results
    # are safe to avoid reporting record lookups): "//evil.example" survives sub.
    # todoruleid: ruby-rails-open-redirect
    redirect_to target
  end

  def query_appended(topic)
    url = topic.relative_url
    url += "?#{request.query_string}" if request.query_string.present?
    # ok: ruby-rails-open-redirect
    redirect_to url, status: :moved_permanently
  end

  def validated_by_predicate
    return render(plain: "invalid") if ClientApp.invalid_redirect?(params[:auth_redirect])
    # ok: ruby-rails-open-redirect
    redirect_to("#{params[:auth_redirect]}?otp=true", allow_other_host: true)
  end

  def canonical_domain
    main_app_domain = Settings::General.app_domain
    # ok: ruby-rails-open-redirect
    redirect_to "#{request.protocol}#{main_app_domain}#{request.fullpath}", allow_other_host: true
  end

  def protocol_and_fixed_host
    # ok: ruby-rails-open-redirect
    redirect_to "#{request.protocol}www.example.com#{request.fullpath}", allow_other_host: true
  end

  def protocol_and_request_host
    # ruleid: ruby-rails-open-redirect
    redirect_to "#{request.protocol}#{params[:host]}#{request.fullpath}", allow_other_host: true
  end

  def config_url
    # ok: ruby-rails-open-redirect
    redirect_to Rails.configuration.sso_logout_url
  end
end

# Sinatra
get "/go" do
  # ruleid: ruby-rails-open-redirect
  redirect params[:to]
end

get "/home" do
  # ok: ruby-rails-open-redirect
  redirect to("/")
end

# Adversarial cases (evasions and their safe twins).
class Round5RedirectProbeController < ApplicationController
  def a
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:return_to]
  end

  def b
    # ruleid: ruby-rails-open-redirect
    redirect_to(params[:next] || root_path)
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:url], allow_other_host: true
  end

  def c
    target = params[:continue].presence || dashboard_path
    # ruleid: ruby-rails-open-redirect
    redirect_to target, notice: "Signed in"
  end

  def d
    # ruleid: ruby-rails-open-redirect
    redirect_to "https://#{params[:host]}/welcome"
  end

  def path_only_ok
    # ok: ruby-rails-open-redirect
    redirect_to URI.parse(params[:return_to]).path
  end

  def url_from_ok
    # ok: ruby-rails-open-redirect
    redirect_to url_from(params[:return_to]) || root_path
  end

  def helper_ok
    # ok: ruby-rails-open-redirect
    redirect_to user_path(params[:id])
    # ok: ruby-rails-open-redirect
    redirect_to search_path(q: params[:q])
    # ok: ruby-rails-open-redirect
    redirect_to action: :show, id: params[:id]
    # ok: ruby-rails-open-redirect
    redirect_to "/users/#{params[:id]}"
    # ok: ruby-rails-open-redirect
    redirect_to "#{root_url}?next=#{params[:tab]}"
    # ok: ruby-rails-open-redirect
    redirect_to dashboard_url + "?tab=" + params[:tab]
    # ok: ruby-rails-open-redirect
    redirect_to "#{dashboard_url}#section-#{params[:s]}"
  end

  def host_ok
    uri = URI.parse(params[:return_to])
    if uri.host == request.host
      # ok: ruby-rails-open-redirect
      redirect_to params[:return_to]
    else
      redirect_to root_path
    end
  end

  def host_ok2
    target = params[:return_to]
    target = root_path unless target.start_with?("/") && !target.start_with?("//")
    # ok: ruby-rails-open-redirect
    redirect_to target
  end

  def back_ok
    # ok: ruby-rails-open-redirect
    redirect_back fallback_location: root_path
    # ok: ruby-rails-open-redirect
    redirect_to session[:return_to] || root_path
  end

  def record_ok
    link = Link.find_by!(slug: params[:slug])
    # ok: ruby-rails-open-redirect
    redirect_to link.target_url, allow_other_host: true
  end
end

class Round5RedirectMoreController < ApplicationController
  # Calls that hand the same text back keep the request value.
  def same_text
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:continue].presence || dashboard_path
    # ruleid: ruby-rails-open-redirect
    redirect_to params.fetch(:next, "/")
    # ruleid: ruby-rails-open-redirect
    redirect_to params[:next].to_s.strip
    # ruleid: ruby-rails-open-redirect
    redirect_to params.require(:next)
  end

  def not_same_text
    # ok: ruby-rails-open-redirect
    redirect_to params[:next].to_i.to_s
    # ok: ruby-rails-open-redirect
    redirect_to normalize_target(params[:next])
  end

  # Only one of the two checks: "//host" still passes.
  def half_check
    target = params[:return_to]
    target = root_path unless target.start_with?("/")
    # ruleid: ruby-rails-open-redirect
    redirect_to target
  end
end

class Round5DeepLinkController < ApplicationController
  # A configured scheme and a literal host: the request only fills the query.
  def callback
    # ok: ruby-rails-open-redirect
    redirect_to "#{mobile_deep_link_base}://auth/done?#{params.to_query}", allow_other_host: true
  end

  # The host itself comes from the request.
  def callback_host
    # ruleid: ruby-rails-open-redirect
    redirect_to "#{mobile_deep_link_base}://#{params[:host]}/done", allow_other_host: true
  end
end
