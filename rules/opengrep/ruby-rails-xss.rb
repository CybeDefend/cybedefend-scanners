# Annotated test file for ruby-rails-xss. Deliberately vulnerable: do not run.

module SearchHelper
  def highlighted_query
    # ruleid: ruby-rails-xss
    "<mark>#{params[:q]}</mark>".html_safe
  end

  def raw_comment
    # ruleid: ruby-rails-xss
    raw(params[:comment])
  end

  def through_variable
    title = request.query_parameters["title"]
    html = "<h1>" + title + "</h1>"
    # ruleid: ruby-rails-xss
    html.html_safe
  end

  def safe_concat
    buffer = ActiveSupport::SafeBuffer.new("<p>")
    # ruleid: ruby-rails-xss
    buffer.safe_concat(params[:fragment])
  end

  def safe_buffer_new
    # ruleid: ruby-rails-xss
    ActiveSupport::SafeBuffer.new(cookies[:banner])
  end

  def link_to_request_url
    # ruleid: ruby-rails-xss
    link_to "Website", params[:website]
  end

  def link_to_with_options
    # ruleid: ruby-rails-xss
    link_to("Back", request.referer, class: "btn")
  end

  def escaped_first
    # ok: ruby-rails-xss
    "<mark>#{h(params[:q])}</mark>".html_safe
  end

  def erb_util
    # ok: ruby-rails-xss
    "<b>#{ERB::Util.html_escape(params[:name])}</b>".html_safe
  end

  def sanitized
    # ok: ruby-rails-xss
    raw(sanitize(params[:comment], tags: %w[b i]))
  end

  def content_tag_escapes
    # ok: ruby-rails-xss
    content_tag(:mark, params[:q])
  end

  def constant_markup
    # ok: ruby-rails-xss
    "<br>".html_safe
  end

  def numeric
    # ok: ruby-rails-xss
    "<span>#{params[:page].to_i}</span>".html_safe
  end

  def link_to_route_helper
    # ok: ruby-rails-xss
    link_to "Profile", user_path(params[:id])
  end

  def link_to_record
    # ok: ruby-rails-xss
    link_to "Owner", User.find(params[:id])
  end

  def link_text_from_request
    # ok: ruby-rails-xss
    link_to params[:label], root_path
  end

  def link_to_url_options
    # ok: ruby-rails-xss
    link_to "Next", request.query_parameters.merge(page: 2)
  end

  def link_to_hash
    # ok: ruby-rails-xss
    link_to "Sort", { params: request.query_parameters.merge(sort: "name") }, class: "sort"
  end

  def json_in_script
    # ok: ruby-rails-xss
    "<script>var q = #{json_escape(params[:q].to_json)};</script>".html_safe
  end
end

class SearchController < ApplicationController
  def show
    # ruleid: ruby-rails-xss
    render text: "Results for #{params[:q]}"
  end

  def plain
    # ok: ruby-rails-xss
    render plain: "Results for #{params[:q]}"
  end
end

# Adversarial cases (evasions and their safe twins).
class Round5XssProbeController < ApplicationController
  def a
    # ruleid: ruby-rails-xss
    render html: "<h1>Hello #{params[:name]}</h1>".html_safe
  end

  def b
    # ruleid: ruby-rails-xss
    @banner = raw("<b>" + params[:msg] + "</b>")
    # ruleid: ruby-rails-xss
    @title = params[:title].html_safe
  end

  def c
    name = params[:name].presence || "guest"
    # ruleid: ruby-rails-xss
    render inline: "<p>Hi #{name}</p>".html_safe
  end

  def d
    # ruleid: ruby-rails-xss
    render html: helpers.content_tag(:div, params[:body].html_safe)
  end

  def e
    # ruleid: ruby-rails-xss
    flash[:notice] = "Saved #{params[:name]}".html_safe
  end

  def ok1
    # ok: ruby-rails-xss
    render html: "<h1>Hello #{ERB::Util.html_escape(params[:name])}</h1>".html_safe
    # ok: ruby-rails-xss
    @x = "<b>#{CGI.escapeHTML(params[:msg])}</b>".html_safe
    # ok: ruby-rails-xss
    @y = helpers.sanitize(params[:body]).html_safe
    # ok: ruby-rails-xss
    @z = "<b>#{h(params[:msg])}</b>".html_safe
  end

  def ok2
    # ok: ruby-rails-xss
    render plain: params[:name]
    # ok: ruby-rails-xss
    render json: { name: params[:name] }
    # ok: ruby-rails-xss
    render html: helpers.content_tag(:div, params[:body])
    # ok: ruby-rails-xss
    @n = "<span>#{params[:count].to_i}</span>".html_safe
    # ok: ruby-rails-xss
    @t = t("greeting_html", name: params[:name])
    # ok: ruby-rails-xss
    @s = "<b>static</b>".html_safe
  end
end

# A comparison with the request path stores a boolean or a position in
# the options hash; the other keys of the hash are not request text.
module Round5NavigationHelper
  def tab(options)
    options[:selected] ||= request.fullpath.starts_with?(options[:url])
    # ok: ruby-rails-xss
    link_to(options[:label], options[:url])
  end

  def tab_by_pattern(options)
    options[:selected] ||= request.fullpath =~ options[:match]
    # ok: ruby-rails-xss
    link_to(options[:label], options[:url])
  end

  def back_link
    # ruleid: ruby-rails-xss
    link_to("back", request.referer)
  end
end

class Round5ValidatedController < ApplicationController
  # A value matched against a fully anchored pattern without wildcard is validated.
  def badge
    name = params[:name]
    raise ActionController::BadRequest unless name =~ /\A[\w-]+\z/
    # ok: ruby-rails-xss
    render html: "<b>#{name}</b>".html_safe
  end

  def badge_unanchored
    name = params[:name]
    raise ActionController::BadRequest unless name =~ /[\w-]+/
    # ruleid: ruby-rails-xss
    render html: "<b>#{name}</b>".html_safe
  end
end
