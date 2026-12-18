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
class ExtraXssProbeController < ApplicationController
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
module ExtraNavigationHelper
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

class ExtraValidatedController < ApplicationController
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

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class RailsXssFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-rails-xss
    raw(@loaded)
  end

  def record_set_by_filter
    # ok: ruby-rails-xss
    raw(@record.name)
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-rails-xss
    raw(v)
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-rails-xss
    raw(v)
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-rails-xss
    raw(v)
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-rails-xss
    raw(v)
  end

  def sink_in_service_object
    RailsXssFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    RailsXssFlowService.run(params[:value])
  end

  def number_given_to_class_method
    RailsXssFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-rails-xss
    raw(v)
  end

  def requested_value
    params[:value]
  end

  def same_value(value)
    value
  end

  def fixed_value(_value)
    "fixed"
  end

  def numeric_value(value)
    value.to_i
  end
end

class RailsXssFlowService
  def self.run(v)
    # ruleid: ruby-rails-xss
    raw(v)
  end

  def self.run_checked(v)
    # ok: ruby-rails-xss
    raw(v)
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-rails-xss
    raw(@value)
  end
end

# Helpers that escape what they are given, and arguments that only look like the request.
module XssEscapedFlowHelper
  def setting_value(setting)
    params[:settings] ? params[:settings][setting] : nil
  end

  def setting_text_field(setting, options = {})
    # ok: ruby-rails-xss
    text_field_tag("settings[#{setting}]", setting_value(setting), options).html_safe
  end

  def setting_raw(setting)
    # ruleid: ruby-rails-xss
    "<b>#{setting_value(setting)}</b>".html_safe
  end

  def link_to_clear(params = { set_filter: 1, sort: '' })
    # ok: ruby-rails-xss
    link_to('clear', params, class: 'icon')
  end
end

# Sinatra and Sidekiq::Web extensions render ERB without escaping it: an instance
# variable a route sets from the request reaches the page as is.
module LocksWebExtension
  def self.registered(app)
    app.get "/locks" do
      # ruleid: ruby-rails-xss
      @filter = params[:filter] || "*"
      # ok: ruby-rails-xss
      @count = (params[:count] || 100).to_i
      # ok: ruby-rails-xss
      @prev = h(params[:prev_cursor])
      erb(:locks)
    end

    app.get "/locks/:digest" do
      # ok: ruby-rails-xss
      @digest = route_params[:digest]
      json(@digest)
    end
  end
end

class CronWebApp < Sinatra::Base
  get "/namespaces/:name" do
    # ruleid: ruby-rails-xss
    @current_namespace = route_params[:name]
    erb :cron
  end

  get "/search" do
    # ok: ruby-rails-xss
    @term = Rack::Utils.escape_html(params[:q])
    erb :search
  end
end

class SearchReflex < ApplicationReflex
  def filter
    # ruleid: ruby-rails-xss
    morph "#results", "<p>#{element.dataset[:query]}</p>".html_safe
    # ok: ruby-rails-xss
    morph "#results", "<p>#{h(element.value)}</p>".html_safe
  end
end

class QueuesWebApp < Sinatra::Base
  get "/queues/:name" do
    # ruleid: ruby-rails-xss
    @name = route_params[:name]
    # ok: ruby-rails-xss
    @queue = Sidekiq::Queue.new(@name)
    # ok: ruby-rails-xss
    @messages = @messages.map { |msg| Sidekiq::Job.new(msg, @name) }
    q = params[:q]
    # ruleid: ruby-rails-xss
    @title = "Results for #{q}"
    erb(:queue)
  end
end
