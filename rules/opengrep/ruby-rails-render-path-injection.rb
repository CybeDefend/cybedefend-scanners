# Annotated test file for ruby-rails-render-path-injection. Deliberately vulnerable: do not run.

class PagesController < ApplicationController
  PAGES = { "about" => "pages/about", "terms" => "pages/terms" }.freeze

  def show_direct
    # ruleid: ruby-rails-render-path-injection
    render params[:page]
  end

  def template_option
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{params[:name]}"
  end

  def file_option
    # ruleid: ruby-rails-render-path-injection
    render file: Rails.root.join("public", params[:file]), layout: false
  end

  def partial_option
    section = request.query_parameters["section"]
    # ruleid: ruby-rails-render-path-injection
    render partial: section, locals: { user: current_user }
  end

  def action_option
    # ruleid: ruby-rails-render-path-injection
    render action: params[:step]
  end

  def render_to_string_path
    # ruleid: ruby-rails-render-path-injection
    html = render_to_string("emails/#{params[:kind]}")
    render html: html
  end

  def lookup_table
    # ok: ruby-rails-render-path-injection
    render PAGES.fetch(params[:page], "pages/about")
  end

  def allowlisted
    name = %w[about terms].include?(params[:page]) ? params[:page] : "about"
    # ok: ruby-rails-render-path-injection
    render "pages/#{name}"
  end

  def locals_only
    # ok: ruby-rails-render-path-injection
    render :show, locals: { title: params[:title] }
  end

  def json_body
    # ok: ruby-rails-render-path-injection
    render json: { query: params[:q] }
  end

  def plain_body
    # ok: ruby-rails-render-path-injection
    render plain: params[:message]
  end

  def status_from_request
    # ok: ruby-rails-render-path-injection
    render :index, status: params[:status].to_i
  end

  def options_hash
    options = { status: params[:status].to_i }
    # ok: ruby-rails-render-path-injection
    render(options.merge(json: { ok: true }))
  end

  def view_component
    # ok: ruby-rails-render-path-injection
    render BadgeComponent.new(text: params[:label], variant: :info)
  end

  def record_partial
    # ok: ruby-rails-render-path-injection
    render partial: "comments/comment", collection: Post.find(params[:id]).comments
  end
end

# Sinatra
get "/docs/:page" do
  # ruleid: ruby-rails-render-path-injection
  erb params[:page].to_sym
end

get "/" do
  # ok: ruby-rails-render-path-injection
  erb :index, locals: { q: params[:q] }
end

# Adversarial cases (evasions and their safe twins).
class ExtraRenderProbeController < ApplicationController
  PAGES = %w[about terms].freeze

  def a
    # ruleid: ruby-rails-render-path-injection
    render params[:template]
  end

  def b
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{params[:page]}"
    # ruleid: ruby-rails-render-path-injection
    render file: params[:path]
    # ruleid: ruby-rails-render-path-injection
    render partial: params[:widget]
    # ruleid: ruby-rails-render-path-injection
    render action: params[:view], layout: params[:layout]
  end

  def ok
    # ok: ruby-rails-render-path-injection
    render template: "pages/#{PAGES.include?(params[:page]) ? params[:page] : 'about'}"
    # ok: ruby-rails-render-path-injection
    render json: params[:x]
    # ok: ruby-rails-render-path-injection
    render plain: params[:x]
    # ok: ruby-rails-render-path-injection
    render :show, status: params[:status].to_i
    # ok: ruby-rails-render-path-injection
    render partial: "widget", locals: { name: params[:name] }
  end

  def ok2
    page = params[:page]
    return head(:not_found) unless PAGES.include?(page)
    # ok: ruby-rails-render-path-injection
    render "pages/#{page}"
  end

  def tpl
    render inline: params[:tpl]
    out = ERB.new(params[:tpl]).result(binding)
    out2 = ERB.new("Hello #{params[:name]}").result
    # Liquid is a sandboxed template language: no Ruby runs from the template.
    out3 = Liquid::Template.parse(params[:tpl]).render
    render plain: out + out2 + out3
  end

  def tpl_ok
    out = ERB.new(File.read(Rails.root.join("tpl/mail.erb"))).result_with_hash(name: params[:name])
    render inline: "<%= name %>", locals: { name: params[:name] }
    render plain: out
  end

  def rx
    hits = Item.all.select { |i| i.name =~ /#{params[:q]}/ }
    re = Regexp.new(params[:pattern])
    ok = "abc".match?(Regexp.compile(params[:p], Regexp::IGNORECASE))
    re2 = Regexp.new(Regexp.escape(params[:pattern]))
    re3 = /#{Regexp.quote(params[:q])}/i
    re4 = Regexp.union(params[:words])
    render json: [hits, re, ok, re2, re3, re4]
  end

  def xml
    doc = Nokogiri::XML(params[:xml]) { |c| c.noent }
    doc2 = Nokogiri::XML.parse(request.body.read, nil, nil, Nokogiri::XML::ParseOptions::NOENT)
    doc3 = Nokogiri::XML(params[:xml])
    doc4 = Nokogiri::XML(params[:xml]) { |c| c.nonet.strict }
    render json: [doc, doc2, doc3, doc4]
  end

  def mass
    user = User.new(params[:user].permit!)
    current_user.update(params.require(:user).permit!)
    Post.create!(params.to_unsafe_h)
    Post.create!(params.require(:post).permit(:title, :body))
    Post.where(params.permit!.slice(:author_id))
    render json: user
  end
end

# A component object is rendered, not a template path chosen by the request.
class ExtraComponentsController < ApplicationController
  def index
    @rows = Row.where(kind: params[:kind])
    # ok: ruby-rails-render-path-injection
    render component("rows/result").with_collection(@rows, order: params[:order]), layout: false
  end

  def show
    # ok: ruby-rails-render-path-injection
    render UserCardComponent.new(name: params[:name])
    # ok: ruby-rails-render-path-injection
    render(Views::Search::Result.new(query: params[:q]), status: :ok)
  end

  def page
    # ruleid: ruby-rails-render-path-injection
    render params[:page].to_s
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class RailsRenderPathInjectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{@loaded}"
  end

  def record_set_by_filter
    # ok: ruby-rails-render-path-injection
    render template: "pages/#{@record.name}"
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{v}"
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{v}"
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-rails-render-path-injection
    render template: "pages/#{v}"
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-rails-render-path-injection
    render template: "pages/#{v}"
  end

  def sink_in_service_object
    RailsRenderPathInjectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    RailsRenderPathInjectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    RailsRenderPathInjectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{v}"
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

class RailsRenderPathInjectionFlowService
  def self.run(v)
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{v}"
  end

  def self.run_checked(v)
    # ok: ruby-rails-render-path-injection
    render template: "pages/#{v}"
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{@value}"
  end
end
