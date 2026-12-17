# Annotated test file for ruby-regex-injection. Deliberately vulnerable: do not run.

class SearchController < ApplicationController
  def regexp_new
    # ruleid: ruby-regex-injection
    pattern = Regexp.new(params[:pattern])
    Post.all.select { |p| p.title =~ pattern }
  end

  def regexp_new_with_options
    # ruleid: ruby-regex-injection
    Regexp.new("^#{params[:prefix]}", Regexp::IGNORECASE)
  end

  def interpolated_literal
    # ruleid: ruby-regex-injection
    Post.all.select { |p| p.body =~ /#{params[:q]}/i }
  end

  def through_variable
    term = request.query_parameters["term"]
    # ruleid: ruby-regex-injection
    Regexp.compile(term + "$")
  end

  def escaped
    # ok: ruby-regex-injection
    Regexp.new(Regexp.escape(params[:q]), Regexp::IGNORECASE)
  end

  def escaped_literal
    # ok: ruby-regex-injection
    /\A#{Regexp.escape(params[:prefix])}/
  end

  def union_of_strings
    # ok: ruby-regex-injection
    Regexp.union(params[:words])
  end

  def case_when_literal_regex
    case params[:state]
    # ok: ruby-regex-injection
    when /top-/
      Article.top
    when "chronological"
      Article.latest
    end
  end

  def literal_regex_match
    # ok: ruby-regex-injection
    params[:q].to_s.gsub(/[^a-z]/, "")
  end

  def constant
    # ok: ruby-regex-injection
    Regexp.new("\\A[a-z0-9_]+\\z")
  end

  def plain_substring
    # ok: ruby-regex-injection
    Post.all.select { |p| p.title.include?(params[:q]) }
  end

  def matched_against_constant_regex
    # ok: ruby-regex-injection
    params[:email] =~ /\A[^@\s]+@[^@\s]+\z/
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraRenderProbeController < ApplicationController
  PAGES = %w[about terms].freeze

  def a
    render params[:template]
  end

  def b
    render template: "pages/#{params[:page]}"
    render file: params[:path]
    render partial: params[:widget]
    render action: params[:view], layout: params[:layout]
  end

  def ok
    render template: "pages/#{PAGES.include?(params[:page]) ? params[:page] : 'about'}"
    render json: params[:x]
    render plain: params[:x]
    render :show, status: params[:status].to_i
    render partial: "widget", locals: { name: params[:name] }
  end

  def ok2
    page = params[:page]
    return head(:not_found) unless PAGES.include?(page)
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
    # ruleid: ruby-regex-injection
    hits = Item.all.select { |i| i.name =~ /#{params[:q]}/ }
    # ruleid: ruby-regex-injection
    re = Regexp.new(params[:pattern])
    # ruleid: ruby-regex-injection
    ok = "abc".match?(Regexp.compile(params[:p], Regexp::IGNORECASE))
    # ok: ruby-regex-injection
    re2 = Regexp.new(Regexp.escape(params[:pattern]))
    # ok: ruby-regex-injection
    re3 = /#{Regexp.quote(params[:q])}/i
    # ok: ruby-regex-injection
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

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class RegexInjectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-regex-injection
    Regexp.new(@loaded)
  end

  def record_set_by_filter
    # ok: ruby-regex-injection
    Regexp.new(@record.name)
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-regex-injection
    Regexp.new(v)
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-regex-injection
    Regexp.new(v)
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-regex-injection
    Regexp.new(v)
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-regex-injection
    Regexp.new(v)
  end

  def sink_in_service_object
    RegexInjectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    RegexInjectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    RegexInjectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-regex-injection
    Regexp.new(v)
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

class RegexInjectionFlowService
  def self.run(v)
    # ruleid: ruby-regex-injection
    Regexp.new(v)
  end

  def self.run_checked(v)
    # ok: ruby-regex-injection
    Regexp.new(v)
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-regex-injection
    Regexp.new(@value)
  end
end

# A validator whose result is kept does not stop the request: the value
# still reaches the pattern compiled inside it.
class RegexSettingsController < ApplicationController
  def update
    settings = params[:settings]
    errors = validate_patterns(settings)
    render json: errors
  end

  def create
    name = params[:name]
    ensure_known_name!(name)
    # ok: ruby-regex-injection
    Regexp.new(name)
  end

  private

  def validate_patterns(settings)
    # ruleid: ruby-regex-injection
    Regexp.new(settings[:excluded])
  end
end
