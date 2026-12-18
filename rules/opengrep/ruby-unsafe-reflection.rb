# Annotated test file for ruby-unsafe-reflection. Deliberately vulnerable: do not run.

class ExportsController < ApplicationController
  EXPORTERS = { "csv" => CsvExporter, "pdf" => PdfExporter }.freeze
  SORTABLE = %w[name created_at].freeze

  def constantize_direct
    # ruleid: ruby-unsafe-reflection
    klass = params[:type].constantize
    klass.new(params[:arg])
  end

  def constantize_interpolated
    # ruleid: ruby-unsafe-reflection
    "#{params[:kind]}Exporter".safe_constantize
  end

  def const_get
    name = params[:model]
    # ruleid: ruby-unsafe-reflection
    Object.const_get(name).all
  end

  def send_method
    # ruleid: ruby-unsafe-reflection
    current_user.send(params[:action_name])
  end

  def public_send_with_args
    attr = request.query_parameters["field"]
    # ruleid: ruby-unsafe-reflection
    @record.public_send(attr, params[:value])
  end

  def try_method
    # ruleid: ruby-unsafe-reflection
    @report.try(params[:column])
  end

  def method_object
    # ruleid: ruby-unsafe-reflection
    m = Calculator.new.method(params[:op])
    m.call
  end

  def lookup_table
    # ok: ruby-unsafe-reflection
    EXPORTERS.fetch(params[:type]).new
  end

  def allowlisted_send
    column = SORTABLE.include?(params[:sort]) ? params[:sort] : "name"
    # ok: ruby-unsafe-reflection
    @record.public_send(column)
  end

  def presence_in
    column = params[:sort].presence_in(SORTABLE) || "name"
    # ok: ruby-unsafe-reflection
    @record.send(column)
  end

  def validated_by_predicate
    id = params[:setting_id]
    raise ActionController::RoutingError, "Not Found" unless SiteSetting.has_setting?(id)
    # ok: ruby-unsafe-reflection
    SiteSetting.public_send(id)
  end

  def checked_only_for_existence
    name = params[:model]
    raise ActionController::RoutingError, "Not Found" if name.blank?
    # ruleid: ruby-unsafe-reflection
    name.constantize
  end

  def helper_built_name
    method_name = url_method(params.slice(:category, :tag))
    # ok: ruby-unsafe-reflection
    public_send(method_name)
  end

  # The helper is followed: it returns one of two fixed names.
  def url_method(opts)
    opts[:category] ? :category_url : :tag_url
  end

  def allowlist_checked_in_method
    raise ActionController::BadRequest unless %w[posts crawlers].include?(params[:embedding][:type])
    # ok: ruby-unsafe-reflection
    Embedding.send("#{params[:embedding][:type]}_settings")
  end

  def other_key_checked
    raise ActionController::BadRequest unless %w[a b].include?(params[:kind])
    # ruleid: ruby-unsafe-reflection
    Embedding.send("#{params[:other]}_settings")
  end

  def validated_by_method
    period = params[:period]
    TopTopic.validate_period(period)
    # ok: ruby-unsafe-reflection
    public_send("top_#{period}")
  end

  def validated_by_own_bang_method
    provider = params.require(:provider)
    ensure_enabled_provider!(provider)
    # ok: ruby-unsafe-reflection
    current_user.public_send("#{provider}_username")
  end

  def not_validated_by_logging
    provider = params.require(:provider)
    log_provider(provider)
    # ruleid: ruby-unsafe-reflection
    current_user.public_send("#{provider}_username")
  end

  def in_guard_early_return
    return unless params[:commentable_type].in?(Comment::COMMENTABLE_TYPES)
    # ok: ruby-unsafe-reflection
    params[:commentable_type].constantize
  end

  def not_in_guard
    kind = params[:kind]
    return if kind.not_in?(%w[Article Comment])
    # ok: ruby-unsafe-reflection
    kind.constantize
  end

  def include_guard_variable
    kind = params[:kind]
    raise ActionController::BadRequest unless %w[Article Comment].include?(kind)
    # ok: ruby-unsafe-reflection
    kind.constantize
  end

  def case_when_literals
    followable_type = params.require(:followable_type).to_s.capitalize
    followable_klass = case followable_type
                       when "Organization", "Tag", "Podcast"
                         # ok: ruby-unsafe-reflection
                         followable_type.constantize
                       else
                         User
                       end
    followable_klass.find(params[:followable_id])
  end

  def case_else_uses_value
    kind = params[:kind]
    case kind
    when "Article"
      Article
    else
      # ruleid: ruby-unsafe-reflection
      kind.constantize
    end
  end

  def case_when_regex_is_not_an_allowlist
    kind = params[:kind]
    case kind
    when /\A[A-Z]/
      # ruleid: ruby-unsafe-reflection
      kind.constantize
    end
  end

  def used_after_case
    kind = params[:kind]
    case kind
    when "Article" then log("article")
    end
    # ruleid: ruby-unsafe-reflection
    kind.constantize
  end

  def constant_name
    # ok: ruby-unsafe-reflection
    "CsvExporter".constantize
  end

  def value_argument_only
    # ok: ruby-unsafe-reflection
    @record.public_send(:update, name: params[:name])
  end

  def send_symbol_with_request_argument
    # ok: ruby-unsafe-reflection
    @record.send(:title=, params[:title])
  end

  def config_class
    # ok: ruby-unsafe-reflection
    Rails.configuration.exporter_class.constantize
  end
end

module API
  class Exports < ::API::Base
    get ":id/export" do
      # ruleid: ruby-unsafe-reflection
      params[:format].classify.constantize.new
    end
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraCodeProbeController < ApplicationController
  HANDLERS = %w[export import].freeze

  def a
    result = eval(params[:formula])
    r2 = instance_eval(params[:code])
    r3 = Kernel.eval("1 + #{params[:n]}")
    r4 = binding.eval(params[:code])
    render json: [result, r2, r3, r4]
  end

  def b
    klass = Object
    klass.class_eval("def #{params[:meth]}; end")
    klass.module_eval(params[:src])
  end

  def ok
    eval("1 + #{params[:n].to_i}")
    instance_eval { @x = params[:x] }
    r = JSON.parse(params[:json])
    eval("CONFIG_#{Rails.env.upcase}")
    render json: r
  end

  def refl
    # ruleid: ruby-unsafe-reflection
    r = send(params[:method])
    # ruleid: ruby-unsafe-reflection
    r2 = User.public_send(params[:scope], params[:arg])
    # ruleid: ruby-unsafe-reflection
    k = params[:type].constantize
    # ruleid: ruby-unsafe-reflection
    k2 = Object.const_get(params[:type])
    # ruleid: ruby-unsafe-reflection
    k3 = params[:kind].camelize.safe_constantize
    # ruleid: ruby-unsafe-reflection
    m = User.method(params[:m]).call
    render json: [r, r2, k, k2, k3, m]
  end

  def refl_ok
    # ok: ruby-unsafe-reflection
    r = send("#{params[:kind]}_handler") if HANDLERS.include?(params[:kind])
    kind = HANDLERS.include?(params[:kind]) ? params[:kind] : "export"
    # ok: ruby-unsafe-reflection
    k = "#{kind.camelize}Job".constantize
    # ok: ruby-unsafe-reflection
    v = @record.public_send(:name)
    # ok: ruby-unsafe-reflection
    w = User.send(:sanitize_sql, ["x = ?", params[:x]])
    # ok: ruby-unsafe-reflection
    z = { "a" => AJob, "b" => BJob }.fetch(params[:kind]).new
    render json: [r, k, v, w, z]
  end

  def refl_attr_ok
    attr = params[:field]
    return head(:bad_request) unless User.column_names.include?(attr)
    # ok: ruby-unsafe-reflection
    render json: current_user.public_send(attr)
  end
end

# The event name is checked (as a symbol) against the object's own list
# of events in the same method.
class ExtraEventsController < ApplicationController
  def fire
    action = "#{params[:e]}!"
    if @order.state_events.include?(params[:e].to_sym) && @order.send(action)
      # ok: ruby-unsafe-reflection
      @order.public_send("#{params[:e]}!")
    end
  end

  def fire_unchecked
    # ruleid: ruby-unsafe-reflection
    @order.send("#{params[:e]}!")
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class UnsafeReflectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-unsafe-reflection
    @loaded.constantize
  end

  def record_set_by_filter
    # ok: ruby-unsafe-reflection
    @record.name.constantize
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-unsafe-reflection
    v.constantize
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-unsafe-reflection
    v.constantize
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-unsafe-reflection
    v.constantize
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-unsafe-reflection
    v.constantize
  end

  def sink_in_service_object
    UnsafeReflectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    UnsafeReflectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    UnsafeReflectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-unsafe-reflection
    v.constantize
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

class UnsafeReflectionFlowService
  def self.run(v)
    # ruleid: ruby-unsafe-reflection
    v.constantize
  end

  def self.run_checked(v)
    # ok: ruby-unsafe-reflection
    v.constantize
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-unsafe-reflection
    @value.constantize
  end
end

# Values that an allowlist stands behind, checked in the method that receives them.
class ReflectionAllowlistFlowController < ApplicationController
  def report
    @report = ReflectionAllowlistFlowReport.new(params[:criteria])
  end

  def update
    ReflectionAllowlistFlowSetting.set_all(params[:settings])
  end

  def update_unchecked
    ReflectionAllowlistFlowSetting.set_unchecked(params[:settings])
  end

  def create
    @query = ReflectionAllowlistFlowQuery.build(params[:type])
    # ok: ruby-unsafe-reflection
    send "redirect_to_#{@query.class.name.underscore}", {}
  end

  def lookup
    handlers = { "a" => :first, "b" => :last }
    key = params[:key]
    # ok: ruby-unsafe-reflection
    send handlers[key]
  end

  def direct
    key = params[:key]
    # ruleid: ruby-unsafe-reflection
    send key
  end
end

class ReflectionAllowlistFlowReport
  def initialize(criteria)
    @criteria = criteria || []
    @criteria = @criteria.select { |c| available.has_key? c }
    run
  end

  def available
    @available ||= { "project" => { handler: :by_project } }
  end

  def run
    handlers = @criteria.collect { |c| @available[c][:handler] }
    # ok: ruby-unsafe-reflection
    handlers.each { |h| send h }
  end
end

class ReflectionAllowlistFlowSetting
  def self.set_all(settings)
    settings.each do |name, value|
      next unless available_settings[name.to_s]

      set_one name, value
    end
  end

  def self.set_one(name, value)
    m = "#{name}_from_params"
    # ok: ruby-unsafe-reflection
    send m, value
  end

  def self.set_unchecked(settings)
    settings.each do |name, value|
      # ruleid: ruby-unsafe-reflection
      send "#{name}_from_params", value
    end
  end
end

class ReflectionAllowlistFlowQuery
  def self.build(type)
    KINDS.fetch(type.to_s, ReflectionAllowlistFlowQuery).new
  end
end

# A page of the application's own list, cut at an offset the request chose.
class ReflectionSliceFlowController < ApplicationController
  TYPES = %w[issues news documents].freeze

  def index
    fetcher = ReflectionSliceFlowFetcher.new(TYPES)
    @results = fetcher.results(params[:offset], params[:limit])
    @direct = fetcher.load(params[:type])
  end
end

class ReflectionSliceFlowFetcher
  def initialize(scope)
    @scope = scope
  end

  def result_ids
    @scope.map { |s| [s, 1] }
  end

  def results(offset, limit)
    result_ids[offset, limit].each do |scope, _id|
      # ok: ruby-unsafe-reflection
      scope.singularize.camelcase.constantize
    end
  end

  def load(type)
    # ruleid: ruby-unsafe-reflection
    type.singularize.camelcase.constantize
  end
end

# Attribute assignment through public writers, as ActiveModel does it.
class ReflectUserSearchController < ApplicationController
  def index
    search_params = params.require(:user_search).permit(:username, :email)
    search_params.each do |k, v|
      # ok: ruby-unsafe-reflection
      public_send("#{k}=", v)
      # ruleid: ruby-unsafe-reflection
      send("#{k}=", v)
      # ruleid: ruby-unsafe-reflection
      public_send("#{k}_search", v)
    end
  end
end
