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
class Round5CodeProbeController < ApplicationController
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
class Round5EventsController < ApplicationController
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
