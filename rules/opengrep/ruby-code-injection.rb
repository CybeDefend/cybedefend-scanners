# Annotated test file for ruby-code-injection. Deliberately vulnerable: do not run.

class CalculatorController < ApplicationController
  OPERATIONS = { "double" => ->(x) { x * 2 } }.freeze

  def direct
    # ruleid: ruby-code-injection
    result = eval(params[:expression])
    render plain: result
  end

  def interpolated
    # ruleid: ruby-code-injection
    eval("1 + #{params[:n]}")
  end

  def through_variable
    code = request.body.read
    # ruleid: ruby-code-injection
    Kernel.eval(code)
  end

  def instance_eval_string
    user = User.new
    # ruleid: ruby-code-injection
    user.instance_eval(params[:code])
  end

  def class_eval_string
    # ruleid: ruby-code-injection
    Report.class_eval("def #{params[:name]}; end")
  end

  def module_eval_with_location
    # ruleid: ruby-code-injection
    Helpers.module_eval(cookies[:snippet], __FILE__, __LINE__)
  end

  def binding_eval
    # ruleid: ruby-code-injection
    binding.eval(params[:expr])
  end

  def integer_only
    # ok: ruby-code-injection
    eval("1 + #{params[:n].to_i}")
  end

  def block_form
    # ok: ruby-code-injection
    User.new.instance_eval { @name = params[:name] }
  end

  def class_eval_block
    # ok: ruby-code-injection
    Report.class_eval do
      define_method(:title) { "x" }
    end
  end

  def dispatch_table
    # ok: ruby-code-injection
    OPERATIONS.fetch(params[:op]).call(params[:n].to_i)
  end

  def constant_code
    # ok: ruby-code-injection
    eval("1 + 1")
  end

  def config_code
    # ok: ruby-code-injection
    eval(File.read(Rails.root.join("config", "settings.rb")))
  end

  def json_instead
    # ok: ruby-code-injection
    JSON.parse(params[:payload])
  end
end

# Adversarial cases (evasions and their safe twins).
class Round5CodeProbeController < ApplicationController
  HANDLERS = %w[export import].freeze

  def a
    # ruleid: ruby-code-injection
    result = eval(params[:formula])
    # ruleid: ruby-code-injection
    r2 = instance_eval(params[:code])
    # ruleid: ruby-code-injection
    r3 = Kernel.eval("1 + #{params[:n]}")
    # ruleid: ruby-code-injection
    r4 = binding.eval(params[:code])
    render json: [result, r2, r3, r4]
  end

  def b
    klass = Object
    # ruleid: ruby-code-injection
    klass.class_eval("def #{params[:meth]}; end")
    # ruleid: ruby-code-injection
    klass.module_eval(params[:src])
  end

  def ok
    # ok: ruby-code-injection
    eval("1 + #{params[:n].to_i}")
    # ok: ruby-code-injection
    instance_eval { @x = params[:x] }
    # ok: ruby-code-injection
    r = JSON.parse(params[:json])
    # ok: ruby-code-injection
    eval("CONFIG_#{Rails.env.upcase}")
    render json: r
  end

  def refl
    r = send(params[:method])
    r2 = User.public_send(params[:scope], params[:arg])
    k = params[:type].constantize
    k2 = Object.const_get(params[:type])
    k3 = params[:kind].camelize.safe_constantize
    m = User.method(params[:m]).call
    render json: [r, r2, k, k2, k3, m]
  end

  def refl_ok
    r = send("#{params[:kind]}_handler") if HANDLERS.include?(params[:kind])
    kind = HANDLERS.include?(params[:kind]) ? params[:kind] : "export"
    k = "#{kind.camelize}Job".constantize
    v = @record.public_send(:name)
    w = User.send(:sanitize_sql, ["x = ?", params[:x]])
    z = { "a" => AJob, "b" => BJob }.fetch(params[:kind]).new
    render json: [r, k, v, w, z]
  end

  def refl_attr_ok
    attr = params[:field]
    return head(:bad_request) unless User.column_names.include?(attr)
    render json: current_user.public_send(attr)
  end
end
