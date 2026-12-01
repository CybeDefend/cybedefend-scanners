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
