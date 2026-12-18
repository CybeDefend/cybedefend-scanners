# Annotated test file for ruby-unsafe-deserialization. Deliberately vulnerable: do not run.
require "base64"
require "yaml"

class ImportsController < ApplicationController
  def marshal_cookie
    # ruleid: ruby-unsafe-deserialization
    prefs = Marshal.load(Base64.decode64(cookies[:prefs]))
    render json: prefs
  end

  def marshal_body
    raw = request.body.read
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(raw)
  end

  def marshal_restore
    # ruleid: ruby-unsafe-deserialization
    Marshal.restore(params[:state])
  end

  def yaml_unsafe
    # ruleid: ruby-unsafe-deserialization
    YAML.unsafe_load(params[:config])
  end

  def psych_unsafe
    # ruleid: ruby-unsafe-deserialization
    Psych.unsafe_load(request.raw_post)
  end

  def yaml_load_legacy
    # ruleid: ruby-unsafe-deserialization
    YAML.load(params[:settings])
  end

  def oj_default_mode
    # ruleid: ruby-unsafe-deserialization
    Oj.load(params[:payload])
  end

  def oj_object_mode
    # ruleid: ruby-unsafe-deserialization
    Oj.load(params[:payload], mode: :object)
  end

  def json_load
    # ruleid: ruby-unsafe-deserialization
    JSON.load(request.body)
  end

  def json_create_additions
    # ruleid: ruby-unsafe-deserialization
    JSON.parse(params[:doc], create_additions: true)
  end

  def yaml_safe_load
    # ok: ruby-unsafe-deserialization
    YAML.safe_load(params[:config], permitted_classes: [Date])
  end

  def yaml_load_with_permitted_classes
    # ok: ruby-unsafe-deserialization
    YAML.load(params[:config], permitted_classes: [Symbol])
  end

  def json_parse
    # ok: ruby-unsafe-deserialization
    JSON.parse(request.body.read)
  end

  def oj_strict
    # ok: ruby-unsafe-deserialization
    Oj.load(params[:payload], mode: :strict)
  end

  def marshal_from_cache
    # ok: ruby-unsafe-deserialization
    Marshal.load(Rails.cache.read("report:#{current_user.id}"))
  end

  def yaml_from_file
    # ok: ruby-unsafe-deserialization
    YAML.load(File.read(Rails.root.join("config", "features.yml")))
  end

  def marshal_signed_cookie
    # ok: ruby-unsafe-deserialization
    Marshal.load(cookies.signed[:state])
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraDeserProbeController < ApplicationController
  def a
    # ruleid: ruby-unsafe-deserialization
    obj = Marshal.load(Base64.decode64(params[:state]))
    # ruleid: ruby-unsafe-deserialization
    cfg = YAML.load(params[:config])
    # ruleid: ruby-unsafe-deserialization
    cfg2 = YAML.unsafe_load(request.body.read)
    # ruleid: ruby-unsafe-deserialization
    cfg3 = Psych.load(cookies[:prefs])
    # ruleid: ruby-unsafe-deserialization
    o = Oj.load(params[:data])
    # ruleid: ruby-unsafe-deserialization
    o2 = Oj.object_load(params[:data])
    # ruleid: ruby-unsafe-deserialization
    c = Marshal.restore(params[:blob])
    render json: [obj, cfg, cfg2, cfg3, o, o2, c]
  end

  def ok
    # ok: ruby-unsafe-deserialization
    cfg = YAML.safe_load(params[:config])
    # ok: ruby-unsafe-deserialization
    cfg2 = YAML.safe_load(params[:config], permitted_classes: [Date])
    # ok: ruby-unsafe-deserialization
    cfg3 = YAML.load(params[:config], permitted_classes: [Symbol])
    # ok: ruby-unsafe-deserialization
    o = Oj.load(params[:data], mode: :strict)
    # ok: ruby-unsafe-deserialization
    o2 = Oj.safe_load(params[:data])
    # ok: ruby-unsafe-deserialization
    j = JSON.parse(params[:data])
    # ok: ruby-unsafe-deserialization
    y = YAML.load_file(Rails.root.join("config", "settings.yml"))
    # ok: ruby-unsafe-deserialization
    m = Marshal.load(Rails.cache.read("k"))
    render json: [cfg, cfg2, cfg3, o, o2, j, y, m]
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class UnsafeDeserializationFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(@loaded)
  end

  def record_set_by_filter
    # ok: ruby-unsafe-deserialization
    Marshal.load(@record.name)
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(v)
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(v)
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-unsafe-deserialization
    Marshal.load(v)
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-unsafe-deserialization
    Marshal.load(v)
  end

  def sink_in_service_object
    UnsafeDeserializationFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    UnsafeDeserializationFlowService.run(params[:value])
  end

  def number_given_to_class_method
    UnsafeDeserializationFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(v)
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

class UnsafeDeserializationFlowService
  def self.run(v)
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(v)
  end

  def self.run_checked(v)
    # ok: ruby-unsafe-deserialization
    Marshal.load(v)
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(@value)
  end
end
