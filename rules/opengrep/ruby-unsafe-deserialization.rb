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
class Round5DeserProbeController < ApplicationController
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
