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
