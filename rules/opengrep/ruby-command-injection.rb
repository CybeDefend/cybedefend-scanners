# Annotated test file for ruby-command-injection. Deliberately vulnerable: do not run.
require "open3"
require "shellwords"

class ConvertController < ApplicationController
  ALLOWED_FORMATS = %w[png jpg].freeze

  def direct
    # ruleid: ruby-command-injection
    system("convert #{params[:file]} out.png")
  end

  def through_variable
    name = params[:name]
    cmd = "ls -l " + name
    # ruleid: ruby-command-injection
    system(cmd)
  end

  def backticks
    # ruleid: ruby-command-injection
    out = `ping -c 1 #{params[:host]}`
    render plain: out
  end

  def percent_x
    host = request.headers["X-Host"]
    # ruleid: ruby-command-injection
    %x(nslookup #{host})
  end

  def open3_single_string
    # ruleid: ruby-command-injection
    stdout, _status = Open3.capture2("git log #{params[:ref]}")
    render plain: stdout
  end

  def open3_with_env
    # ruleid: ruby-command-injection
    Open3.capture3({ "LANG" => "C" }, "grep #{params[:q]} /var/log/app.log")
  end

  def popen
    # ruleid: ruby-command-injection
    IO.popen("tar -tzf " + cookies[:archive]).read
  end

  def kernel_open_pipe
    # ruleid: ruby-command-injection
    open(params[:path]).read
  end

  def formatted
    cmd = format("whois %s", params[:domain])
    # ruleid: ruby-command-injection
    exec(cmd)
  end

  def keyword_options
    # ruleid: ruby-command-injection
    Process.spawn("zip -r #{params[:out]} .", chdir: "/tmp")
  end

  def program_from_request
    # ruleid: ruby-command-injection
    system(params[:program], "--version")
  end

  def argument_array_is_safe
    # ok: ruby-command-injection
    system("convert", params[:file], "out.png")
  end

  def open3_argument_array_is_safe
    # ok: ruby-command-injection
    Open3.capture2("git", "log", params[:ref])
  end

  def popen_array_is_safe
    # ok: ruby-command-injection
    IO.popen(["tar", "-tzf", params[:archive]]).read
  end

  def escaped
    # ok: ruby-command-injection
    system("convert #{Shellwords.escape(params[:file])} out.png")
  end

  def escaped_method
    # ok: ruby-command-injection
    `ls #{params[:dir].shellescape}`
  end

  def integer_cast
    # ok: ruby-command-injection
    system("kill -9 #{params[:pid].to_i}")
  end

  def allowlisted
    format = ALLOWED_FORMATS.include?(params[:format]) ? params[:format] : "png"
    # ok: ruby-command-injection
    system("convert in.img out.#{format}")
  end

  def constant_command
    # ok: ruby-command-injection
    system("uptime")
  end

  def config_value
    # ok: ruby-command-injection
    system("pg_dump #{Rails.configuration.database_name}")
  end

  def file_open_is_not_kernel_open
    # ok: ruby-command-injection
    File.open(params[:path]).read
  end

  def cross_method
    run_tool(params[:arg])
  end

  def run_tool(arg)
    # The request value arrives through another method (followed since Opengrep 2.1).
    # ruleid: ruby-command-injection
    system("tool #{arg}")
  end

  def guarded_by_if
    if ALLOWED_FORMATS.include?(params[:format])
      # ok: ruby-command-injection
      system("convert in.img out.#{params[:format]}")
    end
  end
end

# Mentions system("rm -rf #{params[:x]}") only in a comment.
# ok: ruby-command-injection
MESSAGE = "do not call system with params"

# Sinatra route
post "/ping" do
  # ruleid: ruby-command-injection
  `ping -c 1 #{params[:host]}`
end

class ReportJob
  # Outside a controller, `params` is an ordinary argument, not the request.
  def perform(params)
    # ok: ruby-command-injection
    system("generate-report #{params[:name]}")
  end
end

# Sinatra route with options, and the Rack request helpers it exposes.
get "/convert/:name", provides: :json do
  # ruleid: ruby-command-injection
  system("convert #{params[:name]} out.png")
end

post "/upload" do
  payload = request.body.read
  # ruleid: ruby-command-injection
  system("process-upload #{payload}")
end

class Pinger < Sinatra::Base
  get "/dig" do
    # ruleid: ruby-command-injection
    `dig #{request[:host]}`
  end
end

# Grape endpoint: a verb block without a path, and the request headers.
module V1
  class Tools < Grape::API
    route_param :id do
      get do
        # ruleid: ruby-command-injection
        system("tool --id #{params[:id]}")
      end
    end

    post "/trace" do
      # ruleid: ruby-command-injection
      system("traceroute #{headers['X-Target']}")
      # ok: ruby-command-injection
      system("traceroute", headers["X-Target"])
    end
  end
end

# In a Rails controller `headers` is the response: not request input.
class HeadersController < ApplicationController
  def show
    # ok: ruby-command-injection
    system("log-header #{headers['X-Request-Id']}")
  end
end

# Hanami 1 action
module Web::Controllers::Tools
  class Run
    include Web::Action

    def call(params)
      # ruleid: ruby-command-injection
      system("run #{params[:tool]}")
    end
  end
end

# A plain service object whose call(params) is not an action.
class BuildReport
  def call(params)
    # ok: ruby-command-injection
    system("report #{params[:name]}")
  end
end

# Roda routing tree
class RodaApp < Roda
  route do |r|
    r.get "lookup" do
      # ruleid: ruby-command-injection
      `host #{r.params['name']}`
    end
  end
end

# Bare Rack application
class RackApp
  def call(env)
    req = Rack::Request.new(env)
    # ruleid: ruby-command-injection
    system("whois #{req.params['domain']}")
    # ruleid: ruby-command-injection
    system("echo #{env['QUERY_STRING']}")
    # ok: ruby-command-injection
    system("echo #{env['SCRIPT_NAME']}")
    [200, {}, ["ok"]]
  end
end

class FormatsController < ApplicationController
  def show
    respond_to do |format|
      # ruleid: ruby-command-injection
      format.html { system("render-page #{params[:page]}") }
    end
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraCmdProbeController < ApplicationController
  TOOLS = { "disk" => "df -h", "mem" => "free -m" }.freeze

  def a
    # ruleid: ruby-command-injection
    out = `convert #{params[:file]} -resize 50% out.png`
    # ruleid: ruby-command-injection
    out2 = %x(identify #{params[:file]})
    render plain: out + out2
  end

  def sh_c
    # ruleid: ruby-command-injection
    system("bash", "-c", "tar xf #{params[:archive]}")
    # ruleid: ruby-command-injection
    Open3.capture2("sh", "-c", params[:cmd])
  end

  def popen
    # ruleid: ruby-command-injection
    IO.popen("grep #{params[:q]} /var/log/app.log") { |io| io.read }
    # ruleid: ruby-command-injection
    stdout, status = Open3.capture2e("git log --oneline #{params[:ref]}")
    render plain: stdout
  end

  def kernel_open
    # ruleid: ruby-command-injection
    data = open(params[:source]).read
    render plain: data
  end

  def upload_name
    file = params[:upload]
    # ruleid: ruby-command-injection
    system("clamscan /tmp/uploads/#{file.original_filename}")
  end

  def argv_ok
    # ok: ruby-command-injection
    system("git", "log", "--oneline", params[:ref])
    # ok: ruby-command-injection
    out, _ = Open3.capture2("identify", params[:file])
    # ok: ruby-command-injection
    IO.popen(["grep", params[:q], "/var/log/app.log"]) { |io| io.read }
    render plain: out
  end

  def escape_ok
    # ok: ruby-command-injection
    system("convert #{Shellwords.escape(params[:file])} out.png")
    # ok: ruby-command-injection
    system("convert #{params[:file].shellescape} out.png")
    # ok: ruby-command-injection
    system("convert " + Shellwords.shellescape(params[:file]))
    args = Shellwords.join(["convert", params[:file]])
    # ok: ruby-command-injection
    system(args)
  end

  def table_ok
    cmd = TOOLS[params[:tool]]
    # ok: ruby-command-injection
    out = `#{cmd}`
    # ok: ruby-command-injection
    out2 = `#{TOOLS.fetch(params[:tool])}`
    render plain: out + out2
  end

  def int_ok
    # ok: ruby-command-injection
    system("kill -9 #{params[:pid].to_i}")
    # ok: ruby-command-injection
    system("renice #{Integer(params[:n])} 1")
  end

  def allow_ok
    return head(:bad_request) unless %w[start stop restart].include?(params[:action_name])
    # ok: ruby-command-injection
    system("systemctl #{params[:action_name]} app")
  end

  def case_ok
    verb =
      case params[:op]
      when "up" then "start"
      when "down" then "stop"
      else "status"
      end
    # ok: ruby-command-injection
    system("systemctl #{verb} app")
  end

  def const_ok
    # ok: ruby-command-injection
    system("uptime")
    # ok: ruby-command-injection
    `df -h #{Rails.root}`
    # ok: ruby-command-injection
    system("backup --target #{ENV['BACKUP_DIR']}")
  end
end

# The upload object reaches a model; its client-chosen name is request text.
class ExtraAttachment < ApplicationRecord
  def self.store(file, dir)
    target = "#{dir}/#{file.original_filename}"
    # ruleid: ruby-command-injection
    system("cp #{file.path} #{target}")
    # ok: ruby-command-injection
    system("cp", file.path, target)
    # ok: ruby-command-injection
    system("cp #{file.path} #{Shellwords.escape(target)}")
    # The temporary path is chosen by the server.
    # ok: ruby-command-injection
    system("clamscan #{file.path}")
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class CommandInjectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-command-injection
    system("convert #{@loaded} out.png")
  end

  def record_set_by_filter
    # ok: ruby-command-injection
    system("convert #{@record.name} out.png")
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-command-injection
    system("convert #{v} out.png")
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-command-injection
    system("convert #{v} out.png")
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-command-injection
    system("convert #{v} out.png")
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-command-injection
    system("convert #{v} out.png")
  end

  def sink_in_service_object
    CommandInjectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    CommandInjectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    CommandInjectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-command-injection
    system("convert #{v} out.png")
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

class CommandInjectionFlowService
  def self.run(v)
    # ruleid: ruby-command-injection
    system("convert #{v} out.png")
  end

  def self.run_checked(v)
    # ok: ruby-command-injection
    system("convert #{v} out.png")
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-command-injection
    system("convert #{@value} out.png")
  end
end

# Shapes the cross-file analysis of Opengrep 2.1 does not follow yet.
class CommandInjectionLimitsFlowController < ApplicationController
  def convert
    CommandInjectionLimitsFlowRunner.run(params[:file])
  end

  def configure
    job = CommandInjectionLimitsFlowJob.new
    job.target = params[:target]
    job.perform
  end

  def scoped
    CommandInjectionLimitsFlowRecord.archived_by(params[:tool])
  end
end

class CommandInjectionLimitsFlowRunner
  # A class method that builds the object and calls it: new(...).call is not resolved.
  def self.run(file)
    new(file).call
  end

  def initialize(file)
    @file = file
  end

  def call
    # todoruleid: ruby-command-injection
    system("convert #{@file} out.png")
  end
end

class CommandInjectionLimitsFlowJob
  # The value arrives through a generated attribute writer.
  attr_accessor :target

  def perform
    # todoruleid: ruby-command-injection
    system("ping -c 1 #{target}")
  end
end

class CommandInjectionLimitsFlowRecord < ApplicationRecord
  # The body of a scope is a lambda: its argument is not bound to the caller's.
  scope :archived_by, lambda { |tool|
    # todoruleid: ruby-command-injection
    system("#{tool} --archive")
    all
  }
end

# Action Cable: a channel action receives the message sent by the browser.
class CmdSpeechChannel < ApplicationCable::Channel
  def subscribed
    # ruleid: ruby-command-injection
    system("notify #{params[:room]}")
  end

  def speak(data)
    # ruleid: ruby-command-injection
    system("say #{data['message']}")
    # ok: ruby-command-injection
    system("say", data['message'])
  end
end

# The same method shape in a class that is not a channel.
class CmdSpeechWorker
  def speak(data)
    # ok: ruby-command-injection
    system("say #{data['message']}")
  end
end

# GraphQL-Ruby mutation: its keyword arguments are the client's input.
module Mutations
  class CmdConvertUpload < BaseMutation
    def resolve(path:, format: "png")
      # ruleid: ruby-command-injection
      system("convert #{path} out.#{format}")
      # ok: ruby-command-injection
      system("convert", path, "out.png")
    end
  end
end
