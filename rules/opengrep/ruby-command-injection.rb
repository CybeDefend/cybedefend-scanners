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
    # Intraprocedural analysis: the request value arrives through another method.
    # todoruleid: ruby-command-injection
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
