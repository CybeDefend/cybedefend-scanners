# Annotated test file for ruby-ssrf. Deliberately vulnerable: do not run.
require "net/http"
require "open-uri"

class PreviewsController < ApplicationController
  ALLOWED_FEEDS = { "news" => "https://example.com/news.xml" }.freeze

  def net_http_get
    # ruleid: ruby-ssrf
    body = Net::HTTP.get(URI(params[:url]))
    render plain: body
  end

  def net_http_get_response
    uri = URI.parse(request.query_parameters["target"])
    # ruleid: ruby-ssrf
    Net::HTTP.get_response(uri)
  end

  def net_http_new_host
    # ruleid: ruby-ssrf
    http = Net::HTTP.new(params[:host], 443)
    http.get("/")
  end

  def uri_open
    # ruleid: ruby-ssrf
    URI.open(params[:image_url]).read
  end

  def uri_parse_open
    # ruleid: ruby-ssrf
    URI.parse(params[:feed]).open
  end

  def faraday_get
    # ruleid: ruby-ssrf
    Faraday.get("#{params[:base]}/status")
  end

  def faraday_new_url
    # ruleid: ruby-ssrf
    conn = Faraday.new(url: params[:endpoint])
    conn.get("/health")
  end

  def httparty
    # ruleid: ruby-ssrf
    HTTParty.post(params[:webhook], body: { ok: true }.to_json)
  end

  def rest_client
    url = "https://" + request.headers["X-Callback-Host"] + "/notify"
    # ruleid: ruby-ssrf
    RestClient.get(url)
  end

  def http_rb
    # ruleid: ruby-ssrf
    HTTP.get(cookies[:avatar_url])
  end

  def allowlisted_feed
    # ok: ruby-ssrf
    Net::HTTP.get(URI(ALLOWED_FEEDS.fetch(params[:feed], "https://example.com/news.xml")))
  end

  def fixed_host_request_value_in_query
    # ok: ruby-ssrf
    HTTParty.get("https://api.example.com/search", query: { q: params[:q] })
  end

  def fixed_host_body
    # ok: ruby-ssrf
    Faraday.post("https://hooks.example.com/notify", { name: params[:name] }.to_json)
  end

  def config_url
    # ok: ruby-ssrf
    Net::HTTP.get(URI(Rails.configuration.status_url))
  end

  def record_url
    hook = Webhook.find(params[:id])
    # ok: ruby-ssrf
    HTTParty.post(hook.url, body: "{}")
  end

  def not_an_http_client
    # ok: ruby-ssrf
    Rails.cache.fetch(params[:key]) { 1 }
  end
end

class ProxyApp < Sinatra::Base
  get "/fetch" do
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI.parse(params["u"]))
  end
end

class LinkPreview
  # Outside a controller or route, `params` is an ordinary argument.
  def call(params)
    # ok: ruby-ssrf
    Net::HTTP.get(URI(params[:url]))
  end
end

# Sinatra, Roda and Rack sources.
class Fetcher < Sinatra::Base
  post "/preview", provides: :json do
    # ruleid: ruby-ssrf
    Net::HTTP.get_response(URI(params[:url]))
  end
end

class PreviewApp < Roda
  route do |r|
    r.post "preview" do
      # ruleid: ruby-ssrf
      HTTParty.get(r.params["url"])
    end
  end
end

class ProxyApp
  def call(env)
    # ruleid: ruby-ssrf
    Faraday.get(env["HTTP_X_FORWARD_TO"])
    # ok: ruby-ssrf
    Faraday.get("https://status.example.com/#{env['SCRIPT_NAME']}")
    [200, {}, []]
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraSsrfProbeController < ApplicationController
  API = "https://api.example.com".freeze
  HOSTS = %w[img.example.com cdn.example.com].freeze

  def a
    # ruleid: ruby-ssrf
    body = Net::HTTP.get(URI(params[:url]))
    # ruleid: ruby-ssrf
    res = Net::HTTP.get_response(URI.parse(params[:url]))
    render plain: body + res.body
  end

  def clients
    # ruleid: ruby-ssrf
    r1 = HTTParty.get(params[:url])
    # ruleid: ruby-ssrf
    r2 = Faraday.get(params[:url])
    # ruleid: ruby-ssrf
    r3 = RestClient.get(params[:url], accept: :json)
    # ruleid: ruby-ssrf
    r4 = URI.open(params[:url]).read
    # ruleid: ruby-ssrf
    r5 = HTTP.follow.get(params[:url])
    # ruleid: ruby-ssrf
    r6 = Typhoeus.get(params[:url])
    render json: [r1, r2, r3, r4, r5, r6]
  end

  def host_attr
    uri = URI.parse(params[:url])
    # ruleid: ruby-ssrf
    Net::HTTP.start(uri.host, uri.port) { |http| http.get(uri.path) }
  end

  def host_interp
    # ruleid: ruby-ssrf
    r = HTTParty.get("https://#{params[:shop]}.example.net/admin/api.json")
    # ruleid: ruby-ssrf
    r2 = Faraday.get("http://#{params[:host]}/status")
    render json: [r, r2]
  end

  def webhook
    hook = params.require(:hook).permit(:url)
    # ruleid: ruby-ssrf
    HTTParty.post(hook[:url], body: { ok: true }.to_json)
  end

  def path_ok
    # ok: ruby-ssrf
    r = HTTParty.get("https://api.example.com/users/#{params[:id]}")
    # ok: ruby-ssrf
    r2 = HTTParty.get("#{API}/users/#{params[:id]}")
    # ok: ruby-ssrf
    r3 = Faraday.get(API + "/users/" + params[:id])
    # ok: ruby-ssrf
    r4 = HTTParty.get("#{ENV['API_BASE']}/search?q=#{params[:q]}")
    # ok: ruby-ssrf
    r5 = RestClient.get("#{Rails.configuration.x.api_base}/items", params: { q: params[:q] })
    render json: [r, r2, r3, r4, r5]
  end

  def query_ok
    # ok: ruby-ssrf
    r = HTTParty.get("https://api.example.com/search", query: { q: params[:q] })
    # ok: ruby-ssrf
    r2 = Faraday.new(url: API).get("/users/#{params[:id]}")
    # ok: ruby-ssrf
    r3 = HTTParty.post(API + "/hooks", body: params[:payload].to_json)
    render json: [r, r2, r3]
  end

  def host_ok
    uri = URI.parse(params[:url])
    return head(:bad_request) unless HOSTS.include?(uri.host)
    # ok: ruby-ssrf
    render plain: Net::HTTP.get(uri)
  end

  def host_ok2
    uri = URI.parse(params[:url])
    if uri.host == "img.example.com"
      # ok: ruby-ssrf
      render plain: HTTParty.get(params[:url]).body
    else
      head :bad_request
    end
  end

  def record_ok
    hook = Webhook.find(params[:id])
    # ok: ruby-ssrf
    HTTParty.post(hook.url, body: "{}")
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class SsrfFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(@loaded))
  end

  def record_set_by_filter
    # ok: ruby-ssrf
    Net::HTTP.get(URI(@record.name))
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(v))
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(v))
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-ssrf
    Net::HTTP.get(URI(v))
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-ssrf
    Net::HTTP.get(URI(v))
  end

  def sink_in_service_object
    SsrfFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    SsrfFlowService.run(params[:value])
  end

  def number_given_to_class_method
    SsrfFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(v))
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

class SsrfFlowService
  def self.run(v)
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(v))
  end

  def self.run_checked(v)
    # ok: ruby-ssrf
    Net::HTTP.get(URI(v))
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(@value))
  end
end

# Other HTTP clients: curb, Mechanize, HTTPClient, Net::HTTP with a URI.
class SsrfMoreClientsController < ApplicationController
  def fetch
    # ruleid: ruby-ssrf
    Curl.get(params[:url])
    # ruleid: ruby-ssrf
    Curl::Easy.perform(params[:url])
    # ruleid: ruby-ssrf
    Mechanize.new.get(params[:url])
    # ruleid: ruby-ssrf
    HTTPClient.get(params[:url])
    # ruleid: ruby-ssrf
    Net::HTTP.get(URI(params[:url]))
    # ok: ruby-ssrf
    Net::HTTP.get(URI("https://api.example.com/items/#{params[:id].to_i}"))
    # ok: ruby-ssrf
    Curl.get("https://api.example.com/status")
  end
end
