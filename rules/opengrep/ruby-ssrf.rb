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
