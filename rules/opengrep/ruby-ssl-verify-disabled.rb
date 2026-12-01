# Annotated test file for ruby-ssl-verify-disabled. Deliberately vulnerable: do not run.
require "net/http"
require "openssl"

class StatusClient
  def net_http
    http = Net::HTTP.new("api.example.com", 443)
    http.use_ssl = true
    # ruleid: ruby-ssl-verify-disabled
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http.get("/status")
  end

  def start_options
    # ruleid: ruby-ssl-verify-disabled
    Net::HTTP.start("api.example.com", 443, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE) do |h|
      h.get("/")
    end
  end

  def ssl_context
    ctx = OpenSSL::SSL::SSLContext.new
    # ruleid: ruby-ssl-verify-disabled
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
  end

  def faraday
    # ruleid: ruby-ssl-verify-disabled
    Faraday.new(url: "https://api.example.com", ssl: { verify: false })
  end

  def httparty
    # ruleid: ruby-ssl-verify-disabled
    HTTParty.get("https://api.example.com", verify: false)
  end

  def rest_client
    # ruleid: ruby-ssl-verify-disabled
    RestClient::Request.execute(method: :get, url: "https://api.example.com", verify_ssl: false)
  end

  def excon_global
    # ruleid: ruby-ssl-verify-disabled
    Excon.defaults[:ssl_verify_peer] = false
  end

  def verified
    http = Net::HTTP.new("api.example.com", 443)
    # ok: ruby-ssl-verify-disabled
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
  end

  def opt_in_setting(skip_verify)
    # ok: ruby-ssl-verify-disabled
    mode = skip_verify ? OpenSSL::SSL::VERIFY_NONE : OpenSSL::SSL::VERIFY_PEER
    mode
  end

  def opt_in_modifier(ctx)
    # ok: ruby-ssl-verify-disabled
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE if ENV["INSECURE_SMTP"] == "1"
  end

  def comparison(ctx)
    # ok: ruby-ssl-verify-disabled
    warn "insecure" if ctx.verify_mode == OpenSSL::SSL::VERIFY_NONE
  end

  def spec_assertion(subject)
    # ok: ruby-ssl-verify-disabled
    expect(subject[:tls_options][:verify_mode]).to eq OpenSSL::SSL::VERIFY_NONE
  end

  def faraday_verified
    # ok: ruby-ssl-verify-disabled
    Faraday.new(url: "https://api.example.com", ssl: { verify: true, ca_file: "/etc/ssl/ca.pem" })
  end

  def unrelated_verify_option(token)
    # ok: ruby-ssl-verify-disabled
    Signature.check(token, verify: false)
  end
end
