# Annotated test file for ruby-weak-tls-version. Deliberately vulnerable: do not run.
require "net/http"
require "openssl"
require "faraday"

class LegacyClient
  def ctx
    c = OpenSSL::SSL::SSLContext.new
    # ruleid: ruby-weak-tls-version
    c.ssl_version = :TLSv1
    # ruleid: ruby-weak-tls-version
    c.min_version = OpenSSL::SSL::TLS1_1_VERSION
    c
  end

  def http(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    # ruleid: ruby-weak-tls-version
    http.min_version = :TLS1
    http
  end

  def faraday(url)
    # ruleid: ruby-weak-tls-version
    Faraday.new(url: url, ssl: { version: :TLSv1_1, verify: true })
  end

  def httparty(url)
    # ruleid: ruby-weak-tls-version
    HTTParty.get(url, ssl_version: :SSLv3)
  end

  def constructor
    # ruleid: ruby-weak-tls-version
    OpenSSL::SSL::SSLContext.new(:TLSv1)
  end

  def documented(uri)
    # Old servers needed ssl_version = :TLSv1; it was removed.
    # ok: ruby-weak-tls-version
    Net::HTTP.new(uri.host, uri.port)
  end

  def modern(uri)
    c = OpenSSL::SSL::SSLContext.new
    # ok: ruby-weak-tls-version
    c.min_version = OpenSSL::SSL::TLS1_2_VERSION
    http = Net::HTTP.new(uri.host, uri.port)
    # ok: ruby-weak-tls-version
    http.min_version = :TLS1_2
    # ok: ruby-weak-tls-version
    gem_spec = { name: "x", version: "1.0.0" }
    [c, http, gem_spec]
  end
end
