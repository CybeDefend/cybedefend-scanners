# Annotated test file for ruby-xpath-injection. Deliberately vulnerable: do not run.
require "nokogiri"
require "rexml/document"

class UsersController < ApplicationController
  def show
    doc = Nokogiri::XML(File.read("users.xml"))
    # ruleid: ruby-xpath-injection
    node = doc.xpath("//user[@name='#{params[:name]}']")
    render plain: node.text
  end

  def login
    doc = Nokogiri::XML(File.read("users.xml"))
    expr = "//user[name='" + params[:user] + "' and password='" + params[:password] + "']"
    # ruleid: ruby-xpath-injection
    user = doc.at_xpath(expr)
    head(user ? :ok : :unauthorized)
  end

  def search_path
    doc = Nokogiri::XML(File.read("items.xml"))
    # search and at take CSS or XPath; as sinks they would make the rule run on every file
    # (no cheap prefilter), so only xpath and at_xpath are reported.
    # todoruleid: ruby-xpath-injection
    items = doc.search("//item[@sku='#{params[:sku]}']")
    render json: items.map(&:text)
  end

  def rexml
    doc = REXML::Document.new(File.read("users.xml"))
    # ruleid: ruby-xpath-injection
    el = REXML::XPath.first(doc, "//user[@id='#{request.query_parameters['id']}']")
    render plain: el.to_s
  end

  def bound_variable
    doc = Nokogiri::XML(File.read("users.xml"))
    # ok: ruby-xpath-injection
    node = doc.xpath("//user[@name=$name]", nil, { "name" => params[:name] })
    render plain: node.text
  end

  def css_search
    doc = Nokogiri::HTML(File.read("page.html"))
    # ok: ruby-xpath-injection
    items = doc.search("div.#{params[:klass]}")
    render json: items.size
  end

  def integer_index
    doc = Nokogiri::XML(File.read("users.xml"))
    # ok: ruby-xpath-injection
    node = doc.xpath("//user[#{params[:n].to_i}]")
    render plain: node.text
  end

  def allowlist
    field = params[:field]
    raise ActionController::BadRequest unless %w[name email].include?(field)
    doc = Nokogiri::XML(File.read("users.xml"))
    # ok: ruby-xpath-injection
    node = doc.xpath("//user/#{field}")
    render plain: node.text
  end

  def constant
    doc = Nokogiri::XML(File.read("users.xml"))
    # ok: ruby-xpath-injection
    node = doc.xpath("//user[@active='true']")
    render plain: node.text
  end
end

class FeedParser
  def parse(xml, path)
    # ok: ruby-xpath-injection
    Nokogiri::XML(xml).xpath(path)
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraConfigProbeController < ApplicationController
  skip_before_action :verify_authenticity_token
  http_basic_authenticate_with name: "admin", password: "s3cret-pass"

  def ldap
    f = Net::LDAP::Filter.construct("(uid=#{params[:user]})")
    r = ldap_conn.search(base: "dc=example,dc=com", filter: "(&(objectClass=person)(cn=#{params[:name]}))")
    f2 = Net::LDAP::Filter.eq("uid", params[:user])
    f3 = Net::LDAP::Filter.construct("(uid=#{Net::LDAP::Filter.escape(params[:user])})")
    render json: [f, r, f2, f3]
  end

  def xpath
    doc = Nokogiri::XML(File.read("users.xml"))
    # ruleid: ruby-xpath-injection
    n = doc.xpath("//user[name='#{params[:name]}']")
    # ruleid: ruby-xpath-injection
    n2 = doc.at_xpath("//user[@id=" + params[:id] + "]")
    # ok: ruby-xpath-injection
    n3 = doc.xpath("//user[name=$name]", nil, name: params[:name])
    # ok: ruby-xpath-injection
    n4 = doc.xpath("//user[@id=#{params[:id].to_i}]")
    render json: [n, n2, n3, n4]
  end

  def cookies_cfg
    cookies[:session_token] = { value: token, httponly: false }
    cookies[:session_token] = { value: token, httponly: true, secure: true }
    cookies[:theme] = "dark"
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class XpathInjectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{@loaded}']")
  end

  def record_set_by_filter
    # ok: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{@record.name}']")
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
  end

  def sink_in_service_object
    XpathInjectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    XpathInjectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    XpathInjectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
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

class XpathInjectionFlowService
  def self.run(v)
    # ruleid: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
  end

  def self.run_checked(v)
    # ok: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{v}']")
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-xpath-injection
    Nokogiri::XML(File.read("users.xml")).xpath("//user[@name='#{@value}']")
  end
end
