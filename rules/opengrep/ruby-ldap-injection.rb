# Annotated test file for ruby-ldap-injection. Deliberately vulnerable: do not run.
require "net/ldap"

class DirectoryController < ApplicationController
  def search
    ldap = Net::LDAP.new(host: "ldap.example.com")
    # ruleid: ruby-ldap-injection
    ldap.search(base: "dc=example,dc=com", filter: "(uid=#{params[:uid]})")
  end

  def construct
    filter = "(&(objectClass=person)(cn=" + params[:name] + "))"
    # ruleid: ruby-ldap-injection
    entries = Net::LDAP::Filter.construct(filter)
    render json: entries
  end

  def login
    ldap = Net::LDAP.new(host: "ldap.example.com")
    # ruleid: ruby-ldap-injection
    ldap.bind_as(base: "dc=example,dc=com", filter: "(mail=#{params[:email]})", password: params[:password])
  end

  def hash_rocket
    ldap = Net::LDAP.new
    # ruleid: ruby-ldap-injection
    ldap.search(:base => "dc=example,dc=com", :filter => "(cn=#{request.headers['X-User']})")
  end

  def escaped
    ldap = Net::LDAP.new
    uid = Net::LDAP::Filter.escape(params[:uid])
    # ok: ruby-ldap-injection
    ldap.search(base: "dc=example,dc=com", filter: "(uid=#{uid})")
  end

  def filter_objects
    ldap = Net::LDAP.new
    # ok: ruby-ldap-injection
    ldap.search(base: "dc=example,dc=com", filter: Net::LDAP::Filter.equals("uid", params[:uid]))
    by_prefix = Net::LDAP::Filter.begins("cn", params[:q]) & Net::LDAP::Filter.eq("objectClass", "person")
    # ok: ruby-ldap-injection
    ldap.search(base: "dc=example,dc=com", filter: by_prefix)
  end

  def fixed_filter
    ldap = Net::LDAP.new
    # ok: ruby-ldap-injection
    ldap.search(base: "ou=#{Rails.configuration.ldap_ou},dc=example,dc=com", filter: "(objectClass=group)")
  end

  def numeric
    ldap = Net::LDAP.new
    # ok: ruby-ldap-injection
    ldap.search(base: "dc=example,dc=com", filter: "(uidNumber=#{params[:id].to_i})")
  end

  def not_ldap
    # ok: ruby-ldap-injection
    Product.search(params[:q], filter: params[:filter])
  end
end

class LdapLookup
  # Not request input: an argument of a plain class.
  def call(uid)
    # ok: ruby-ldap-injection
    Net::LDAP.new.search(base: "dc=example,dc=com", filter: "(uid=#{uid})")
  end
end
