# Annotated test file for ruby-rails-template-injection. Deliberately vulnerable: do not run.
require "erb"

class PagesController < ApplicationController
  def inline_direct
    # ruleid: ruby-rails-template-injection
    render inline: params[:template]
  end

  def inline_interpolated
    # ruleid: ruby-rails-template-injection
    render inline: "<h1>Hello #{params[:name]}</h1>", layout: true
  end

  def inline_variable
    body = request.body.read
    # ruleid: ruby-rails-template-injection
    render(inline: body, type: :erb)
  end

  def render_to_string_inline
    # ruleid: ruby-rails-template-injection
    html = render_to_string(inline: "<p>#{params[:greeting]}</p>")
    render html: html
  end

  def erb_new
    # ruleid: ruby-rails-template-injection
    ERB.new(params[:tpl]).result(binding)
  end

  def erb_concat
    tpl = "Dear " + params[:salutation] + ","
    # ruleid: ruby-rails-template-injection
    ERB.new(tpl, trim_mode: "-").result
  end

  def erubi
    # ruleid: ruby-rails-template-injection
    Erubi::Engine.new(cookies[:snippet]).src
  end

  def haml
    # ruleid: ruby-rails-template-injection
    Haml::Engine.new(params[:haml]).render
  end

  def inline_with_locals
    # ok: ruby-rails-template-injection
    render inline: "<h1><%= name %></h1>", locals: { name: params[:name] }
  end

  def template_file
    # ok: ruby-rails-template-injection
    render :show, locals: { title: params[:title] }
  end

  def erb_from_file
    # ok: ruby-rails-template-injection
    ERB.new(File.read(Rails.root.join("app/templates/mail.erb"))).result_with_hash(name: params[:name])
  end

  def plain_text
    # ok: ruby-rails-template-injection
    render plain: params[:message]
  end

  def constant_inline
    # ok: ruby-rails-template-injection
    render inline: "<%= Time.current %>"
  end
end
