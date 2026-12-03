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

# Adversarial cases (evasions and their safe twins).
class Round5RenderProbeController < ApplicationController
  PAGES = %w[about terms].freeze

  def a
    render params[:template]
  end

  def b
    render template: "pages/#{params[:page]}"
    render file: params[:path]
    render partial: params[:widget]
    render action: params[:view], layout: params[:layout]
  end

  def ok
    render template: "pages/#{PAGES.include?(params[:page]) ? params[:page] : 'about'}"
    render json: params[:x]
    render plain: params[:x]
    render :show, status: params[:status].to_i
    render partial: "widget", locals: { name: params[:name] }
  end

  def ok2
    page = params[:page]
    return head(:not_found) unless PAGES.include?(page)
    render "pages/#{page}"
  end

  def tpl
    # ruleid: ruby-rails-template-injection
    render inline: params[:tpl]
    # ruleid: ruby-rails-template-injection
    out = ERB.new(params[:tpl]).result(binding)
    # ruleid: ruby-rails-template-injection
    out2 = ERB.new("Hello #{params[:name]}").result
    # Liquid is a sandboxed template language: no Ruby runs from the template.
    # ok: ruby-rails-template-injection
    out3 = Liquid::Template.parse(params[:tpl]).render
    render plain: out + out2 + out3
  end

  def tpl_ok
    # ok: ruby-rails-template-injection
    out = ERB.new(File.read(Rails.root.join("tpl/mail.erb"))).result_with_hash(name: params[:name])
    # ok: ruby-rails-template-injection
    render inline: "<%= name %>", locals: { name: params[:name] }
    render plain: out
  end

  def rx
    hits = Item.all.select { |i| i.name =~ /#{params[:q]}/ }
    re = Regexp.new(params[:pattern])
    ok = "abc".match?(Regexp.compile(params[:p], Regexp::IGNORECASE))
    re2 = Regexp.new(Regexp.escape(params[:pattern]))
    re3 = /#{Regexp.quote(params[:q])}/i
    re4 = Regexp.union(params[:words])
    render json: [hits, re, ok, re2, re3, re4]
  end

  def xml
    doc = Nokogiri::XML(params[:xml]) { |c| c.noent }
    doc2 = Nokogiri::XML.parse(request.body.read, nil, nil, Nokogiri::XML::ParseOptions::NOENT)
    doc3 = Nokogiri::XML(params[:xml])
    doc4 = Nokogiri::XML(params[:xml]) { |c| c.nonet.strict }
    render json: [doc, doc2, doc3, doc4]
  end

  def mass
    user = User.new(params[:user].permit!)
    current_user.update(params.require(:user).permit!)
    Post.create!(params.to_unsafe_h)
    Post.create!(params.require(:post).permit(:title, :body))
    Post.where(params.permit!.slice(:author_id))
    render json: user
  end
end
