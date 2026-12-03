# Annotated test file for ruby-xml-external-entities. Deliberately vulnerable: do not run.
require "nokogiri"

class FeedImporter
  def with_constant(xml)
    # ruleid: ruby-xml-external-entities
    Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::DEFAULT_XML | Nokogiri::XML::ParseOptions::NOENT)
  end

  def with_block(xml)
    Nokogiri::XML(xml) do |config|
      # ruleid: ruby-xml-external-entities
      config.strict.noent
    end
  end

  def dtdload_block(xml)
    Nokogiri::XML::Document.parse(xml) do |config|
      # ruleid: ruby-xml-external-entities
      config.dtdload
    end
  end

  def libxml
    # ruleid: ruby-xml-external-entities
    LibXML::XML.default_substitute_entities = true
  end

  def defaults(xml)
    # ok: ruby-xml-external-entities
    Nokogiri::XML(xml)
  end

  def strict_nonet(xml)
    Nokogiri::XML(xml) do |config|
      # ok: ruby-xml-external-entities
      config.strict.nonet
    end
  end

  def explicitly_off(xml)
    Nokogiri::XML(xml) do |config|
      # ok: ruby-xml-external-entities
      config.nonoent
    end
  end

  def unrelated_noent(settings)
    # ok: ruby-xml-external-entities
    settings.noent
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
    render inline: params[:tpl]
    out = ERB.new(params[:tpl]).result(binding)
    out2 = ERB.new("Hello #{params[:name]}").result
    # Liquid is a sandboxed template language: no Ruby runs from the template.
    out3 = Liquid::Template.parse(params[:tpl]).render
    render plain: out + out2 + out3
  end

  def tpl_ok
    out = ERB.new(File.read(Rails.root.join("tpl/mail.erb"))).result_with_hash(name: params[:name])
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
    # ruleid: ruby-xml-external-entities
    doc = Nokogiri::XML(params[:xml]) { |c| c.noent }
    # ruleid: ruby-xml-external-entities
    doc2 = Nokogiri::XML.parse(request.body.read, nil, nil, Nokogiri::XML::ParseOptions::NOENT)
    # ok: ruby-xml-external-entities
    doc3 = Nokogiri::XML(params[:xml])
    # ok: ruby-xml-external-entities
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
