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
