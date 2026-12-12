// Annotated test file for scala-xml-external-entities. Deliberately vulnerable: do not run.
package example.xxe

import java.io.InputStream
import javax.xml.parsers.{DocumentBuilderFactory, SAXParserFactory}
import javax.xml.stream.XMLInputFactory
import scala.xml.XML

object Parsers {

  def parseDom(in: InputStream) = {
    val dbf = DocumentBuilderFactory.newInstance()
    // ruleid: scala-xml-external-entities
    val builder = dbf.newDocumentBuilder()
    builder.parse(in)
  }

  def parseInline(in: InputStream) = {
    // ruleid: scala-xml-external-entities
    DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in)
  }

  def parseScalaXml(body: String) = {
    val spf = SAXParserFactory.newInstance()
    // ruleid: scala-xml-external-entities
    val parser = spf.newSAXParser()
    XML.withSAXParser(parser).loadString(body)
  }

  def parseStax(in: InputStream) = {
    val xif = XMLInputFactory.newInstance()
    // ruleid: scala-xml-external-entities
    val reader = xif.createXMLStreamReader(in)
    reader.next()
  }

  // --- negatives ---

  def parseDomSafe(in: InputStream) = {
    val dbf = DocumentBuilderFactory.newInstance()
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    // ok: scala-xml-external-entities
    val builder = dbf.newDocumentBuilder()
    builder.parse(in)
  }

  def parseSaxSafe(body: String) = {
    val spf = SAXParserFactory.newInstance()
    spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    spf.setFeature("http://xml.org/sax/features/external-general-entities", false)
    // ok: scala-xml-external-entities
    val parser = spf.newSAXParser()
    XML.withSAXParser(parser).loadString(body)
  }

  def parseStaxSafe(in: InputStream) = {
    val xif = XMLInputFactory.newInstance()
    xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)
    // ok: scala-xml-external-entities
    val reader = xif.createXMLStreamReader(in)
    reader.next()
  }

  def parseHardened(in: InputStream) = {
    val dbf = DocumentBuilderFactory.newInstance()
    XmlSecurity.harden(dbf)
    // ok: scala-xml-external-entities
    dbf.newDocumentBuilder().parse(in)
  }
}

// --- Adversarial cases ---

object ExtraXml {
  def doctypeAllowedExplicitly(in: java.io.InputStream) = {
    val factory = DocumentBuilderFactory.newInstance()
    // ruleid: scala-xml-external-entities
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false)
    factory.newDocumentBuilder().parse(in)
  }

  def externalEntitiesOn(in: java.io.InputStream) = {
    val spf = SAXParserFactory.newInstance()
    // ruleid: scala-xml-external-entities
    spf.setFeature("http://xml.org/sax/features/external-general-entities", true)
    spf.newSAXParser().parse(in, handler)
  }

  def doctypeRefused(in: java.io.InputStream) = {
    val factory = DocumentBuilderFactory.newInstance()
    // ok: scala-xml-external-entities
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    // ok: scala-xml-external-entities
    factory.newDocumentBuilder().parse(in)
  }

  def externalEntitiesOff(in: java.io.InputStream) = {
    val spf = SAXParserFactory.newInstance()
    // ok: scala-xml-external-entities
    spf.setFeature("http://xml.org/sax/features/external-general-entities", false)
    spf.newSAXParser().parse(in, handler)
  }
}

object ExtraDocuments {
  // ok: scala-xml-external-entities
  def empty = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument()

  // ruleid: scala-xml-external-entities
  def parse(in: java.io.InputStream) = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in)
}

object ExtraReaders {
  def plain(input: InputSource, handler: ContentHandler): Unit = {
    val reader = XMLReaderFactory.createXMLReader()
    reader.setContentHandler(handler)
    // ruleid: scala-xml-external-entities
    reader.parse(input)
  }

  def hardened(input: InputSource, handler: ContentHandler): Unit = {
    val reader = XMLReaderFactory.createXMLReader()
    reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    reader.setContentHandler(handler)
    // ok: scala-xml-external-entities
    reader.parse(input)
  }
}

// --- A factory kept in a member and used from other methods ---

trait XmlDecoding {
  protected def saxFactory: javax.xml.parsers.SAXParserFactory

  def decode(source: org.xml.sax.InputSource): scala.xml.Elem = {
    val saxParser = saxFactory.newSAXParser()
    scala.xml.XML.loadXML(source, saxParser)
  }
}

object UnconfiguredFactoryMember extends XmlDecoding {
  // ruleid: scala-xml-external-entities
  override val saxFactory = javax.xml.parsers.SAXParserFactory.newInstance
}

object ConfiguredFactoryMember extends XmlDecoding {
  override val saxFactory = {
    // ok: scala-xml-external-entities
    val parserFactory = javax.xml.parsers.SAXParserFactory.newInstance
    parserFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    parserFactory.setFeature("http://xml.org/sax/features/external-general-entities", false)
    parserFactory
  }
}

class ConfiguredInConstructor extends XmlDecoding {
  // ok: scala-xml-external-entities
  override val saxFactory = javax.xml.parsers.SAXParserFactory.newInstance()
  saxFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
}
