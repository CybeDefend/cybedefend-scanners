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
