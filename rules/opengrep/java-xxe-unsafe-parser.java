// Annotated test file for java-xxe-unsafe-parser. Deliberately vulnerable: do not run.
package com.example.xml;

import java.io.InputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamSource;
import org.dom4j.io.SAXReader;
import org.jdom2.input.SAXBuilder;
import org.w3c.dom.Document;

public class XmlParsers {

    public Document dom(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        // ruleid: java-xxe-unsafe-parser
        DocumentBuilder db = dbf.newDocumentBuilder();
        return db.parse(in);
    }

    public Document chained(InputStream in) throws Exception {
        // ruleid: java-xxe-unsafe-parser
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }

    public void sax(InputStream in) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        // ruleid: java-xxe-unsafe-parser
        SAXParser parser = spf.newSAXParser();
        parser.parse(in, new org.xml.sax.helpers.DefaultHandler());
    }

    public XMLStreamReader stax(InputStream in) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newFactory();
        // ruleid: java-xxe-unsafe-parser
        return xif.createXMLStreamReader(in);
    }

    public Transformer xslt(InputStream xsl) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        // ruleid: java-xxe-unsafe-parser
        return tf.newTransformer(new StreamSource(xsl));
    }

    public Object dom4j(InputStream in) throws Exception {
        SAXReader reader = new SAXReader();
        // ruleid: java-xxe-unsafe-parser
        return reader.read(in);
    }

    public Object jdom(InputStream in) throws Exception {
        // ruleid: java-xxe-unsafe-parser
        return new SAXBuilder().build(in);
    }

    // --- negatives ---

    public Document domSafe(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: java-xxe-unsafe-parser
        return dbf.newDocumentBuilder().parse(in);
    }

    public Document domSecureProcessing(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        // ok: java-xxe-unsafe-parser
        return dbf.newDocumentBuilder().parse(in);
    }

    public Document domHardenedByHelper(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        XmlSecurity.harden(dbf);
        // ok: java-xxe-unsafe-parser
        return dbf.newDocumentBuilder().parse(in);
    }

    public void saxSafe(InputStream in) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        // ok: java-xxe-unsafe-parser
        spf.newSAXParser().parse(in, new org.xml.sax.helpers.DefaultHandler());
    }

    public XMLStreamReader staxSafe(InputStream in) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        // ok: java-xxe-unsafe-parser
        return xif.createXMLStreamReader(in);
    }

    public Transformer xsltSafe(InputStream xsl) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        // ok: java-xxe-unsafe-parser
        return tf.newTransformer(new StreamSource(xsl));
    }

    public Object dom4jSafe(InputStream in) throws Exception {
        SAXReader reader = new SAXReader();
        reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: java-xxe-unsafe-parser
        return reader.read(in);
    }

    public Document injectedFactory(DocumentBuilderFactory configured, InputStream in) throws Exception {
        // ok: java-xxe-unsafe-parser
        return configured.newDocumentBuilder().parse(in);
    }
    public String identity(Document doc) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        // ok: java-xxe-unsafe-parser
        Transformer t = tf.newTransformer();
        java.io.StringWriter w = new java.io.StringWriter();
        t.transform(new javax.xml.transform.dom.DOMSource(doc), new javax.xml.transform.stream.StreamResult(w));
        return w.toString();
    }

}
