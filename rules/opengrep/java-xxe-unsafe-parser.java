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

// Fully qualified factories, var declarations, setFeature calls that do not protect.
class Extra_java_xxe_unsafe_parser {
    Object fqn(String xml) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        // ruleid: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(xml);
    }

    Object fqnStax(java.io.Reader in) throws Exception {
        var xif = javax.xml.stream.XMLInputFactory.newInstance();
        // ruleid: java-xxe-unsafe-parser
        return xif.createXMLStreamReader(in);
    }

    Object fqnSax(java.io.InputStream in, org.xml.sax.helpers.DefaultHandler h) throws Exception {
        // ruleid: java-xxe-unsafe-parser
        javax.xml.parsers.SAXParser p = javax.xml.parsers.SAXParserFactory.newInstance().newSAXParser();
        p.parse(in, h);
        return h;
    }

    Object unrelatedFeature(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://xml.org/sax/features/namespaces", true);
        // Any setFeature call is taken as hardening: telling features apart across try blocks is not reliable.
        // todoruleid: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(in);
    }

    Object doctypeExplicitlyAllowed(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        // ruleid: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(in);
    }

    Object entitiesExplicitlyEnabled(java.io.InputStream in) throws Exception {
        SAXReader reader = new SAXReader();
        reader.setFeature("http://xml.org/sax/features/external-general-entities", true);
        // ruleid: java-xxe-unsafe-parser
        return reader.read(in);
    }

    Object fqnSafe(String xml) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(xml);
    }

    Object entitiesDisabled(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://xml.org/sax/features/namespaces", true);
        f.setFeature("http://xml.org/sax/features/external-general-entities", false);
        f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        // ok: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(in);
    }

    Object featureNamedByConstant(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://xml.org/sax/features/validation", false);
        f.setFeature(XmlFeatures.DISALLOW_DOCTYPE, true);
        // ok: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(in);
    }

    Object featureFromLocalConstant(java.io.InputStream in) throws Exception {
        final String disallow = "http://apache.org/xml/features/disallow-doctype-decl";
        SAXParserFactory f = SAXParserFactory.newInstance();
        f.setFeature(disallow, true);
        // ok: java-xxe-unsafe-parser
        return f.newSAXParser();
    }

    Object protectedInOneBranchOnly(java.io.Reader in, boolean strict) throws Exception {
        var xif = XMLInputFactory.newInstance();
        if (strict) {
            xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        }
        // The protection is applied on one path only: the rule does not follow conditions.
        // todoruleid: java-xxe-unsafe-parser
        return xif.createXMLStreamReader(in);
    }

    Object unrelatedFactory(String xml) throws Exception {
        // ok: java-xxe-unsafe-parser
        return WidgetBuilderFactory.newInstance().newDocumentBuilder();
    }

    void xmlReaderDefault(org.xml.sax.InputSource source, org.xml.sax.ContentHandler handler) throws Exception {
        XMLReader reader = XMLReaderFactory.createXMLReader();
        reader.setContentHandler(handler);
        // ruleid: java-xxe-unsafe-parser
        reader.parse(source);
    }

    void xmlReaderHardened(org.xml.sax.InputSource source, org.xml.sax.ContentHandler handler) throws Exception {
        XMLReader reader = XMLReaderFactory.createXMLReader();
        reader.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        reader.setFeature("http://xml.org/sax/features/external-general-entities", false);
        reader.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        reader.setContentHandler(handler);
        // ok: java-xxe-unsafe-parser
        reader.parse(source);
    }

    Object protectedBeforeBranch(java.io.Reader in, boolean pretty) throws Exception {
        var xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        if (pretty) {
            xif.setProperty(XMLInputFactory.IS_COALESCING, true);
        }
        // ok: java-xxe-unsafe-parser
        return xif.createXMLStreamReader(in);
    }

    Object hardenedInsideTry(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        try {
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException(e);
        }
        // ok: java-xxe-unsafe-parser
        return f.newDocumentBuilder().parse(in);
    }
}

// --- A JAXP implementation instantiated directly ---
class XxeDirectImplementation {
    public String transform(String xsl, String xml) throws Exception {
        TransformerFactory tfactory = new net.sf.saxon.TransformerFactoryImpl();
        // ruleid: java-xxe-unsafe-parser
        Transformer transformer = tfactory.newTransformer(new StreamSource(new StringReader(xsl)));
        StringWriter writer = new StringWriter();
        transformer.transform(new StreamSource(new StringReader(xml)), new StreamResult(writer));
        return writer.toString();
    }

    public String transformHardened(String xsl, String xml) throws Exception {
        TransformerFactory tfactory = new net.sf.saxon.TransformerFactoryImpl();
        tfactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        tfactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tfactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        // ok: java-xxe-unsafe-parser
        Transformer transformer = tfactory.newTransformer(new StreamSource(new StringReader(xsl)));
        StringWriter writer = new StringWriter();
        transformer.transform(new StreamSource(new StringReader(xml)), new StreamResult(writer));
        return writer.toString();
    }
}
