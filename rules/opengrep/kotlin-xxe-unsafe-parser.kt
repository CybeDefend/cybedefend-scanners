// Annotated test file for kotlin-xxe-unsafe-parser. Deliberately vulnerable: do not run.
package com.example.xxe

import java.io.InputStream
import java.io.StringReader
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.SAXParserFactory
import javax.xml.stream.XMLInputFactory
import javax.xml.transform.TransformerFactory
import javax.xml.transform.stream.StreamSource
import org.dom4j.io.SAXReader
import org.jdom2.input.SAXBuilder
import org.xml.sax.helpers.DefaultHandler

class XmlImport {

    fun parseDom(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = true
        // ruleid: kotlin-xxe-unsafe-parser
        val builder = factory.newDocumentBuilder()
        return builder.parse(input)
    }

    fun parseInline(input: InputStream): org.w3c.dom.Document {
        // ruleid: kotlin-xxe-unsafe-parser
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input)
    }

    fun parseApplyOnlyNamespaces(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        // ruleid: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseExpandOnly(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance()
        // Turning off entity reference expansion alone does not stop external DTD loading.
        factory.isExpandEntityReferences = false
        // ruleid: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseSax(input: InputStream) {
        val spf = SAXParserFactory.newInstance()
        // ruleid: kotlin-xxe-unsafe-parser
        spf.newSAXParser().parse(input, DefaultHandler())
    }

    fun parseStax(xml: String) {
        val xif = XMLInputFactory.newInstance()
        // ruleid: kotlin-xxe-unsafe-parser
        val reader = xif.createXMLStreamReader(StringReader(xml))
    }

    fun parseStaxInline(xml: String) {
        // ruleid: kotlin-xxe-unsafe-parser
        val reader = XMLInputFactory.newFactory().createXMLEventReader(StringReader(xml))
    }

    fun transform(xsl: InputStream) {
        val tf = TransformerFactory.newInstance()
        // ruleid: kotlin-xxe-unsafe-parser
        val t = tf.newTransformer(StreamSource(xsl))
    }

    fun dom4j(input: InputStream) {
        // ruleid: kotlin-xxe-unsafe-parser
        val doc = SAXReader().read(input)
    }

    fun jdom(input: InputStream) {
        val builder = SAXBuilder()
        // ruleid: kotlin-xxe-unsafe-parser
        val doc = builder.build(input)
    }

    // --- negatives ---

    fun parseDomSafe(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        // ok: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseDomApplySafe(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }
        // ok: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseChainSafe(input: InputStream): org.w3c.dom.Document {
        // ok: kotlin-xxe-unsafe-parser
        return DocumentBuilderFactory.newInstance().apply {
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        }.newDocumentBuilder().parse(input)
    }

    fun parseAttributeSafe(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance()
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        // ok: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseHelper(input: InputStream): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance()
        hardenFactory(factory)
        // ok: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseSecureFactory(input: InputStream): org.w3c.dom.Document {
        val factory = XmlSecurity.newSecureDocumentBuilderFactory()
        // ok: kotlin-xxe-unsafe-parser
        return factory.newDocumentBuilder().parse(input)
    }

    fun parseSaxSafe(input: InputStream) {
        val spf = SAXParserFactory.newInstance()
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false)
        // ok: kotlin-xxe-unsafe-parser
        spf.newSAXParser().parse(input, DefaultHandler())
    }

    fun parseStaxSafe(xml: String) {
        val xif = XMLInputFactory.newInstance()
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        // ok: kotlin-xxe-unsafe-parser
        val reader = xif.createXMLStreamReader(StringReader(xml))
    }

    fun parseStaxApplySafe(xml: String) {
        val xif = XMLInputFactory.newInstance().apply {
            setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)
        }
        // ok: kotlin-xxe-unsafe-parser
        val reader = xif.createXMLStreamReader(StringReader(xml))
    }

    fun identityTransform() {
        // ok: kotlin-xxe-unsafe-parser
        val t = TransformerFactory.newInstance().newTransformer()
    }

    fun transformSafe(xsl: InputStream) {
        val tf = TransformerFactory.newInstance()
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")
        // ok: kotlin-xxe-unsafe-parser
        val t = tf.newTransformer(StreamSource(xsl))
    }

    fun dom4jSafe(input: InputStream) {
        val reader = SAXReader()
        reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        // ok: kotlin-xxe-unsafe-parser
        val doc = reader.read(input)
    }

    fun factoryOnly(): DocumentBuilderFactory {
        // ok: kotlin-xxe-unsafe-parser
        return DocumentBuilderFactory.newInstance()
    }

    private fun hardenFactory(f: DocumentBuilderFactory) {
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    }
}

object XmlSecurity {
    fun newSecureDocumentBuilderFactory(): DocumentBuilderFactory {
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        return factory
    }
}

// --- Adversarial cases ---

fun round5DoctypeAllowedExplicitly(input: InputStream): Document {
    val factory = DocumentBuilderFactory.newInstance()
    // ruleid: kotlin-xxe-unsafe-parser
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false)
    return factory.newDocumentBuilder().parse(input)
}

fun round5ExternalEntitiesOn(input: InputStream) {
    val factory = SAXParserFactory.newInstance()
    // ruleid: kotlin-xxe-unsafe-parser
    factory.setFeature("http://xml.org/sax/features/external-general-entities", true)
    factory.newSAXParser().parse(input, handler)
}

fun round5StaxExternalEntitiesOn(input: InputStream): XMLStreamReader {
    val factory = XMLInputFactory.newInstance()
    // ruleid: kotlin-xxe-unsafe-parser
    factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, true)
    return factory.createXMLStreamReader(input)
}

fun round5UnrelatedFeatureOnly(input: InputStream): Document {
    val factory = DocumentBuilderFactory.newInstance()
    factory.setFeature("http://xml.org/sax/features/namespaces", true)
    // Any setFeature call is taken as a hardening step.
    // todoruleid: kotlin-xxe-unsafe-parser
    return factory.newDocumentBuilder().parse(input)
}

fun round5DoctypeRefused(input: InputStream): Document {
    val factory = DocumentBuilderFactory.newInstance()
    // ok: kotlin-xxe-unsafe-parser
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    // ok: kotlin-xxe-unsafe-parser
    return factory.newDocumentBuilder().parse(input)
}

fun round5ExternalEntitiesOff(input: InputStream) {
    val factory = SAXParserFactory.newInstance()
    // ok: kotlin-xxe-unsafe-parser
    factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
    // ok: kotlin-xxe-unsafe-parser
    factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
    factory.newSAXParser().parse(input, handler)
}

fun round5EmptyDocument(): Document {
    // ok: kotlin-xxe-unsafe-parser
    return DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument()
}

fun round5ParseInline(input: InputStream): Document {
    // ruleid: kotlin-xxe-unsafe-parser
    return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input)
}

fun round5XmlReader(input: InputSource, handler: ContentHandler) {
    val reader = XMLReaderFactory.createXMLReader()
    reader.contentHandler = handler
    // ruleid: kotlin-xxe-unsafe-parser
    reader.parse(input)
}

fun round5XmlReaderHardened(input: InputSource, handler: ContentHandler) {
    val reader = XMLReaderFactory.createXMLReader()
    reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    reader.contentHandler = handler
    // ok: kotlin-xxe-unsafe-parser
    reader.parse(input)
}
