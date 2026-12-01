// Annotated test file for java-xpath-injection. Deliberately vulnerable: do not run.
package com.example.xpath;

import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpression;
import javax.xml.xpath.XPathFactory;
import org.springframework.web.bind.annotation.RequestParam;
import org.w3c.dom.Document;

public class XmlUserStore {
    private Document users;

    public Object login(HttpServletRequest req) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//user[name='" + req.getParameter("name") + "' and pass='" + req.getParameter("pass") + "']";
        // ruleid: java-xpath-injection
        return xpath.evaluate(expr, users, XPathConstants.NODE);
    }

    public Object compile(@RequestParam String id) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ruleid: java-xpath-injection
        XPathExpression e = xpath.compile("/orders/order[@id='" + id + "']");
        return e.evaluate(users);
    }

    public Object chained(@RequestParam("q") String q, XPathFactory factory) throws Exception {
        // ruleid: java-xpath-injection
        return factory.newXPath().evaluate("//item[title='" + q + "']", users);
    }

    // --- negatives ---

    public Object constant(@RequestParam String id) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        xpath.setXPathVariableResolver(name -> id);
        // ok: java-xpath-injection
        return xpath.evaluate("/orders/order[@id=$id]", users);
    }

    public Object numeric(@RequestParam String idx) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ok: java-xpath-injection
        return xpath.evaluate("/orders/order[" + Integer.parseInt(idx) + "]", users);
    }

    public Object notXPath(@RequestParam String regex) {
        // ok: java-xpath-injection
        return java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(regex));
    }

    public Object dom4j(@RequestParam String sku, org.dom4j.Document catalog) {
        // ruleid: java-xpath-injection
        return catalog.selectNodes("//product[@sku='" + sku + "']");
    }

    public Object dom4jConstant(org.dom4j.Document catalog) {
        // ok: java-xpath-injection
        return catalog.selectNodes("//product[@active='true']");
    }

}
