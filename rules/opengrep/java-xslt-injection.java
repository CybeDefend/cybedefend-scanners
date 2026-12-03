// Annotated test file for java-xslt-injection. Deliberately vulnerable: do not run.
package com.example.xslt;

import java.io.StringReader;
import java.io.StringWriter;
import javax.servlet.http.HttpServletRequest;
import javax.xml.transform.Templates;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class ReportController {
    private final TransformerFactory factory = TransformerFactory.newInstance();

    @PostMapping("/render")
    public String render(@RequestBody String stylesheet, @RequestParam String xml) throws Exception {
        // ruleid: java-xslt-injection
        Transformer t = factory.newTransformer(new StreamSource(new StringReader(stylesheet)));
        StringWriter out = new StringWriter();
        t.transform(new StreamSource(new StringReader(xml)), new StreamResult(out));
        return out.toString();
    }

    @PostMapping("/upload")
    public Templates upload(@RequestParam("xsl") MultipartFile file) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        // ruleid: java-xslt-injection
        return tf.newTemplates(new StreamSource(file.getInputStream()));
    }

    public Transformer servlet(HttpServletRequest req) throws Exception {
        StreamSource xsl = new StreamSource(req.getInputStream());
        // ruleid: java-xslt-injection
        return TransformerFactory.newInstance().newTransformer(xsl);
    }

    public Transformer remote(HttpServletRequest req) throws Exception {
        String url = req.getParameter("stylesheet");
        // ruleid: java-xslt-injection
        return factory.newTransformer(new StreamSource(url));
    }

    @PostMapping("/data")
    public String userDataOnly(@RequestBody String xml) throws Exception {
        // ok: java-xslt-injection
        Transformer t = factory.newTransformer(new StreamSource(getClass().getResourceAsStream("/report.xsl")));
        StringWriter out = new StringWriter();
        t.transform(new StreamSource(new StringReader(xml)), new StreamResult(out));
        return out.toString();
    }

    public Transformer parameterized(@RequestParam String title) throws Exception {
        // ok: java-xslt-injection
        Transformer t = factory.newTransformer(new StreamSource("classpath:/templates/page.xsl"));
        t.setParameter("title", title);
        return t;
    }

    public Transformer identity(HttpServletRequest req) throws Exception {
        // ok: java-xslt-injection
        return factory.newTransformer();
    }

    public Transformer chosen(@RequestParam String theme) throws Exception {
        String path = "dark".equals(theme) ? "/xsl/dark.xsl" : "/xsl/light.xsl";
        // ok: java-xslt-injection
        return factory.newTransformer(new StreamSource(getClass().getResourceAsStream(path)));
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_xslt_injection {

    Object transform(javax.servlet.http.HttpServletRequest req) throws Exception {
        javax.xml.transform.TransformerFactory tf = javax.xml.transform.TransformerFactory.newInstance();
        // ruleid: java-xslt-injection
        return tf.newTransformer(new javax.xml.transform.stream.StreamSource(new java.io.StringReader(req.getParameter("xsl"))));
    }

    Object fixedStylesheet(javax.servlet.http.HttpServletRequest req) throws Exception {
        javax.xml.transform.TransformerFactory tf = javax.xml.transform.TransformerFactory.newInstance();
        // ok: java-xslt-injection
        return tf.newTransformer(new javax.xml.transform.stream.StreamSource(getClass().getResourceAsStream("/report.xsl")));
    }
}
