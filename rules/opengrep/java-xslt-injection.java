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
class Extra_java_xslt_injection {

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

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class XsltInjectionFlowController {
    private XsltInjectionFlowService service;
    private TransformerFactory factory;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        XsltInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody XsltInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        XsltInjectionFlowForm form = new XsltInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(form.getValue())));
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(built)));
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(fixed)));
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        XsltInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(record.getLabel())));
    }
}

class XsltInjectionFlowService {
    private XsltInjectionFlowDao dao;
    private XsltInjectionFlowRepository repository;
    private TransformerFactory factory;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        XsltInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(labelOf(record))));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(XsltInjectionFlowRecord record) throws Exception {
        // ok: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(record.getLabel())));
    }

    private String labelOf(XsltInjectionFlowRecord record) {
        return record.getLabel();
    }

    XsltInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(key)));
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(key)));
        return repository.findByKey(key).getLabel();
    }

    void runForm(XsltInjectionFlowForm form) throws Exception {
        // ruleid: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(form.getValue())));
        String copy = form.getValue();
        dao.exec(copy);
    }

    String decorate(String v) {
        return v + "-suffix";
    }

    String fixedFor(String v) {
        return "constant";
    }

    void runNumber(String v) throws Exception {
        int n = Integer.parseInt(v);
        // ok: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(String.valueOf(n))));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(v)));
    }
}

class XsltInjectionFlowDao {
    private TransformerFactory factory;

    void exec(String v) throws Exception {
        // ruleid: java-xslt-injection
        factory.newTransformer(new StreamSource(new java.io.StringReader(v)));
    }
}

interface XsltInjectionFlowRepository {
    XsltInjectionFlowRecord findByKey(String key);
}

class XsltInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class XsltInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}
