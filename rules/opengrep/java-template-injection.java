// Annotated test file for java-template-injection. Deliberately vulnerable: do not run.
package com.example;

import com.hubspot.jinjava.Jinjava;
import freemarker.cache.StringTemplateLoader;
import freemarker.template.Configuration;
import freemarker.template.Template;
import groovy.text.SimpleTemplateEngine;
import io.pebbletemplates.pebble.PebbleEngine;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

@RestController
public class TemplateController {
    private final Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
    private final TemplateEngine templateEngine = new TemplateEngine();
    private final PebbleEngine pebble = new PebbleEngine.Builder().build();
    private final Jinjava jinjava = new Jinjava();
    private static final Map<String, String> VIEWS = Map.of("a", "views/a", "b", "views/b");

    @PostMapping("/preview")
    public String preview(@RequestBody String body) throws Exception {
        // ruleid: java-template-injection
        Template t = new Template("preview", new StringReader(body), cfg);
        StringWriter out = new StringWriter();
        t.process(Map.of(), out);
        return out.toString();
    }

    @GetMapping("/greet")
    public String greet(@RequestParam String name) throws Exception {
        String src = "<p>Hello " + name + "</p>";
        // ruleid: java-template-injection
        Template t = new Template("greet", src, cfg);
        return t.toString();
    }

    @GetMapping("/loader")
    public void loader(HttpServletRequest request) {
        StringTemplateLoader loader = new StringTemplateLoader();
        // ruleid: java-template-injection
        loader.putTemplate("custom", request.getParameter("tpl"));
    }

    @GetMapping("/thymeleaf")
    public String thymeleaf(@RequestParam String view) {
        Context ctx = new Context();
        // ruleid: java-template-injection
        return templateEngine.process(view, ctx);
    }

    @GetMapping("/pebble")
    public String pebble(@RequestParam("t") String tpl) throws Exception {
        StringWriter w = new StringWriter();
        // ruleid: java-template-injection
        pebble.getLiteralTemplate(tpl).evaluate(w);
        return w.toString();
    }

    @GetMapping("/jinjava")
    public String jinja(@RequestHeader("X-Template") String tpl) {
        // ruleid: java-template-injection
        return jinjava.render(tpl, Map.of());
    }

    @GetMapping("/groovy")
    public String groovy(@RequestParam String tpl) throws Exception {
        // ruleid: java-template-injection
        return new SimpleTemplateEngine().createTemplate(tpl).make(Map.of()).toString();
    }

    @GetMapping("/model")
    public String model(@RequestParam String name) throws Exception {
        Template t = new Template("greet", new StringReader("<p>Hello ${name}</p>"), cfg);
        StringWriter out = new StringWriter();
        // ok: java-template-injection
        t.process(Map.of("name", name), out);
        Context ctx = new Context();
        ctx.setVariable("name", name);
        // ok: java-template-injection
        return templateEngine.process("greeting", ctx);
    }

    @GetMapping("/mapped")
    public String mapped(@RequestParam String view) {
        String chosen = VIEWS.getOrDefault(view, "views/a");
        // ok: java-template-injection
        return templateEngine.process(chosen, new Context());
    }

    @GetMapping("/jinja-vars")
    public String jinjaVars(@RequestParam String name) {
        // ok: java-template-injection
        return jinjava.render("Hello {{ name }}", Map.of("name", name));
    }

    public String fromConfig(String templateText) throws Exception {
        // ok: java-template-injection
        return new Template("cfg", new StringReader(templateText), cfg).toString();
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_template_injection {
    void render(javax.servlet.http.HttpServletRequest req, freemarker.template.Configuration cfg, java.io.Writer out)
            throws Exception {
        String body = req.getParameter("body");
        // ruleid: java-template-injection
        freemarker.template.Template t = new freemarker.template.Template("t", new java.io.StringReader(body), cfg);
        java.util.Map<String, Object> model = new java.util.HashMap<>();
        model.put("body", body);
        // ok: java-template-injection
        cfg.getTemplate("fixed.ftl").process(model, out);
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class TemplateInjectionFlowController {
    private TemplateInjectionFlowService service;
    private Configuration cfg;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        TemplateInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody TemplateInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        TemplateInjectionFlowForm form = new TemplateInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-template-injection
        new Template("t", new java.io.StringReader(form.getValue()), cfg);
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-template-injection
        new Template("t", new java.io.StringReader(built), cfg);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-template-injection
        new Template("t", new java.io.StringReader(fixed), cfg);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        TemplateInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-template-injection
        new Template("t", new java.io.StringReader(record.getLabel()), cfg);
    }
}

class TemplateInjectionFlowService {
    private TemplateInjectionFlowDao dao;
    private TemplateInjectionFlowRepository repository;
    private Configuration cfg;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        TemplateInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-template-injection
        new Template("t", new java.io.StringReader(labelOf(record)), cfg);
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(TemplateInjectionFlowRecord record) throws Exception {
        // ok: java-template-injection
        new Template("t", new java.io.StringReader(record.getLabel()), cfg);
    }

    private String labelOf(TemplateInjectionFlowRecord record) {
        return record.getLabel();
    }

    TemplateInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-template-injection
        new Template("t", new java.io.StringReader(key), cfg);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-template-injection
        new Template("t", new java.io.StringReader(key), cfg);
        return repository.findByKey(key).getLabel();
    }

    void runForm(TemplateInjectionFlowForm form) throws Exception {
        // ruleid: java-template-injection
        new Template("t", new java.io.StringReader(form.getValue()), cfg);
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
        // ok: java-template-injection
        new Template("t", new java.io.StringReader(String.valueOf(n)), cfg);
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-template-injection
        new Template("t", new java.io.StringReader(v), cfg);
    }
}

class TemplateInjectionFlowDao {
    private Configuration cfg;

    void exec(String v) throws Exception {
        // ruleid: java-template-injection
        new Template("t", new java.io.StringReader(v), cfg);
    }
}

interface TemplateInjectionFlowRepository {
    TemplateInjectionFlowRecord findByKey(String key);
}

class TemplateInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class TemplateInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}

// --- Mustache, Handlebars, StringTemplate ---

class TemplateInjectionOtherEngines {
    @GetMapping("/handlebars")
    public String handlebars(@RequestParam String tpl, Handlebars handlebars) throws Exception {
        // ruleid: java-template-injection
        return handlebars.compileInline(tpl).apply(new HashMap<String, Object>());
    }

    @GetMapping("/mustache")
    public String mustache(@RequestParam String tpl, MustacheFactory factory) throws Exception {
        StringWriter out = new StringWriter();
        // ruleid: java-template-injection
        factory.compile(new StringReader(tpl), "inline").execute(out, new HashMap<String, Object>());
        return out.toString();
    }

    @GetMapping("/handlebars-named")
    public String handlebarsNamed(@RequestParam String name, Handlebars handlebars) throws Exception {
        Map<String, Object> model = new HashMap<>();
        model.put("name", name);
        // ok: java-template-injection
        return handlebars.compileInline("Hello {{name}}").apply(model);
    }
}
