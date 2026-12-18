// Annotated test file for java-http-response-splitting. Deliberately vulnerable: do not run.
package com.example.headers;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DownloadController {

    @GetMapping("/download")
    public void download(@RequestParam String name, HttpServletResponse resp) {
        // ruleid: java-http-response-splitting
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + name + "\"");
    }

    public void servlet(HttpServletRequest req, HttpServletResponse resp) {
        String lang = req.getParameter("lang");
        // ruleid: java-http-response-splitting
        resp.addHeader("Content-Language", lang);
    }

    public void cookie(HttpServletRequest req, HttpServletResponse resp) {
        String theme = req.getParameter("theme");
        // ruleid: java-http-response-splitting
        resp.addCookie(new Cookie("theme", theme));
    }

    @GetMapping("/echo")
    public void echo(@RequestHeader("X-Trace") String trace, HttpServletResponse resp) {
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", trace);
    }

    public void stripped(HttpServletRequest req, HttpServletResponse resp) {
        String lang = req.getParameter("lang").replaceAll("[\\r\\n]", "");
        // ok: java-http-response-splitting
        resp.setHeader("Content-Language", lang);
    }

    public void encoded(@RequestParam String name, HttpServletResponse resp) {
        String safe = URLEncoder.encode(name, StandardCharsets.UTF_8);
        // ok: java-http-response-splitting
        resp.setHeader("Content-Disposition", "attachment; filename*=UTF-8''" + safe);
    }

    public void springDisposition(@RequestParam String name, HttpServletResponse resp) {
        ContentDisposition cd = ContentDisposition.attachment().filename(name, StandardCharsets.UTF_8).build();
        // ok: java-http-response-splitting
        resp.setHeader(HttpHeaders.CONTENT_DISPOSITION, cd.toString());
    }

    public void numeric(@RequestParam int page, HttpServletResponse resp) {
        // ok: java-http-response-splitting
        resp.setHeader("X-Page", String.valueOf(page));
    }

    public void constant(HttpServletResponse resp) {
        // ok: java-http-response-splitting
        resp.setHeader("Cache-Control", "no-store");
    }

    public void location(@RequestParam String next, HttpServletResponse resp) {
        // Reported by java-open-redirect instead.
        // ok: java-http-response-splitting
        resp.setHeader("Location", next);
    }

    public void corsHeader(HttpServletRequest req, HttpServletResponse resp) {
        // Reported by java-cors-origin-reflection instead.
        // ok: java-http-response-splitting
        resp.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, req.getHeader("Origin"));
    }

    public void sessionValue(HttpServletRequest req, HttpServletResponse resp) {
        String tenant = (String) req.getSession().getAttribute("tenant");
        // ok: java-http-response-splitting
        resp.setHeader("X-Tenant", tenant);
    }

    public void validated(HttpServletRequest req, HttpServletResponse resp) {
        String size = req.getParameter("size");
        // ok: java-http-response-splitting
        resp.addCookie(new Cookie("iconSize", IconSizes.validateIconSize(size)));
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_http_response_splitting {
    void headers(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) {
        String t = req.getParameter("t");
        // ruleid: java-http-response-splitting
        resp.addHeader("X-Trace", t);
        // ruleid: java-http-response-splitting
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + t + "\"");
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", t.replaceAll("[\r\n]", ""));
        // ok: java-http-response-splitting
        resp.setIntHeader("X-Count", Integer.parseInt(t));
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", "constant");
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class HttpResponseSplittingFlowController {
    private HttpResponseSplittingFlowService service;
    private HttpServletResponse resp;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        HttpResponseSplittingFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody HttpResponseSplittingFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        HttpResponseSplittingFlowForm form = new HttpResponseSplittingFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-http-response-splitting
        resp.setHeader("X-Trace", form.getValue());
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", built);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", fixed);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        HttpResponseSplittingFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", record.getLabel());
    }
}

class HttpResponseSplittingFlowService {
    private HttpResponseSplittingFlowDao dao;
    private HttpResponseSplittingFlowRepository repository;
    private HttpServletResponse resp;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        HttpResponseSplittingFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", labelOf(record));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(HttpResponseSplittingFlowRecord record) throws Exception {
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", record.getLabel());
    }

    private String labelOf(HttpResponseSplittingFlowRecord record) {
        return record.getLabel();
    }

    HttpResponseSplittingFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", key);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", key);
        return repository.findByKey(key).getLabel();
    }

    void runForm(HttpResponseSplittingFlowForm form) throws Exception {
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", form.getValue());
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
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", String.valueOf(n));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", v);
    }
}

class HttpResponseSplittingFlowDao {
    private HttpServletResponse resp;

    void exec(String v) throws Exception {
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", v);
    }
}

interface HttpResponseSplittingFlowRepository {
    HttpResponseSplittingFlowRecord findByKey(String key);
}

class HttpResponseSplittingFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class HttpResponseSplittingFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}
