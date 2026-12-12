// Annotated test file for java-regex-injection. Deliberately vulnerable: do not run.
package com.example.regex;

import java.nio.file.FileSystems;
import java.nio.file.PathMatcher;
import java.nio.file.Paths;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import org.apache.commons.lang3.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SearchController {
    private List<String> names;
    private static final String SEPARATOR = "\\s*,\\s*";

    @GetMapping("/search")
    public List<String> search(@RequestParam("q") String q) {
        // ruleid: java-regex-injection
        Pattern p = Pattern.compile(q, Pattern.CASE_INSENSITIVE);
        return names.stream().filter(n -> p.matcher(n).find()).collect(Collectors.toList());
    }

    @GetMapping("/prefix/{prefix}")
    public boolean prefix(@PathVariable String prefix, @RequestParam String name) {
        String pattern = "^" + prefix + ".*";
        // ruleid: java-regex-injection
        return name.matches(pattern);
    }

    @GetMapping("/mask")
    public String mask(@RequestHeader("X-Mask") String mask, @RequestParam String text) {
        // ruleid: java-regex-injection
        return text.replaceAll(mask, "***");
    }

    @GetMapping("/split")
    public String[] split(@RequestParam String sep, @RequestParam String text) {
        // ruleid: java-regex-injection
        return text.split(sep);
    }

    @GetMapping("/static")
    public boolean staticMatch(@RequestParam String expr, @RequestParam String text) {
        // ruleid: java-regex-injection
        return Pattern.matches("(" + expr + ")+$", text);
    }

    public boolean servlet(HttpServletRequest request) {
        String filter = request.getParameter("filter");
        StringBuilder sb = new StringBuilder("^");
        sb.append(filter);
        // ruleid: java-regex-injection
        return Pattern.compile(sb.toString()).matcher("abc").matches();
    }

    // --- negatives ---

    @GetMapping("/quoted")
    public List<String> quoted(@RequestParam("q") String q) {
        // ok: java-regex-injection
        Pattern p = Pattern.compile(Pattern.quote(q), Pattern.CASE_INSENSITIVE);
        return names.stream().filter(n -> p.matcher(n).find()).collect(Collectors.toList());
    }

    @GetMapping("/quoted-concat")
    public boolean quotedConcat(@RequestParam String word, @RequestParam String text) {
        // ok: java-regex-injection
        return text.matches(".*\\b" + Pattern.quote(word) + "\\b.*");
    }

    @GetMapping("/literal")
    public boolean literalFlag(@RequestParam String q, @RequestParam String text) {
        // ok: java-regex-injection
        return Pattern.compile(q, Pattern.LITERAL | Pattern.CASE_INSENSITIVE).matcher(text).find();
    }

    @GetMapping("/subject")
    public boolean subjectOnly(@RequestParam String text) {
        // The request value is the text being matched, not the pattern.
        // ok: java-regex-injection
        return text.matches("^[a-z]{1,32}$");
    }

    @GetMapping("/split-constant")
    public String[] splitConstant(@RequestParam String csv) {
        // ok: java-regex-injection
        return csv.split(SEPARATOR);
    }

    @GetMapping("/commons")
    public String[] commons(@RequestParam String csv) {
        // StringUtils.split splits on literal characters.
        // ok: java-regex-injection
        return StringUtils.split(csv, ",");
    }

    @GetMapping("/glob")
    public boolean glob(@RequestParam String file) {
        PathMatcher matcher = FileSystems.getDefault().getPathMatcher("glob:*.txt");
        // ok: java-regex-injection
        return matcher.matches(Paths.get(file));
    }

    @GetMapping("/contains")
    public boolean contains(@RequestParam String q, @RequestParam String text) {
        // ok: java-regex-injection
        return text.contains(q) || text.replace(q, "").isEmpty();
    }

    @GetMapping("/number")
    public boolean number(@RequestParam int digits, @RequestParam String text) {
        // ok: java-regex-injection
        return text.matches("\\d{" + digits + "}");
    }

    public boolean internal(String configured, String text) {
        // ok: java-regex-injection
        return Pattern.compile(configured).matcher(text).find();
    }
}

@Path("/jaxrs")
class JaxRsResource {
    @GET
    public boolean filter(@QueryParam("pattern") String pattern, @QueryParam("text") String text) {
        // ruleid: java-regex-injection
        return Pattern.compile(pattern).matcher(text).find();
    }

    @GET
    public boolean safe(@QueryParam("pattern") String pattern, @QueryParam("text") String text) {
        // ok: java-regex-injection
        return Pattern.compile(Pattern.quote(pattern)).matcher(text).find();
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_regex_injection {
    void patterns(javax.servlet.http.HttpServletRequest req, String text) {
        String re = req.getParameter("re");
        // ruleid: java-regex-injection
        boolean a = text.matches(re);
        // ruleid: java-regex-injection
        java.util.regex.Pattern p = java.util.regex.Pattern.compile(".*" + re + ".*");
        // ok: java-regex-injection
        java.util.regex.Pattern q = java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(re));
        // ok: java-regex-injection
        java.util.regex.Pattern r = java.util.regex.Pattern.compile(re, java.util.regex.Pattern.LITERAL);
        // ok: java-regex-injection
        boolean s = re.matches("[a-z]+");
        // ok: java-regex-injection
        String[] t = re.split(",");
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class RegexInjectionFlowController {
    private RegexInjectionFlowService service;
    

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        RegexInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody RegexInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        RegexInjectionFlowForm form = new RegexInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-regex-injection
        Pattern.compile(form.getValue());
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-regex-injection
        Pattern.compile(built);
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-regex-injection
        Pattern.compile(fixed);
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        RegexInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-regex-injection
        Pattern.compile(record.getLabel());
    }
}

class RegexInjectionFlowService {
    private RegexInjectionFlowDao dao;
    private RegexInjectionFlowRepository repository;
    

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        RegexInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-regex-injection
        Pattern.compile(labelOf(record));
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(RegexInjectionFlowRecord record) throws Exception {
        // ok: java-regex-injection
        Pattern.compile(record.getLabel());
    }

    private String labelOf(RegexInjectionFlowRecord record) {
        return record.getLabel();
    }

    RegexInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-regex-injection
        Pattern.compile(key);
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-regex-injection
        Pattern.compile(key);
        return repository.findByKey(key).getLabel();
    }

    void runForm(RegexInjectionFlowForm form) throws Exception {
        // ruleid: java-regex-injection
        Pattern.compile(form.getValue());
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
        // ok: java-regex-injection
        Pattern.compile(String.valueOf(n));
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-regex-injection
        Pattern.compile(v);
    }
}

class RegexInjectionFlowDao {
    

    void exec(String v) throws Exception {
        // ruleid: java-regex-injection
        Pattern.compile(v);
    }
}

interface RegexInjectionFlowRepository {
    RegexInjectionFlowRecord findByKey(String key);
}

class RegexInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class RegexInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}
