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
class Round5_java_regex_injection {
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
