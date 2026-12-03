// Annotated test file for java-regex-redos. Deliberately vulnerable: do not run.
import java.util.regex.Pattern;

public class Validators {
    // ruleid: java-regex-redos
    private static final Pattern WORDS = Pattern.compile("^(\\w+\\s?)*$");

    // ruleid: java-regex-redos
    private static final Pattern EMAIL = Pattern.compile("^([a-zA-Z0-9_.-]+)*@example\\.com$", Pattern.CASE_INSENSITIVE);

    public boolean classic(String input) {
        // ruleid: java-regex-redos
        return input.matches("^(a+)+$");
    }

    public boolean staticMatches(String input) {
        // ruleid: java-regex-redos
        return Pattern.matches("(\\d*)*x", input);
    }

    public String strip(String input) {
        // ruleid: java-regex-redos
        return input.replaceAll("<!--(.|\\s)*-->", "");
    }

    public String[] parts(String input) {
        // ruleid: java-regex-redos
        return input.split("(?:\\s*\\w+)*;");
    }

    public boolean textBlock(String input) {
        // ruleid: java-regex-redos
        return Pattern.compile("""
            ^(.+)+:""").matcher(input).find();
    }

    public boolean domain(String input) {
        // ok: java-regex-redos
        return input.matches("^([a-z0-9-]+\\.)+[a-z]{2,}$");
    }

    public boolean separated(String input) {
        // ok: java-regex-redos
        return input.matches("^(\\w+\\s+)*$");
    }

    public boolean possessive(String input) {
        // ok: java-regex-redos
        return input.matches("^(\\w++\\s?)*$");
    }

    public boolean atomic(String input) {
        // ok: java-regex-redos
        return input.matches("^(?>\\w+\\s?)*$");
    }

    public boolean outerPossessive(String input) {
        // ok: java-regex-redos
        return input.matches("^(\\w+\\s?)*+$");
    }

    public boolean bounded(String input) {
        // ok: java-regex-redos
        return Pattern.compile("^(a{1,3}){1,3}$").matcher(input).matches();
    }

    public boolean find(String input) {
        // Nothing after the group: the first attempt of find() succeeds.
        // ok: java-regex-redos
        return Pattern.compile("(\\d+)+").matcher(input).find();
    }

    public String literalSplit(String input) {
        // ok: java-regex-redos
        return String.join(",", input.split("\\s*,\\s*"));
    }

    public boolean dynamic(String input, String pattern) {
        // ok: java-regex-redos
        return Pattern.compile(pattern).matcher(input).matches();
    }

    public boolean methods(String input) {
        // ok: java-regex-redos
        return input.matches("^(GET|POST)+$");
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_regex_redos {

    void patterns() {
        // ruleid: java-regex-redos
        java.util.regex.Pattern a = java.util.regex.Pattern.compile("^(\\w+\\s?)*$");
        // ok: java-regex-redos
        java.util.regex.Pattern b = java.util.regex.Pattern.compile("^[a-z0-9_-]{3,16}$");
    }
}
