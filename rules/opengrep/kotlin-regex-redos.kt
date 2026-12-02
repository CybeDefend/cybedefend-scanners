// Annotated test file for kotlin-regex-redos. Deliberately vulnerable: do not run.
import java.util.regex.Pattern

// ruleid: kotlin-regex-redos
private val WORDS = Regex("^(\\w+\\s?)*$")

// ruleid: kotlin-regex-redos
private val EMAIL = Regex("""^([a-zA-Z0-9_.-]+)*@example\.com$""", RegexOption.IGNORE_CASE)

fun classic(input: String): Boolean {
    // ruleid: kotlin-regex-redos
    return "^(a+)+$".toRegex().matches(input)
}

fun javaPattern(input: String): Boolean {
    // ruleid: kotlin-regex-redos
    return Pattern.compile("(\\d*)*x").matcher(input).find()
}

fun strip(input: String): String {
    // ruleid: kotlin-regex-redos
    return input.replace(Regex("<!--(.|\\s)*-->"), "")
}

fun toPattern(input: String): Boolean {
    // ruleid: kotlin-regex-redos
    return """^(?:\s*\w+)*;""".toPattern().matcher(input).find()
}

fun domain(input: String): Boolean {
    // ok: kotlin-regex-redos
    return Regex("^([a-z0-9-]+\\.)+[a-z]{2,}$").matches(input)
}

fun separated(input: String): Boolean {
    // ok: kotlin-regex-redos
    return Regex("^(\\w+\\s+)*$").matches(input)
}

fun possessive(input: String): Boolean {
    // ok: kotlin-regex-redos
    return Regex("^(\\w++\\s?)*$").matches(input)
}

fun atomic(input: String): Boolean {
    // ok: kotlin-regex-redos
    return Regex("^(?>\\w+\\s?)*$").matches(input)
}

fun bounded(input: String): Boolean {
    // ok: kotlin-regex-redos
    return Regex("^(a{1,3}){1,3}$").matches(input)
}

fun template(input: String, name: String): Boolean {
    // A string template is not a constant pattern.
    // ok: kotlin-regex-redos
    return Regex("^(${name})$").matches(input)
}

fun literalSplit(input: String): List<String> {
    // Kotlin's String.split(String) splits on the literal text, not a regex.
    // ok: kotlin-regex-redos
    return input.split("(a+)+$")
}

fun fromArgument(input: String, pattern: String): Boolean {
    // ok: kotlin-regex-redos
    return pattern.toRegex().matches(input)
}
