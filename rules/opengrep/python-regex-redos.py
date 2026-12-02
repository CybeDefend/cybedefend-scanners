# Annotated test file for python-regex-redos. Deliberately vulnerable: do not run.
import re
import re as regexp
from re import compile as rx_compile
import regex


def classic(value):
    # ruleid: python-regex-redos
    return re.match(r"^(a+)+$", value)


def words(value):
    # ruleid: python-regex-redos
    return re.fullmatch(r"^(\w+\s?)*$", value)


def escaped_non_raw(value):
    # ruleid: python-regex-redos
    return re.search("^(\\d*)*$", value)


def email_like(value):
    # ruleid: python-regex-redos
    pattern = re.compile(r"^([a-zA-Z0-9_.-]+)*@example\.com", re.IGNORECASE)
    return pattern.match(value)


def optional_separator(value):
    # ruleid: python-regex-redos
    return re.sub(r"(?:\s*\w+)*;", "", value)


def overlapping_alternation(value):
    # ruleid: python-regex-redos
    return re.findall(r"<!--(.|\s)*-->", value)


def named_group(value):
    # ruleid: python-regex-redos
    return re.match(r"(?P<word>[a-z]+,?)+\.", value)


def aliased(value):
    # ruleid: python-regex-redos
    return regexp.match(r"^(-?\d+)+x", value)


def imported_compile(value):
    # ruleid: python-regex-redos
    return rx_compile(r"^(.+)+:").match(value)


def regex_module(value):
    # ruleid: python-regex-redos
    return regex.match(r"^(\w+\s?)*$", value)


def regex_module_timeout(value):
    # ok: python-regex-redos
    return regex.match(r"^(\w+\s?)*$", value, timeout=0.5)


def domain(value):
    # The dot separator makes each repetition unambiguous.
    # ok: python-regex-redos
    return re.match(r"^([a-z0-9-]+\.)+[a-z]{2,}$", value)


def separated_words(value):
    # A mandatory separator between disjoint classes: linear.
    # ok: python-regex-redos
    return re.match(r"^(\w+\s+)*$", value)


def nothing_after(value):
    # With re.search and nothing after the group, the first attempt succeeds.
    # ok: python-regex-redos
    return re.search(r"(\d+)+", value)


def possessive(value):
    # ok: python-regex-redos
    return re.match(r"^(a++)+$", value)


def atomic(value):
    # ok: python-regex-redos
    return re.match(r"^(?>a+)+$", value)


def bounded(value):
    # ok: python-regex-redos
    return re.match(r"^(a{1,3}){1,3}$", value)


def prefix_alternation(value):
    # Each repetition is either "a" or "ab": no string has two parses.
    # ok: python-regex-redos
    return re.match(r"^(a|ab)*c$", value)


def dot_or_newline(value):
    # "." never matches a newline without re.DOTALL: disjoint branches.
    # ok: python-regex-redos
    return re.match(r"^(.|\n)*$", value)


def methods(value):
    # ok: python-regex-redos
    return re.match(r"^(GET|POST)+$", value)


def dynamic(value, pattern):
    # ok: python-regex-redos
    return re.match(pattern, value)


def compiled_object(value):
    regex_obj = re.compile(r"^\w+$")
    # ok: python-regex-redos
    return regex_obj.sub(r"(a+)+$", value)


# The text "(a+)+$" in a comment or string is not a pattern.
# ok: python-regex-redos
HELP = "avoid patterns such as (a+)+$ in validators"


def group_at_end(content):
    # Only closing parentheses follow the repeated group: nothing can force a backtrack.
    # ok: python-regex-redos
    return re.findall(r"@(([A-Za-z0-9]+[_.]?)+)", content)
