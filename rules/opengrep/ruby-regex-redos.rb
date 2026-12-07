# Annotated test file for ruby-regex-redos. Deliberately vulnerable: do not run.

class Validators
  def classic(value)
    # ruleid: ruby-regex-redos
    value.match?(/^(a+)+$/)
  end

  def words(value)
    # ruleid: ruby-regex-redos
    value =~ /\A(\w+\s?)*\z/i
  end

  def percent_r(value)
    # ruleid: ruby-regex-redos
    value.match?(%r{\A([a-zA-Z0-9_./-]+)*@example\.com\z})
  end

  def strip(value)
    # ruleid: ruby-regex-redos
    value.gsub(/<!--(.|\s)*-->/, "")
  end

  def constructed(value)
    # ruleid: ruby-regex-redos
    Regexp.new("^(\\d*)*x").match?(value)
  end

  def with_timeout(value)
    # ok: ruby-regex-redos
    Regexp.new("^(\\d*)*x", timeout: 1.0).match?(value)
  end

  def domain(value)
    # ok: ruby-regex-redos
    value.match?(/\A([a-z0-9-]+\.)+[a-z]{2,}\z/)
  end

  def separated(value)
    # ok: ruby-regex-redos
    value.match?(/\A(\w+\s+)*\z/)
  end

  def possessive(value)
    # ok: ruby-regex-redos
    value.match?(/\A(\w++\s?)*\z/)
  end

  def atomic(value)
    # ok: ruby-regex-redos
    value.match?(/\A(?>\w+\s?)*\z/)
  end

  def nothing_after(value)
    # ok: ruby-regex-redos
    value.scan(/(\d+)+/)
  end

  def dynamic(value, pattern)
    # ok: ruby-regex-redos
    Regexp.new(pattern).match?(value)
  end

  # ok: ruby-regex-redos
  HELP = "avoid patterns such as (a+)+$ in validators"
end

class Indexer
  # Only closing parentheses follow the repeated group: nothing can force a backtrack.
  # ok: ruby-regex-redos
  PARSE = /(([0-9]+[A-D]?,?)+)/
end

# A repeated group of a negated class followed by a dot that the class
# does not exclude (shape seen in a real advisory on an e-mail validator).
# ruleid: ruby-regex-redos
LOOSE_EMAIL = /\A[^@\s]+@([^@\s]+\.)+[^@\s]+\z/
# The class excludes the dot: each label can be consumed in one way only.
# ok: ruby-regex-redos
STRICT_EMAIL = /\A[^@\s]+@([^@\s.]+\.)+[^@\s.]+\z/
