# Annotated test file for elixir-regex-redos. Deliberately vulnerable: do not run.
defmodule Validators do
  def classic(value) do
    # ruleid: elixir-regex-redos
    Regex.match?(~r/^(a+)+$/, value)
  end

  def words(value) do
    # ruleid: elixir-regex-redos
    Regex.match?(~r{^(\w+\s?)*$}u, value)
  end

  def email(value) do
    # ruleid: elixir-regex-redos
    String.match?(value, ~r/^([a-zA-Z0-9_.-]+)*@example\.com$/i)
  end

  def strip(value) do
    # ruleid: elixir-regex-redos
    Regex.replace(~r/<!--(.|\s)*-->/, value, "")
  end

  def compiled(value) do
    # ruleid: elixir-regex-redos
    Regex.run(Regex.compile!("^(\\d*)*x"), value)
  end

  def domain(value) do
    # ok: elixir-regex-redos
    Regex.match?(~r/^([a-z0-9-]+\.)+[a-z]{2,}$/, value)
  end

  def separated(value) do
    # ok: elixir-regex-redos
    Regex.match?(~r/^(\w+\s+)*$/, value)
  end

  def possessive(value) do
    # ok: elixir-regex-redos
    Regex.match?(~r/^(\w++\s?)*$/, value)
  end

  def atomic(value) do
    # ok: elixir-regex-redos
    Regex.match?(~r/^(?>\w+\s?)*$/, value)
  end

  def nothing_after(value) do
    # ok: elixir-regex-redos
    Regex.scan(~r/(\d+)+/, value)
  end

  def dynamic(value, pattern) do
    # ok: elixir-regex-redos
    Regex.match?(Regex.compile!(pattern), value)
  end

  # A pattern quoted in a comment is not compiled: ~r/^(a+)+$/
  # ok: elixir-regex-redos
  def noop, do: :ok
end
