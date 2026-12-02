# Annotated test file for elixir-regex-injection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.SearchController do
  use MyAppWeb, :controller

  def search(conn, %{"pattern" => pattern}) do
    # ruleid: elixir-regex-injection
    {:ok, re} = Regex.compile(pattern)
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end

  def prefix(conn, params) do
    # ruleid: elixir-regex-injection
    re = Regex.compile!("^" <> params["prefix"], "i")
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end

  def escaped(conn, %{"term" => term}) do
    # ok: elixir-regex-injection
    re = Regex.compile!("\\b" <> Regex.escape(term) <> "\\b", "i")
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end

  def constant(conn, _params) do
    # ok: elixir-regex-injection
    re = Regex.compile!("^[a-z]+$")
    json(conn, Enum.filter(MyApp.Words.all(), &Regex.match?(re, &1)))
  end
end
