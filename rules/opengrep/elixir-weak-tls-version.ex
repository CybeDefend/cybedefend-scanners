# Annotated test file for elixir-weak-tls-version. Deliberately vulnerable: do not run.
defmodule MyApp.Legacy do
  def connect(host) do
    # ruleid: elixir-weak-tls-version
    :ssl.connect(String.to_charlist(host), 443, versions: [:"tlsv1.2", :"tlsv1.1"], verify: :verify_peer)
  end

  def opts do
    # ruleid: elixir-weak-tls-version
    [{:versions, [:tlsv1]}, {:verify, :verify_peer}]
  end

  def finch do
    {Finch,
     name: MyFinch,
     pools: %{
       default: [
         # ruleid: elixir-weak-tls-version
         conn_opts: [transport_opts: [versions: [:sslv3, :"tlsv1.2"]]]
       ]
     }}
  end

  def modern(host) do
    # ok: elixir-weak-tls-version
    :ssl.connect(String.to_charlist(host), 443, versions: [:"tlsv1.2", :"tlsv1.3"], verify: :verify_peer)
  end

  def unrelated do
    # ok: elixir-weak-tls-version
    [versions: [:v1, :v2]]
  end

  def cowboy do
    # ruleid: elixir-weak-tls-version
    [port: 443, cipher_suite: :compatible, versions: [:"tlsv1.2", :"tlsv1.1", :tlsv1]]
  end

  def repo_ssl do
    # ok: elixir-weak-tls-version
    [ssl: true, ssl_opts: [versions: [:"tlsv1.3"], verify: :verify_peer]]
  end

  def app_versions do
    # ok: elixir-weak-tls-version
    [versions: ["1.0.0", "1.1.0"]]
  end
end
