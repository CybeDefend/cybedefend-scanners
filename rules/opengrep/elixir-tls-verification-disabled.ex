# Annotated test file for elixir-tls-verification-disabled. Deliberately vulnerable: do not run.
defmodule MyApp.Clients do
  def raw_ssl(host) do
    # ruleid: elixir-tls-verification-disabled
    :ssl.connect(String.to_charlist(host), 443, verify: :verify_none)
  end

  def tuple_opts(host) do
    # ruleid: elixir-tls-verification-disabled
    :ssl.connect(String.to_charlist(host), 443, [{:verify, :verify_none}, {:depth, 2}])
  end

  def poison(url) do
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url, [], ssl: [verify: :verify_none])
  end

  def hackney(url) do
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url, [], hackney: [:insecure])
  end

  def req(url) do
    # ruleid: elixir-tls-verification-disabled
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_none]])
  end

  def verified(url) do
    # ok: elixir-tls-verification-disabled
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_peer, cacerts: :public_key.cacerts_get()]])
  end

  def default(url) do
    # ok: elixir-tls-verification-disabled
    HTTPoison.get(url, [], ssl: [verify: :verify_peer, cacertfile: CAStore.file_path()])
  end

  def not_insecure(url) do
    # ok: elixir-tls-verification-disabled
    HTTPoison.get(url, [], hackney: [pool: :default])
  end
end

defmodule OptInTls do
  def mqtt_opts(opts) do
    verify =
      if opts[:accept_invalid_certs],
        # ok: elixir-tls-verification-disabled
        do: :verify_none,
        else: :verify_peer

    [verify: verify]
  end

  def repo_ssl do
    case System.get_env("DATABASE_SSL") do
      "noverify" ->
        # ok: elixir-tls-verification-disabled
        [ssl: true, ssl_opts: [verify: :verify_none]]

      _ ->
        [ssl: false]
    end
  end

  def always_off do
    # ruleid: elixir-tls-verification-disabled
    HTTPoison.get(url(), [], ssl: [verify: :verify_none])
  end
end
