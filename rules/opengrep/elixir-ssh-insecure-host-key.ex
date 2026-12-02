# Annotated test file for elixir-ssh-insecure-host-key. Deliberately vulnerable: do not run.
defmodule MyApp.Deploy do
  def connect(host) do
    # ruleid: elixir-ssh-insecure-host-key
    :ssh.connect(String.to_charlist(host), 22, silently_accept_hosts: true, user: ~c"deploy")
  end

  def tuple_opts(host) do
    # ruleid: elixir-ssh-insecure-host-key
    :ssh.connect(String.to_charlist(host), 22, [{:silently_accept_hosts, true}, {:user, ~c"deploy"}])
  end

  def sshkit(host) do
    # ruleid: elixir-ssh-insecure-host-key
    {:ok, conn} = SSHKit.SSH.connect(host, user: "deploy", silently_accept_hosts: true)
    conn
  end

  def callback(host) do
    # ruleid: elixir-ssh-insecure-host-key
    :ssh.connect(String.to_charlist(host), 22, silently_accept_hosts: fn _peer, _fp -> true end)
  end

  def safe(host) do
    # ok: elixir-ssh-insecure-host-key
    :ssh.connect(String.to_charlist(host), 22, silently_accept_hosts: false, user_dir: ~c"/etc/app/ssh")
    # ok: elixir-ssh-insecure-host-key
    :ssh.connect(String.to_charlist(host), 22, user_interaction: false, user_dir: ~c"/etc/app/ssh")
  end

  def opts_var(host) do
    # ruleid: elixir-ssh-insecure-host-key
    opts = [user: ~c"deploy", silently_accept_hosts: true]
    :ssh.connect(String.to_charlist(host), 22, opts)
  end

  def sshex(host) do
    # ruleid: elixir-ssh-insecure-host-key
    SSHEx.connect(ip: host, user: "deploy", silently_accept_hosts: true)
  end

  def documented do
    # ok: elixir-ssh-insecure-host-key
    "pass silently_accept_hosts: true only in tests"
  end

  def unrelated do
    # ok: elixir-ssh-insecure-host-key
    Keyword.merge([accept: true], user: "x")
  end
end
