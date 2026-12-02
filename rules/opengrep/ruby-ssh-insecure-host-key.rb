# Annotated test file for ruby-ssh-insecure-host-key. Deliberately vulnerable: do not run.
require "net/ssh"
require "net/scp"

class Deployer
  def run(host)
    # ruleid: ruby-ssh-insecure-host-key
    Net::SSH.start(host, "deploy", keys: ["~/.ssh/id_ed25519"], verify_host_key: :never) do |ssh|
      ssh.exec!("uptime")
    end
  end

  def legacy(host)
    # ruleid: ruby-ssh-insecure-host-key
    Net::SSH.start(host, "deploy", :password => ENV["PW"], :paranoid => false) { |ssh| ssh.exec!("ls") }
  end

  def options(host)
    # ruleid: ruby-ssh-insecure-host-key
    opts = { port: 22, verify_host_key: false }
    Net::SSH.start(host, "deploy", **opts)
  end

  def scp(host)
    # ruleid: ruby-ssh-insecure-host-key
    Net::SCP.start(host, "deploy", verify_host_key: Net::SSH::Verifiers::Never.new) { |scp| scp.upload!("a", "b") }
  end

  def safe(host)
    # ok: ruby-ssh-insecure-host-key
    Net::SSH.start(host, "deploy", verify_host_key: :always, user_known_hosts_file: "/etc/app/known_hosts") { |ssh| ssh.exec!("ls") }
    # ok: ruby-ssh-insecure-host-key
    Net::SSH.start(host, "deploy", verify_host_key: :accept_new) { |ssh| ssh.exec!("ls") }
    # ok: ruby-ssh-insecure-host-key
    Net::SSH.start(host, "deploy") { |ssh| ssh.exec!("ls") }
  end

  def documented(host)
    # Never pass verify_host_key: :never in production.
    # ok: ruby-ssh-insecure-host-key
    Net::SSH.start(host, "deploy", verify_host_key: :always)
  end

  def unrelated
    # ok: ruby-ssh-insecure-host-key
    Logger.new($stdout, paranoid: true)
  end
end
