# Annotated test file for elixir-command-injection. Deliberately vulnerable: do not run.
defmodule MyAppWeb.ToolsController do
  use MyAppWeb, :controller

  def ping(conn, %{"host" => host}) do
    # ruleid: elixir-command-injection
    {out, _} = System.cmd("sh", ["-c", "ping -c 1 " <> host])
    text(conn, out)
  end

  def run(conn, params) do
    # ruleid: elixir-command-injection
    {out, _} = System.cmd(params["tool"], ["--version"])
    text(conn, out)
  end

  def legacy(conn, %{"file" => file}) do
    # ruleid: elixir-command-injection
    out = :os.cmd(String.to_charlist("convert #{file} out.png"))
    text(conn, to_string(out))
  end

  def shell(conn, _params) do
    [script | _] = get_req_header(conn, "x-script")
    # ruleid: elixir-command-injection
    {out, 0} = System.shell("bash " <> script)
    text(conn, out)
  end

  def port(conn, %{"cmd" => cmd}) do
    # ruleid: elixir-command-injection
    Port.open({:spawn, "tail -f #{cmd}"}, [:binary])
    send_resp(conn, 204, "")
  end

  def args(conn, %{"host" => host}) do
    # One argument of a fixed program, no shell.
    # ok: elixir-command-injection
    {out, _} = System.cmd("ping", ["-c", "1", host])
    text(conn, out)
  end

  def count(conn, %{"n" => n}) do
    lines = String.to_integer(n)
    # ok: elixir-command-injection
    {out, _} = System.cmd("sh", ["-c", "seq #{lines}"])
    text(conn, out)
  end

  def const(conn, _params) do
    # ok: elixir-command-injection
    {out, _} = System.cmd("sh", ["-c", "uptime"])
    text(conn, out)
  end
end

defmodule MyApp.Backup do
  def run(dir) do
    # Not reached by the request in this function.
    # ok: elixir-command-injection
    System.cmd("sh", ["-c", "tar czf backup.tgz " <> dir])
  end
end
