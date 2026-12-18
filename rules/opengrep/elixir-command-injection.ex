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

# Several clauses of one action. The clauses are analysed as one
# function, so the request map of every clause must still be a source.
defmodule MyAppWeb.ClausesCommandInjectionController do
  use MyAppWeb, :controller

  def show(conn, %{"v" => v}) do
    # ruleid: elixir-command-injection
    res = System.shell("lookup " <> v)
    text(conn, inspect(res))
  end

  def show(conn, %{"alt" => v, "mode" => _mode}) do
    # ruleid: elixir-command-injection
    res = System.shell("lookup " <> v)
    text(conn, inspect(res))
  end

  def show(conn, _params) do
    v = "default"
    # ok: elixir-command-injection
    res = System.shell("lookup " <> v)
    text(conn, inspect(res))
  end

  # ruleid: elixir-command-injection
  defp lookup(conn, %{"v" => v}), do: System.shell("lookup " <> v)
  defp lookup(_conn, _), do: :none

  # An allowlist test (in, Enum.member?, MapSet.member?) validates the value.
  def allowed(conn, %{"v" => v}) do
    if v in ["alpha", "beta"] do
      # ok: elixir-command-injection
      res = System.shell("lookup " <> v)
      text(conn, inspect(res))
    else
      send_resp(conn, 400, "")
    end
  end

  def allowed_member(conn, %{"v" => v}) do
    unless Enum.member?(@known, v), do: raise(ArgumentError, "unknown")
    # ok: elixir-command-injection
    res = System.shell("lookup " <> v)
    text(conn, inspect(res))
  end

  # A value looked up in a module attribute is the table's value.
  def table(conn, %{"v" => key}) do
    v = Map.get(@table, key, "alpha")
    # ok: elixir-command-injection
    res = System.shell("lookup " <> v)
    text(conn, inspect(res))
  end

  # Another parameter was checked, not this one.
  def other_checked(conn, %{"v" => v, "kind" => kind}) do
    if kind in ["a", "b"] do
      # ruleid: elixir-command-injection
      res = System.shell("lookup " <> v)
      text(conn, inspect(res))
    end
  end
end

# A two-argument function of a module that is not a controller action: the
# first clause does not take `conn`, so its arguments are not request data.
defmodule MyApp.ClausesCommandInjectionWorker do
  def run(job, %{"v" => v}) do
    # ok: elixir-command-injection
    System.shell("lookup " <> v)
  end

  def run(job, _other) do
    :noop
  end
end

defmodule MyAppWeb.ExtraCommandController do
  use MyAppWeb, :controller

  def piped(conn, %{"host" => host}) do
    # ruleid: elixir-command-injection
    {out, _} = "ping -c 1 #{host}" |> System.shell()
    text(conn, out)
  end

  def piped_charlist(conn, %{"host" => host}) do
    # ruleid: elixir-command-injection
    out = host |> String.trim() |> then(&("nslookup " <> &1)) |> String.to_charlist() |> :os.cmd()
    text(conn, to_string(out))
  end

  def mapped(conn, %{"tool" => tool}) do
    bin =
      case tool do
        "disk" -> "df"
        "up" -> "uptime"
        _ -> "true"
      end

    # ok: elixir-command-injection
    {out, _} = System.cmd(bin, [])
    text(conn, out)
  end

  # An allowlist written as a guard of the action.
  def guarded(conn, %{"tool" => tool}) when tool in ~w(ls df) do
    # ok: elixir-command-injection
    {out, _} = System.cmd(tool, [])
    text(conn, out)
  end

  def guarded_attr(conn, %{"tool" => tool, "arg" => arg}) when is_binary(arg) and tool in @tools do
    # ok: elixir-command-injection
    {out, _} = System.cmd(tool, [])
    # The guard only allowlists tool: arg is still request text.
    # ruleid: elixir-command-injection
    {more, _} = System.cmd("sh", ["-c", "du " <> arg])
    text(conn, out <> more)
  end

  # A guard on the type is not an allowlist.
  def guarded_type(conn, %{"tool" => tool}) when is_binary(tool) do
    # ruleid: elixir-command-injection
    {out, _} = System.cmd(tool, [])
    text(conn, out)
  end
end

# Flows across functions and modules (cross-file taint analysis, Opengrep 2.1).
defmodule MyAppWeb.CommandInjectionFlowController do
  use MyAppWeb, :controller

  alias MyApp.CommandInjectionFlow

  def sink_in_private_function(conn, %{"value" => value}) do
    run_with(conn, value)
  end

  def value_through_function(conn, %{"value" => value}) do
    v = same_value(value)
    # ruleid: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    text(conn, "ok")
  end

  def constant_returned_by_function(conn, %{"value" => value}) do
    v = fixed_value(value)
    # ok: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    text(conn, "ok")
  end

  def number_returned_by_function(conn, %{"value" => value}) do
    v = numeric_value(value)
    # ok: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    text(conn, "ok")
  end

  def sink_in_context(conn, %{"value" => value}) do
    CommandInjectionFlow.run(conn, value)
  end

  def piped_into_context(conn, %{"value" => value}) do
    value |> String.trim() |> CommandInjectionFlow.run_piped(conn)
  end

  def number_given_to_context(conn, %{"value" => value}) do
    CommandInjectionFlow.run_checked(conn, String.to_integer(value))
  end

  defp run_with(conn, v) do
    # ruleid: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    text(conn, "ok")
  end

  defp same_value(value), do: value

  defp fixed_value(_value), do: "fixed"

  defp numeric_value(value), do: String.to_integer(value)
end

defmodule MyApp.CommandInjectionFlow do
  def run(conn, v) do
    # ruleid: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    conn
  end

  def run_piped(v, conn) do
    # ruleid: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    conn
  end

  def run_checked(conn, v) do
    # ok: elixir-command-injection
    System.cmd("sh", ["-c", "ping -c 1 " <> v])
    conn
  end
end

# More shapes across functions: what the cross-file analysis of Opengrep 2.1
# follows (ruleid) and what it does not follow yet (todoruleid).
defmodule MyAppWeb.CommandShapesFlowController do
  use MyAppWeb, :controller

  def run(conn, %{"cmd" => cmd}) do
    MyApp.CommandShapesFlowWorker.fetch(cmd)
    MyApp.CommandShapesFlowJob.run(%MyApp.CommandShapesFlowJob{cmd: cmd})
    MyApp.CommandShapesFlowJob.run_opts(cmd: cmd)
    MyApp.CommandShapesFlowJob.run_map(%{cmd: cmd})

    # ruleid: elixir-command-injection
    shell = fn c -> System.shell(c) end
    shell.(cmd)

    {:ok, trimmed} = MyApp.CommandShapesFlowJob.normalize(cmd)
    # ruleid: elixir-command-injection
    System.shell(trimmed)

    with {:ok, again} <- MyApp.CommandShapesFlowJob.normalize(cmd) do
      # todoruleid: elixir-command-injection
      System.shell(again)
    end

    json(conn, %{})
  end
end

defmodule MyApp.CommandShapesFlowWorker do
  use GenServer

  def fetch(cmd), do: GenServer.call(__MODULE__, {:fetch, cmd})

  # A message sent to a process is not a call the analysis can follow.
  def handle_call({:fetch, cmd}, _from, state) do
    # todoruleid: elixir-command-injection
    {:reply, System.shell(cmd), state}
  end
end

defmodule MyApp.CommandShapesFlowJob do
  defstruct [:cmd]

  # A value taken out of a struct in the function head.
  def run(%__MODULE__{cmd: cmd}) do
    # todoruleid: elixir-command-injection
    System.shell(cmd)
  end

  # A value read from a keyword list of options.
  def run_opts(opts) do
    # todoruleid: elixir-command-injection
    System.shell(Keyword.fetch!(opts, :cmd))
  end

  def run_map(%{cmd: cmd}) do
    # ruleid: elixir-command-injection
    System.shell(cmd)
  end

  def normalize(cmd) do
    {:ok, String.trim(cmd)}
  end
end

defmodule MyAppWeb.CmdToolsController do
  use MyAppWeb, :controller

  def run(conn, %{"cmd" => cmd, "name" => name}) do
    # ruleid: elixir-command-injection
    Porcelain.shell(cmd)
    # ruleid: elixir-command-injection
    MuonTrap.cmd(cmd, [])
    # ok: elixir-command-injection
    MuonTrap.cmd("convert", [name, "out.png"])
    json(conn, %{})
  end
end
