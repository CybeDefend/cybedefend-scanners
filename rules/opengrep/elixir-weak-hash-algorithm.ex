# Annotated test file for elixir-weak-hash-algorithm. Deliberately vulnerable: do not run.
defmodule MyApp.Fingerprint do
  def of(data) do
    # ruleid: elixir-weak-hash-algorithm
    md5 = :crypto.hash(:md5, data)
    # ruleid: elixir-weak-hash-algorithm
    sha1 = :crypto.hash(:sha, data)
    # ruleid: elixir-weak-hash-algorithm
    mac = :crypto.mac(:hmac, :sha, "key", data)
    # ok: elixir-weak-hash-algorithm
    sha256 = :crypto.hash(:sha256, data)
    {md5, sha1, mac, sha256}
  end

  def stream(chunks) do
    # ruleid: elixir-weak-hash-algorithm
    ctx = :crypto.hash_init(:md5)
    Enum.reduce(chunks, ctx, &:crypto.hash_update(&2, &1)) |> :crypto.hash_final()
  end
end
