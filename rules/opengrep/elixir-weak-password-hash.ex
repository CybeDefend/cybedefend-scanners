# Annotated test file for elixir-weak-password-hash. Deliberately vulnerable: do not run.
defmodule MyApp.Accounts.User do
  def hash(%{password: password} = attrs) do
    # ruleid: elixir-weak-password-hash
    digest = :crypto.hash(:sha256, password) |> Base.encode16()
    Map.put(attrs, :password_hash, digest)
  end

  def legacy(attrs) do
    # ruleid: elixir-weak-password-hash
    :crypto.hash(:md5, attrs.password)
  end

  def salted(salt, new_password) do
    # ruleid: elixir-weak-password-hash
    :crypto.mac(:hmac, :sha, salt, new_password)
  end

  def good(attrs) do
    # ok: elixir-weak-password-hash
    Argon2.hash_pwd_salt(attrs.password)
  end

  def checksum(file_contents) do
    # ok: elixir-weak-password-hash
    :crypto.hash(:sha256, file_contents)
  end

  def label do
    # ok: elixir-weak-password-hash
    :crypto.hash(:sha256, "password-reset")
  end
end
