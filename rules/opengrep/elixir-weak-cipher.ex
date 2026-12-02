# Annotated test file for elixir-weak-cipher. Deliberately vulnerable: do not run.
defmodule MyApp.LegacyCrypto do
  def des(key, iv, data) do
    # ruleid: elixir-weak-cipher
    :crypto.crypto_one_time(:des_cbc, key, iv, data, true)
  end

  def triple(key, iv, data) do
    # ruleid: elixir-weak-cipher
    :crypto.crypto_one_time(:des_ede3_cbc, key, iv, data, encrypt: true)
  end

  def stream(key) do
    # ruleid: elixir-weak-cipher
    :crypto.crypto_init(:rc4, key, true)
  end

  def old_api(key, iv, data) do
    # ruleid: elixir-weak-cipher
    :crypto.block_encrypt(:blowfish_cbc, key, iv, data)
  end

  def modern(key, iv, data, aad) do
    # ok: elixir-weak-cipher
    :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, data, aad, true)
  end

  def ctr(key, iv, data) do
    # ok: elixir-weak-cipher
    :crypto.crypto_one_time(:aes_256_ctr, key, iv, data, true)
  end
end
