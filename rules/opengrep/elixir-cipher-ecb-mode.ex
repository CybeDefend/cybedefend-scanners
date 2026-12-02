# Annotated test file for elixir-cipher-ecb-mode. Deliberately vulnerable: do not run.
defmodule MyApp.TokenCrypto do
  def encrypt(key, data) do
    # ruleid: elixir-cipher-ecb-mode
    :crypto.crypto_one_time(:aes_256_ecb, key, pad(data), true)
  end

  def decrypt(key, data) do
    # ruleid: elixir-cipher-ecb-mode
    :crypto.crypto_one_time(:aes_128_ecb, key, data, false)
  end

  def legacy(key, data) do
    # ruleid: elixir-cipher-ecb-mode
    :crypto.block_encrypt(:aes_ecb, key, data)
  end

  def gcm(key, iv, data) do
    # ok: elixir-cipher-ecb-mode
    :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, data, "", true)
  end

  def cbc(key, iv, data) do
    # ok: elixir-cipher-ecb-mode
    :crypto.crypto_one_time(:aes_256_cbc, key, iv, data, true)
  end

  defp pad(data), do: data
end
