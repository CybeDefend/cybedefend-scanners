# Annotated test file for elixir-insecure-random-token. Deliberately vulnerable: do not run.
defmodule MyApp.Tokens do
  @alphabet ~c"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

  def reset_link(user) do
    # ruleid: elixir-insecure-random-token
    token = Integer.to_string(:rand.uniform(1_000_000_000), 36)
    "https://example.com/reset/#{user.id}/#{token}"
  end

  def generate_otp do
    # ruleid: elixir-insecure-random-token
    :rand.uniform(999_999) |> Integer.to_string() |> String.pad_leading(6, "0")
  end

  def make_invite_code do
    # ruleid: elixir-insecure-random-token
    for _ <- 1..10, into: "", do: <<Enum.random(@alphabet)>>
  end

  def api_key do
    # ruleid: elixir-insecure-random-token
    api_key = Enum.take_random(@alphabet, 32) |> to_string()
    api_key
  end

  def secure_token do
    # ok: elixir-insecure-random-token
    token = :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
    token
  end

  def jitter(base_ms) do
    # ok: elixir-insecure-random-token
    delay = base_ms + :rand.uniform(500)
    delay
  end

  def pick_server(servers) do
    # ok: elixir-insecure-random-token
    Enum.random(servers)
  end
end
