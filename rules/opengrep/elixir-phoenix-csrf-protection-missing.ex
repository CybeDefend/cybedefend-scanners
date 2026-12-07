# Annotated test file for elixir-phoenix-csrf-protection-missing. Deliberately vulnerable: do not run.
defmodule MyAppWeb.Router do
  use MyAppWeb, :router

  # ruleid: elixir-phoenix-csrf-protection-missing
  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {MyAppWeb.Layouts, :root}
    plug :put_secure_browser_headers
  end

  # ok: elixir-phoenix-csrf-protection-missing
  pipeline :safe_browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :protect_from_forgery
    plug :put_secure_browser_headers
  end

  # ok: elixir-phoenix-csrf-protection-missing
  pipeline :module_plug do
    plug :accepts, ["html"]
    plug :fetch_session
    plug Plug.CSRFProtection, with: :clear_session
  end

  # An API pipeline does not use the session.
  # ok: elixir-phoenix-csrf-protection-missing
  pipeline :api do
    plug :accepts, ["json"]
    plug :fetch_session
  end

  # ok: elixir-phoenix-csrf-protection-missing
  pipeline :embed do
    plug :accepts, ["html"]
    plug :put_secure_browser_headers
  end
end
