# Annotated test file for elixir-phoenix-heex-raw-output (templates written in ~H sigils). Deliberately vulnerable: do not run.
defmodule DemoWeb.NoteComponents do
  use Phoenix.Component
  import Phoenix.HTML

  def note(assigns) do
    ~H"""
    <article>
      <h3>{@note.title}</h3>
      <!-- ruleid: elixir-phoenix-heex-raw-output -->
      {raw(@note.body)}
    </article>
    """
  end

  def preview(assigns) do
    ~H"""
    <!-- ruleid: elixir-phoenix-heex-raw-output -->
    <div class="preview"><%= raw(@html) %></div>
    """
  end

  def safe_note(assigns) do
    ~H"""
    <article>
      <!-- ok: elixir-phoenix-heex-raw-output -->
      {@note.body}
      <!-- ok: elixir-phoenix-heex-raw-output -->
      {raw(HtmlSanitizeEx.markdown_html(@note.body))}
    </article>
    """
  end

  # Plain Elixir code is the business of the taint rule, not of this one.
  def render_cell(value) do
    # ok: elixir-phoenix-heex-raw-output
    safe = raw(value)
    # ok: elixir-phoenix-heex-raw-output
    {:ok, raw(value), safe}
  end

  def to_safe(html) do
    # ok: elixir-phoenix-heex-raw-output
    {:safe, html}
  end

  def chart(assigns) do
    # ok: elixir-phoenix-heex-raw-output
    {{:safe, chart_html}, _meta} = build_chart(assigns)
    # ok: elixir-phoenix-heex-raw-output
    %{html: raw(chart_html)}
  end
end
