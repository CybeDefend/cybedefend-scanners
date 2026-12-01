# Annotated test file for ruby-rails-xss. Deliberately vulnerable: do not run.

module SearchHelper
  def highlighted_query
    # ruleid: ruby-rails-xss
    "<mark>#{params[:q]}</mark>".html_safe
  end

  def raw_comment
    # ruleid: ruby-rails-xss
    raw(params[:comment])
  end

  def through_variable
    title = request.query_parameters["title"]
    html = "<h1>" + title + "</h1>"
    # ruleid: ruby-rails-xss
    html.html_safe
  end

  def safe_concat
    buffer = ActiveSupport::SafeBuffer.new("<p>")
    # ruleid: ruby-rails-xss
    buffer.safe_concat(params[:fragment])
  end

  def safe_buffer_new
    # ruleid: ruby-rails-xss
    ActiveSupport::SafeBuffer.new(cookies[:banner])
  end

  def link_to_request_url
    # ruleid: ruby-rails-xss
    link_to "Website", params[:website]
  end

  def link_to_with_options
    # ruleid: ruby-rails-xss
    link_to("Back", request.referer, class: "btn")
  end

  def escaped_first
    # ok: ruby-rails-xss
    "<mark>#{h(params[:q])}</mark>".html_safe
  end

  def erb_util
    # ok: ruby-rails-xss
    "<b>#{ERB::Util.html_escape(params[:name])}</b>".html_safe
  end

  def sanitized
    # ok: ruby-rails-xss
    raw(sanitize(params[:comment], tags: %w[b i]))
  end

  def content_tag_escapes
    # ok: ruby-rails-xss
    content_tag(:mark, params[:q])
  end

  def constant_markup
    # ok: ruby-rails-xss
    "<br>".html_safe
  end

  def numeric
    # ok: ruby-rails-xss
    "<span>#{params[:page].to_i}</span>".html_safe
  end

  def link_to_route_helper
    # ok: ruby-rails-xss
    link_to "Profile", user_path(params[:id])
  end

  def link_to_record
    # ok: ruby-rails-xss
    link_to "Owner", User.find(params[:id])
  end

  def link_text_from_request
    # ok: ruby-rails-xss
    link_to params[:label], root_path
  end

  def link_to_url_options
    # ok: ruby-rails-xss
    link_to "Next", request.query_parameters.merge(page: 2)
  end

  def link_to_hash
    # ok: ruby-rails-xss
    link_to "Sort", { params: request.query_parameters.merge(sort: "name") }, class: "sort"
  end

  def json_in_script
    # ok: ruby-rails-xss
    "<script>var q = #{json_escape(params[:q].to_json)};</script>".html_safe
  end
end

class SearchController < ApplicationController
  def show
    # ruleid: ruby-rails-xss
    render text: "Results for #{params[:q]}"
  end

  def plain
    # ok: ruby-rails-xss
    render plain: "Results for #{params[:q]}"
  end
end
