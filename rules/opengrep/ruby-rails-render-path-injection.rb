# Annotated test file for ruby-rails-render-path-injection. Deliberately vulnerable: do not run.

class PagesController < ApplicationController
  PAGES = { "about" => "pages/about", "terms" => "pages/terms" }.freeze

  def show_direct
    # ruleid: ruby-rails-render-path-injection
    render params[:page]
  end

  def template_option
    # ruleid: ruby-rails-render-path-injection
    render template: "pages/#{params[:name]}"
  end

  def file_option
    # ruleid: ruby-rails-render-path-injection
    render file: Rails.root.join("public", params[:file]), layout: false
  end

  def partial_option
    section = request.query_parameters["section"]
    # ruleid: ruby-rails-render-path-injection
    render partial: section, locals: { user: current_user }
  end

  def action_option
    # ruleid: ruby-rails-render-path-injection
    render action: params[:step]
  end

  def render_to_string_path
    # ruleid: ruby-rails-render-path-injection
    html = render_to_string("emails/#{params[:kind]}")
    render html: html
  end

  def lookup_table
    # ok: ruby-rails-render-path-injection
    render PAGES.fetch(params[:page], "pages/about")
  end

  def allowlisted
    name = %w[about terms].include?(params[:page]) ? params[:page] : "about"
    # ok: ruby-rails-render-path-injection
    render "pages/#{name}"
  end

  def locals_only
    # ok: ruby-rails-render-path-injection
    render :show, locals: { title: params[:title] }
  end

  def json_body
    # ok: ruby-rails-render-path-injection
    render json: { query: params[:q] }
  end

  def plain_body
    # ok: ruby-rails-render-path-injection
    render plain: params[:message]
  end

  def status_from_request
    # ok: ruby-rails-render-path-injection
    render :index, status: params[:status].to_i
  end

  def options_hash
    options = { status: params[:status].to_i }
    # ok: ruby-rails-render-path-injection
    render(options.merge(json: { ok: true }))
  end

  def view_component
    # ok: ruby-rails-render-path-injection
    render BadgeComponent.new(text: params[:label], variant: :info)
  end

  def record_partial
    # ok: ruby-rails-render-path-injection
    render partial: "comments/comment", collection: Post.find(params[:id]).comments
  end
end

# Sinatra
get "/docs/:page" do
  # ruleid: ruby-rails-render-path-injection
  erb params[:page].to_sym
end

get "/" do
  # ok: ruby-rails-render-path-injection
  erb :index, locals: { q: params[:q] }
end
