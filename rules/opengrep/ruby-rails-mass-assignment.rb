# Annotated test file for ruby-rails-mass-assignment. Deliberately vulnerable: do not run.

class UsersController < ApplicationController
  def create_permit_all
    # ruleid: ruby-rails-mass-assignment
    User.create(params.permit!)
  end

  def update_nested
    # ruleid: ruby-rails-mass-assignment
    @user.update(params.require(:user).permit!)
  end

  def new_through_variable
    attrs = params[:user].permit!
    # ruleid: ruby-rails-mass-assignment
    @user = User.new(attrs)
    @user.save
  end

  def to_h_then_create
    # ruleid: ruby-rails-mass-assignment
    Setting.create!(params.permit!.to_h)
  end

  def unsafe_hash
    # ruleid: ruby-rails-mass-assignment
    Profile.create(params.to_unsafe_h)
  end

  def association_build
    # ruleid: ruby-rails-mass-assignment
    current_user.posts.build(params.require(:post).permit!)
  end

  def assign_attributes_later
    attrs = params.require(:account).permit!
    # ruleid: ruby-rails-mass-assignment
    current_account.assign_attributes(attrs)
  end

  def attributes_setter
    # ruleid: ruby-rails-mass-assignment
    @user.attributes = params[:user].permit!
  end

  def strong_parameters
    # ok: ruby-rails-mass-assignment
    @user = User.new(params.require(:user).permit(:name, :email))
  end

  def permitted_helper
    # ok: ruby-rails-mass-assignment
    current_user.update(user_params)
  end

  def filter_service
    # ok: ruby-rails-mass-assignment
    ::Conversations::FilterService.new(params.permit!, current_user).perform
  end

  def search_service_positional
    # ok: ruby-rails-mass-assignment
    result = Contacts::FilterService.new(current_account, current_user, params.permit!).perform
    render json: result
  end

  def job_payload
    # ok: ruby-rails-mass-assignment
    Webhooks::TelegramEventsJob.perform_later(params.to_unsafe_hash)
  end

  def rebuilt_parameters
    survey_hash = params[:survey].to_unsafe_h
    # ok: ruby-rails-mass-assignment
    params[:survey] = ActionController::Parameters.new(survey_hash)
  end

  def paginator_from_search
    fetcher = SearchFetcher.new(params.to_unsafe_h)
    # ok: ruby-rails-mass-assignment
    @pages = Paginator.new fetcher.result_count, 25, params["page"]
  end

  def json_column
    # A JSON/hash column stores the keys as data; they never become model attributes.
    additional_attributes = params[:additional_attributes]&.permit! || {}
    # ok: ruby-rails-mass-assignment
    Conversation.create!(additional_attributes: additional_attributes, inbox_id: params[:inbox_id])
  end

  def sliced_keys
    # ok: ruby-rails-mass-assignment
    filters = params.slice(:period, :order, :asc).permit!
    User.create(filters)
  end

  def single_value_from_unsafe_hash
    entry = params.to_unsafe_hash[:entry]
    # ok: ruby-rails-mass-assignment
    Event.create(payload_id: entry)
  end

  def unsafe_hash_for_url_only
    # ok: ruby-rails-mass-assignment
    redirect_to search_path(params.to_unsafe_h.slice(:q, :page))
  end

  def where_is_not_a_write
    # ok: ruby-rails-mass-assignment
    User.where(params.permit!.to_h)
  end

  def permit_on_other_object
    # ok: ruby-rails-mass-assignment
    policy.permit(:read)
  end

  private

  def user_params
    params.require(:user).permit(:name, :email, :bio)
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraRenderProbeController < ApplicationController
  PAGES = %w[about terms].freeze

  def a
    render params[:template]
  end

  def b
    render template: "pages/#{params[:page]}"
    render file: params[:path]
    render partial: params[:widget]
    render action: params[:view], layout: params[:layout]
  end

  def ok
    render template: "pages/#{PAGES.include?(params[:page]) ? params[:page] : 'about'}"
    render json: params[:x]
    render plain: params[:x]
    render :show, status: params[:status].to_i
    render partial: "widget", locals: { name: params[:name] }
  end

  def ok2
    page = params[:page]
    return head(:not_found) unless PAGES.include?(page)
    render "pages/#{page}"
  end

  def tpl
    render inline: params[:tpl]
    out = ERB.new(params[:tpl]).result(binding)
    out2 = ERB.new("Hello #{params[:name]}").result
    # Liquid is a sandboxed template language: no Ruby runs from the template.
    out3 = Liquid::Template.parse(params[:tpl]).render
    render plain: out + out2 + out3
  end

  def tpl_ok
    out = ERB.new(File.read(Rails.root.join("tpl/mail.erb"))).result_with_hash(name: params[:name])
    render inline: "<%= name %>", locals: { name: params[:name] }
    render plain: out
  end

  def rx
    hits = Item.all.select { |i| i.name =~ /#{params[:q]}/ }
    re = Regexp.new(params[:pattern])
    ok = "abc".match?(Regexp.compile(params[:p], Regexp::IGNORECASE))
    re2 = Regexp.new(Regexp.escape(params[:pattern]))
    re3 = /#{Regexp.quote(params[:q])}/i
    re4 = Regexp.union(params[:words])
    render json: [hits, re, ok, re2, re3, re4]
  end

  def xml
    doc = Nokogiri::XML(params[:xml]) { |c| c.noent }
    doc2 = Nokogiri::XML.parse(request.body.read, nil, nil, Nokogiri::XML::ParseOptions::NOENT)
    doc3 = Nokogiri::XML(params[:xml])
    doc4 = Nokogiri::XML(params[:xml]) { |c| c.nonet.strict }
    render json: [doc, doc2, doc3, doc4]
  end

  def mass
    # ruleid: ruby-rails-mass-assignment
    user = User.new(params[:user].permit!)
    # ruleid: ruby-rails-mass-assignment
    current_user.update(params.require(:user).permit!)
    # ruleid: ruby-rails-mass-assignment
    Post.create!(params.to_unsafe_h)
    # ok: ruby-rails-mass-assignment
    Post.create!(params.require(:post).permit(:title, :body))
    # ok: ruby-rails-mass-assignment
    Post.where(params.permit!.slice(:author_id))
    render json: user
  end
end

# Attributes built by another method.
class MassAssignmentBuilderFlowController < ApplicationController
  def create
    # ok: ruby-rails-mass-assignment
    @conversation = Conversation.create!(conversation_params)
    # ruleid: ruby-rails-mass-assignment
    @note = Note.create!(note_params)
  end

  private

  def conversation_params
    additional_attributes = params[:additional_attributes]&.permit! || {}
    status = params[:status].present? ? { status: params[:status] } : {}
    {
      inbox_id: @inbox.id,
      additional_attributes: additional_attributes,
      assignee_id: params[:assignee_id]
    }.merge(status)
  end

  def note_params
    params.require(:note).permit!
  end
end
