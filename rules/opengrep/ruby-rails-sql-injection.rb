# Annotated test file for ruby-rails-sql-injection. Deliberately vulnerable: do not run.

class UsersController < ApplicationController
  SORT_COLUMNS = { "name" => "users.name", "age" => "users.age" }.freeze
  DIRECTIONS = %w[asc desc].freeze

  def where_interpolation
    # ruleid: ruby-rails-sql-injection
    @users = User.where("name = '#{params[:name]}'")
  end

  def where_concatenation
    # ruleid: ruby-rails-sql-injection
    User.where("email = '" + params[:email] + "'").first
  end

  def where_variable
    condition = "role = '#{request.query_parameters['role']}'"
    # ruleid: ruby-rails-sql-injection
    User.active.where(condition)
  end

  def where_string_from_params
    # ruleid: ruby-rails-sql-injection
    User.where(params[:filter])
  end

  def order_from_params
    # ruleid: ruby-rails-sql-injection
    User.order(params[:sort])
  end

  def order_interpolated_direction
    # ruleid: ruby-rails-sql-injection
    User.order("created_at #{params[:direction]}")
  end

  def pluck_column
    # ruleid: ruby-rails-sql-injection
    User.pluck(params[:column])
  end

  def group_having
    # ruleid: ruby-rails-sql-injection
    Order.group(:user_id).having("SUM(total) > #{params[:min]}")
  end

  def joins_string
    # ruleid: ruby-rails-sql-injection
    User.joins("LEFT JOIN posts ON posts.user_id = users.id AND posts.tag = '#{params[:tag]}'")
  end

  def find_by_sql
    # ruleid: ruby-rails-sql-injection
    User.find_by_sql("SELECT * FROM users WHERE id = #{params[:id]}")
  end

  def find_by_string
    # ruleid: ruby-rails-sql-injection
    User.find_by("name = '#{cookies[:last_name]}'")
  end

  def where_not
    # ruleid: ruby-rails-sql-injection
    User.where.not("status = '#{params[:status]}'")
  end

  def array_with_interpolated_text
    # ruleid: ruby-rails-sql-injection
    User.where(["name = '#{params[:name]}'"])
  end

  def connection_execute
    sql = format("DELETE FROM sessions WHERE token = '%s'", params[:token])
    # ruleid: ruby-rails-sql-injection
    ActiveRecord::Base.connection.execute(sql)
  end

  def select_value
    # ruleid: ruby-rails-sql-injection
    ActiveRecord::Base.connection.select_value("SELECT count(*) FROM #{params[:table]}")
  end

  def arel_sql
    # ruleid: ruby-rails-sql-injection
    User.order(Arel.sql("FIELD(id, #{params[:ids]})"))
  end

  def update_all_string
    # ruleid: ruby-rails-sql-injection
    User.where(id: params[:id]).update_all("name = '#{params[:name]}'")
  end

  def calculate_column
    # ruleid: ruby-rails-sql-injection
    Order.calculate(:sum, params[:column])
  end

  def pg_driver(conn)
    # ruleid: ruby-rails-sql-injection
    conn.exec("SELECT * FROM users WHERE name = '#{params[:name]}'")
  end

  def scope_inside_model
    # ruleid: ruby-rails-sql-injection
    where("title LIKE '%#{params[:q]}%'")
  end

  def hash_condition
    # ok: ruby-rails-sql-injection
    User.where(name: params[:name])
  end

  def placeholder
    # ok: ruby-rails-sql-injection
    User.where("name = ? AND role = ?", params[:name], params[:role])
  end

  def named_placeholder
    # ok: ruby-rails-sql-injection
    User.where("name = :name", name: params[:name])
  end

  def array_placeholder
    # ok: ruby-rails-sql-injection
    User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])
  end

  def hash_find_by
    # ok: ruby-rails-sql-injection
    User.find_by(email: params[:email])
  end

  def find_by_id
    # ok: ruby-rails-sql-injection
    User.find(params[:id])
  end

  def integer_cast
    # ok: ruby-rails-sql-injection
    User.where("age > #{params[:age].to_i}")
  end

  def quoted
    name = ActiveRecord::Base.connection.quote(params[:name])
    # ok: ruby-rails-sql-injection
    User.where("name = #{name}")
  end

  def sanitized
    # ok: ruby-rails-sql-injection
    User.where(User.sanitize_sql_array(["name = ?", params[:name]]))
  end

  def allowlisted_order
    column = SORT_COLUMNS.fetch(params[:sort], "users.name")
    direction = DIRECTIONS.include?(params[:dir]) ? params[:dir] : "asc"
    # ok: ruby-rails-sql-injection
    User.order("#{column} #{direction}")
  end

  def allowlisted_presence_in
    direction = params[:dir].presence_in(DIRECTIONS) || "asc"
    # ok: ruby-rails-sql-injection
    User.order("name #{direction}")
  end

  def hash_order
    # ok: ruby-rails-sql-injection
    User.order(name: :desc)
  end

  def symbol_order
    # ok: ruby-rails-sql-injection
    User.order(:name)
  end

  def permitted_hash
    # ok: ruby-rails-sql-injection
    User.where(params.permit(:name, :role))
  end

  def permitted_nested_hash
    # ok: ruby-rails-sql-injection
    Order.where(params.require(:filter).permit(:status))
  end

  def constant_sql
    # ok: ruby-rails-sql-injection
    ActiveRecord::Base.connection.execute("VACUUM ANALYZE users")
  end

  def not_a_database_call
    # ok: ruby-rails-sql-injection
    SearchService.new(current_user).execute(params[:q])
  end

  def record_loaded_first
    user = User.find(params[:id])
    # ok: ruby-rails-sql-injection
    Post.where("author = '#{user.name}'")
  end

  def string_key_hash
    # ok: ruby-rails-sql-injection
    Topic.joins(:tags).where("tags.name": params[:tag_name])
  end

  def rocket_hash
    column = "#{params[:filter]}_id"
    # ok: ruby-rails-sql-injection
    GroupHistory.where(column => params[:id])
  end

  def hash_variable
    conditions = { user_id: params[:user_id], status: params[:status] }
    # ok: ruby-rails-sql-injection
    Order.where(conditions)
  end

  def find_by_hash_variable
    opts = { slug: params[:slug] }
    # ok: ruby-rails-sql-injection
    Topic.find_by(opts)
  end

  def double_splat
    # ok: ruby-rails-sql-injection
    EmailChangeRequest.find_by!(**change_request_params)
  end

  def placeholders_from_sizes
    ids = params[:ids]
    # ok: ruby-rails-sql-injection
    Post.where("id IN (#{(["?"] * ids.size).join(", ")})", *ids)
  end

  def guarded_variable
    sort = params[:sort]
    if %w[name created_at].include?(sort)
      # ok: ruby-rails-sql-injection
      User.order("#{sort} DESC")
    end
  end

  def checked_in_same_method
    by_activity = params[:order] && %w[last_seen_at last_posted_at].include?(params[:order])
    order = by_activity ? "users.#{params[:order]} DESC" : "users.username"
    # ok: ruby-rails-sql-injection
    User.order(order)
  end

  def arel_predicate
    # ok: ruby-rails-sql-injection
    User.where(User.arel_table[:last_activity_on].gteq(params[:from]))
  end

  def guarded_by_if
    if DIRECTIONS.include?(params[:dir])
      # ok: ruby-rails-sql-injection
      User.order("name #{params[:dir]}")
    end
  end
end

class UserQuery
  # Outside a controller, `params` is an ordinary argument, not the request.
  def initialize(params)
    @params = params
  end

  def call(params)
    # ok: ruby-rails-sql-injection
    User.where(params[:filter])
  end
end

# Grape and Sinatra sources.
module API
  class Reports < Grape::API
    get "/by_owner" do
      # ruleid: ruby-rails-sql-injection
      Report.where("owner = '#{headers['X-Owner']}'")
    end

    params do
      requires :status, type: String
    end
    get do
      # ruleid: ruby-rails-sql-injection
      Report.where("status = '#{declared(params)[:status]}'")
      # ok: ruby-rails-sql-injection
      Report.where(status: declared(params)[:status])
    end
  end
end

get "/items/:sort" do
  # ruleid: ruby-rails-sql-injection
  Item.order("#{params[:sort]} DESC")
end

class SortedProjectsController < ApplicationController
  def index
    order_options = { name: :asc }
    order_options["id"] ||= params[:sort] || "asc"
    # ok: ruby-rails-sql-injection
    Project.reorder(order_options)
    conditions = { status: params[:status] }
    # ok: ruby-rails-sql-injection
    Project.where(conditions)
    clause = "name LIKE '%#{params[:q]}%'"
    # ruleid: ruby-rails-sql-injection
    Project.where(clause)
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraSqlProbeController < ApplicationController
  ALLOWED_SORT = %w[name created_at].freeze

  def like_helper
    # ruleid: ruby-rails-sql-injection
    @users = User.where("name LIKE '%#{sanitize_sql_like(params[:q])}%'")
  end

  def like_helper_model
    # ruleid: ruby-rails-sql-injection
    @users = User.where("name LIKE '%#{User.sanitize_sql_like(params[:q])}%'")
  end

  def like_ok
    # ok: ruby-rails-sql-injection
    @users = User.where("name LIKE ?", "%#{User.sanitize_sql_like(params[:q])}%")
  end

  def plus
    # ruleid: ruby-rails-sql-injection
    @users = User.where("id = " + params[:id])
  end

  def fmt
    # ruleid: ruby-rails-sql-injection
    @users = User.where("id = %s" % params[:id])
  end

  def fmt2
    # ruleid: ruby-rails-sql-injection
    @users = User.where(format("name = '%s'", params[:name]))
  end

  def heredoc
    sql = <<~SQL
      SELECT * FROM users WHERE login = '#{params[:login]}'
    SQL
    # ruleid: ruby-rails-sql-injection
    @rows = ActiveRecord::Base.connection.execute(sql)
  end

  def order_dir
    # ruleid: ruby-rails-sql-injection
    @users = User.order("#{params[:col]} #{params[:dir]}")
  end

  def order_ok_ternary
    dir = params[:dir] == "desc" ? "DESC" : "ASC"
    # ok: ruby-rails-sql-injection
    @users = User.order("name #{dir}")
  end

  def order_ok_include
    sort = ALLOWED_SORT.include?(params[:sort]) ? params[:sort] : "name"
    # ok: ruby-rails-sql-injection
    @users = User.order(sort)
  end

  def order_ok_hash
    # ok: ruby-rails-sql-injection
    @users = User.order(params[:sort] => :asc)
  end

  def exists_str
    # ruleid: ruby-rails-sql-injection
    taken = User.exists?(["login = '#{params[:login]}'"])
    render json: taken
  end

  def exists_ok
    # ok: ruby-rails-sql-injection
    taken = User.exists?(login: params[:login])
    render json: taken
  end

  def ids_join_ok
    ids = params[:ids].map(&:to_i).join(",")
    # ok: ruby-rails-sql-injection
    @users = User.where("id IN (#{ids})")
  end

  def ids_join_bad
    ids = params[:ids].join(",")
    # ruleid: ruby-rails-sql-injection
    @users = User.where("id IN (#{ids})")
  end

  def fetch_src
    # ruleid: ruby-rails-sql-injection
    @users = User.where("role = '#{params.fetch(:role)}'")
  end

  def dig_src
    # ruleid: ruby-rails-sql-injection
    @users = User.where("role = '#{params.dig(:filter, :role)}'")
  end

  def require_src
    # ruleid: ruby-rails-sql-injection
    @users = User.where("role = '#{params.require(:role)}'")
  end

  def named_ok
    # ok: ruby-rails-sql-injection
    @users = User.where("role = :role AND age > :age", role: params[:role], age: params[:age])
  end

  def array_ok
    # ok: ruby-rails-sql-injection
    @users = User.where(["role = ? AND age > ?", params[:role], params[:age]])
  end

  def find_by_sql_arr_ok
    # ok: ruby-rails-sql-injection
    @users = User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])
  end

  def integer_ok
    id = Integer(params[:id])
    # ok: ruby-rails-sql-injection
    @users = User.where("id = #{id}")
  end

  def quote_ok
    # ok: ruby-rails-sql-injection
    @users = User.where("name = #{ActiveRecord::Base.connection.quote(params[:name])}")
  end

  def joins_bad
    # ruleid: ruby-rails-sql-injection
    @users = User.joins("LEFT JOIN #{params[:table]} t ON t.user_id = users.id")
  end

  def arel_bad
    # ruleid: ruby-rails-sql-injection
    @users = User.order(Arel.sql(params[:sort]))
  end

  def update_all_bad
    # ruleid: ruby-rails-sql-injection
    User.where(id: params[:id]).update_all("role = '#{params[:role]}'")
  end

  def update_all_ok
    # ok: ruby-rails-sql-injection
    User.where(id: params[:id]).update_all(role: params[:role])
  end

  def conn_var
    conn = ActiveRecord::Base.connection
    q = "DELETE FROM sessions WHERE token = '" + cookies[:token] + "'"
    # ruleid: ruby-rails-sql-injection
    conn.exec_query(q)
  end

  def header_src
    # ruleid: ruby-rails-sql-injection
    @t = Tenant.where("slug = '#{request.headers['X-Tenant']}'").first
  end

  def strip_chain
    name = params[:name].to_s.strip.downcase
    # ruleid: ruby-rails-sql-injection
    @users = User.where("lower(name) = '#{name}'")
  end

  def gsub_weak
    name = params[:name].gsub("'", "")
    # ruleid: ruby-rails-sql-injection
    @users = User.order("#{name} ASC")
  end

  def select_lookalike_ok
    # ok: ruby-rails-sql-injection
    picked = params[:items].select { |i| i[:on] }
    # ok: ruby-rails-sql-injection
    names = [params[:a], params[:b]].select(&:present?)
    # ok: ruby-rails-sql-injection
    total = params[:prices].sum(&:to_f)
    # ok: ruby-rails-sql-injection
    grouped = params[:rows].group_by { |r| r[:k] }
    render json: [picked, names, total, grouped]
  end

  def count_lookalike_ok
    # ok: ruby-rails-sql-injection
    n = params[:tags].count(params[:tag])
    render json: n
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraSinatraSqlApp < Sinatra::Base
  DB = Sequel.connect(ENV["DATABASE_URL"])

  get "/items" do
    # ruleid: ruby-rails-sql-injection
    rows = DB["SELECT * FROM items WHERE name = '#{params[:name]}'"].all
    # ruleid: ruby-rails-sql-injection
    more = DB.fetch("SELECT * FROM items WHERE owner = '#{params[:owner]}'").all
    # ruleid: ruby-rails-sql-injection
    DB.run("DELETE FROM items WHERE id = #{params[:id]}")
    # ok: ruby-rails-sql-injection
    safe = DB["SELECT * FROM items WHERE name = ?", params[:name]].all
    # ok: ruby-rails-sql-injection
    ds = DB[:items].where(name: params[:name]).all
    # ruleid: ruby-rails-sql-injection
    lit = DB[:items].where(Sequel.lit("name = '#{params[:name]}'")).all
    json rows + more + safe + ds + lit
  end
end

class ExtraSqlMoreController < ApplicationController
  def lookalikes
    # A lock method with several arguments is another class's own API, not ActiveRecord's.
    # ok: ruby-rails-sql-injection
    Table.lock(params[:scope], params[:name], current_user.name)
    # A Parameters object (permitted or sliced by key) is bound as hash conditions.
    # ok: ruby-rails-sql-injection
    Post.where(params.permit!.slice(:author_id))
    # ok: ruby-rails-sql-injection
    Post.where(params.slice(:author_id, :state).permit!)
  end

  def ar_lock
    # ruleid: ruby-rails-sql-injection
    Post.where(id: params[:id]).lock("FOR UPDATE #{params[:mode]}").first
  end

  def string_slice
    # String#slice keeps request text.
    # ruleid: ruby-rails-sql-injection
    Post.where("title LIKE '#{params[:q].slice(0, 20)}%'")
  end
end

class LegacyFinderOptionsController < ApplicationController
  # Finders of old Rails versions: the options are SQL fragments.
  def conditions_string
    # ruleid: ruby-rails-sql-injection
    Account.find(:first, :conditions => "login = '#{params[:login]}'")
  end

  def order_option
    # ruleid: ruby-rails-sql-injection
    Account.all(:order => "login #{params[:direction]}")
  end

  def group_and_from
    # ruleid: ruby-rails-sql-injection
    grouped = Account.find(:all, :group => params[:group], :conditions => { :admin => false })
    # ruleid: ruby-rails-sql-injection
    listed = Account.all(:from => params[:from], :conditions => { :admin => false })
    render json: [grouped, listed]
  end

  def having_and_select
    # ruleid: ruby-rails-sql-injection
    totals = Invoice.all(:conditions => { :account_id => 1 }, :group => :account_id, :having => "total > #{params[:total]}")
    # ruleid: ruby-rails-sql-injection
    one = Account.first(:conditions => { :login => params[:login] }, :select => params[:column])
    render json: [totals, one]
  end

  def new_hash_syntax
    # ruleid: ruby-rails-sql-injection
    Account.paginate(page: params[:page].to_i, order: params[:sort])
  end

  def update_all_options
    # An options Hash written with braces is not followed: Hash literals are
    # treated as bound values everywhere else.
    # todoruleid: ruby-rails-sql-injection
    Account.update_all("admin = 1", "login LIKE 'B%'", { :order => params[:order] })
  end

  def destroy_all_conditions
    # ruleid: ruby-rails-sql-injection
    Account.destroy_all(["id = ? AND kind = '#{params[:kind]}'", params[:id]])
    # ruleid: ruby-rails-sql-injection
    Account.destroy_all("kind = '#{params[:kind]}'")
  end

  def bound_values
    # Hash conditions and placeholder arrays are bound by Rails.
    # ok: ruby-rails-sql-injection
    a = Account.find(:first, :conditions => { :login => params[:login] })
    # ok: ruby-rails-sql-injection
    b = Account.find(:all, :conditions => ["login = ? AND state = ?", params[:login], params[:state]])
    # ok: ruby-rails-sql-injection
    c = Account.all(:conditions => { :admin => false }, :order => "login ASC", :limit => params[:limit].to_i)
    # ok: ruby-rails-sql-injection
    d = Account.destroy_all(["kind = ?", params[:kind]])
    # ok: ruby-rails-sql-injection
    e = Account.where(kind: params[:kind]).destroy_all
    render json: [a, b, c, d, e]
  end

  def other_options
    # Options that are not SQL fragments (limit, offset, include, page) and
    # the same option names on objects that are not models.
    # ok: ruby-rails-sql-injection
    a = Account.all(:limit => params[:limit], :offset => params[:offset])
    # ok: ruby-rails-sql-injection
    b = Account.find(params[:id], :include => :invoices)
    # ok: ruby-rails-sql-injection
    c = report_client.all(:order => params[:sort])
    # ok: ruby-rails-sql-injection
    d = Account.all(:order => SORTS.fetch(params[:sort], "login ASC"))
    # ok: ruby-rails-sql-injection
    e = Mailer.deliver(:from => params[:from], :subject => "Welcome")
    render json: [a, b, c, d, e]
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class RailsSqlInjectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-rails-sql-injection
    User.where("name = '#{@loaded}'")
  end

  def record_set_by_filter
    # ok: ruby-rails-sql-injection
    User.where("name = '#{@record.name}'")
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def sink_in_service_object
    RailsSqlInjectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    RailsSqlInjectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    RailsSqlInjectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def requested_value
    params[:value]
  end

  def same_value(value)
    value
  end

  def fixed_value(_value)
    "fixed"
  end

  def numeric_value(value)
    value.to_i
  end
end

class RailsSqlInjectionFlowService
  def self.run(v)
    # ruleid: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def self.run_checked(v)
    # ok: ruby-rails-sql-injection
    User.where("name = '#{v}'")
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-rails-sql-injection
    User.where("name = '#{@value}'")
  end
end

# Request values that only choose among SQL fragments the application wrote.
class SqlAllowlistFlowController < ApplicationController
  def report
    @report = SqlAllowlistFlowReport.new(TimeEntry.all, params[:criteria])
  end

  def raw_report
    @report = SqlAllowlistFlowReport.new(TimeEntry.all, params[:criteria]).unchecked(params[:group])
  end
end

class SqlAllowlistFlowReport
  def initialize(scope, criteria)
    @scope = scope
    @criteria = criteria || []
    @criteria = @criteria.select { |c| available_criteria.has_key? c }
    run
  end

  def available_criteria
    @available_criteria ||= { "project" => { sql: "time_entries.project_id" } }
  end

  def run
    # ok: ruby-rails-sql-injection
    @scope.group(@criteria.collect { |c| @available_criteria[c][:sql] }).sum(:hours)
  end

  def unchecked(column)
    # ruleid: ruby-rails-sql-injection
    @scope.group(column).sum(:hours)
  end
end

# Arel predicates bind the value they are given.
class SqlArelFlowController < ApplicationController
  def show
    @tags = SqlArelFlowTag.matching_name(params[:tags])
    @raw = SqlArelFlowTag.matching_raw(params[:tags])
  end
end

class SqlArelFlowTag < ApplicationRecord
  def self.matching_name(names)
    names = Array(names).map { |name| name.downcase }
    if names.size == 1
      # ok: ruby-rails-sql-injection
      where(arel_table[:name].lower.eq(names.first))
    else
      # ok: ruby-rails-sql-injection
      where(arel_table[:name].lower.in(names))
    end
  end

  def self.matching_raw(names)
    # ruleid: ruby-rails-sql-injection
    where("lower(name) = '#{names}'")
  end
end

# A relation built from records that a request value selected is not SQL text.
class SqlRelationFlowController < ApplicationController
  def index
    articles = Article.where(user_id: params[:user_id]).to_a
    @notes = notes_for(articles)
    @raw = notes_ordered(params[:order])
  end

  private

  def notes_for(articles)
    users = articles.filter_map(&:user).uniq(&:id)
    ranked = Note.where(noteable_id: users.map(&:id)).select(:id, "ROW_NUMBER() OVER (ORDER BY id DESC) AS rn")
    # ok: ruby-rails-sql-injection
    Note.from(ranked, :notes).where("rn <= ?", 3)
  end

  def notes_ordered(order)
    # ruleid: ruby-rails-sql-injection
    Note.order(order)
  end
end

class SqlRelationChainController < ApplicationController
  def index
    # ruleid: ruby-rails-sql-injection
    @result = User.from(params[:from]).where(admin: false)
  end
end

# A request value passed to a scope: the analysis does not follow the call
# into the lambda that `scope` registers (engine limit), while it follows the
# same call into a class method.
class SqlScopeAuditVersion < ApplicationRecord
  scope :sql_scope_with_role, lambda { |filter|
    # todoruleid: ruby-rails-sql-injection
    where(Arel.sql("object_changes LIKE '%roles: #{filter}%'"))
  }

  def self.sql_scope_with_state(state)
    # ruleid: ruby-rails-sql-injection
    where("state = '#{state}'")
  end

  def self.sql_scope_with_bound_state(state)
    # ok: ruby-rails-sql-injection
    where("state = ?", state)
  end
end

class SqlScopeAuditsController < ApplicationController
  def index
    @by_role = SqlScopeAuditVersion.sql_scope_with_role(params[:role])
    @by_state = SqlScopeAuditVersion.sql_scope_with_state(params[:state])
    @bound = SqlScopeAuditVersion.sql_scope_with_bound_state(params[:state])
  end
end

# The query is counted or tested for emptiness: the number is clean, the
# condition it was built with is not.
class SqlCountedReportsController < ApplicationController
  def index
    # ruleid: ruby-rails-sql-injection
    @total = Report.where("owner = '#{params[:owner]}'").count
    # ruleid: ruby-rails-sql-injection
    @any = Report.where("owner = '#{params[:owner]}'").any?
    # ok: ruby-rails-sql-injection
    @mine = Report.where("owner_id = #{params[:owner_id].to_i}").count
    # ok: ruby-rails-sql-injection
    @named = Report.where("owner = ?", params[:owner]).count
  end
end

# A date range parsed from the request and merged into hash conditions: Rails
# binds the values. The same range written into the SQL text is injectable.
class SqlLabelReportsController < ApplicationController
  def resolved
    filter = { name: 'conversation_resolved' }
    filter[:created_at] = DateTime.strptime(params[:since], '%s')...DateTime.strptime(params[:until], '%s')
    # ok: ruby-rails-sql-injection
    @counts = ReportingEvent.where(filter.merge(taggings: { context: 'labels' })).group('tags.name').count
  end

  def by_owner
    filter = { owner: params[:owner] }
    # ok: ruby-rails-sql-injection
    @counts = ReportingEvent.where(filter.merge(kind: 'label')).group('tags.name').count
  end

  def since
    # ruleid: ruby-rails-sql-injection
    @counts = ReportingEvent.where("created_at > '#{params[:since]}'").group('tags.name').count
  end
end

# GraphQL-Ruby: the arguments of a resolver come from the client's query.
module Resolvers
  class SqlReportSearch < BaseResolver
    def resolve(term:, limit: 20)
      # ruleid: ruby-rails-sql-injection
      Report.where("title LIKE '%#{term}%'")
    end
  end

  class SqlReportSearchBound < BaseResolver
    def resolve(term:)
      # ok: ruby-rails-sql-injection
      Report.where("title LIKE ?", "%#{term}%")
    end
  end
end

class SqlReportQuery
  def resolve(term:)
    # ok: ruby-rails-sql-injection
    Report.where("title LIKE '%#{term}%'")
  end
end

# A value read back from a Hash built with a request value is that value;
# the Hash itself, handed to where(), is bound by Rails. The rule treats a
# Hash literal and permitted parameters as clean, which keeps where(hash)
# quiet and misses the values read back from them (todoruleid below).
class SqlOptionsHashController < ApplicationController
  def literal
    opts = { name: params[:name], kind: "user" }
    # todoruleid: ruby-rails-sql-injection
    User.where("name = '#{opts[:name]}'")
    # ok: ruby-rails-sql-injection
    User.where("kind = '#{opts[:kind]}'")
    # ok: ruby-rails-sql-injection
    User.where(opts)
  end

  def permitted
    filters = params.permit(:name, :kind)
    # todoruleid: ruby-rails-sql-injection
    User.where("name = '#{filters[:name]}'")
    # ok: ruby-rails-sql-injection
    User.where(filters)
    # ok: ruby-rails-sql-injection
    User.where(params.permit(:name).to_h)
  end

  def hash_options
    search_users({ name: params[:name] })
  end

  # Keyword arguments collected into an options Hash are not followed by the
  # engine (Opengrep 2.2.0): only an explicit Hash is.
  def keyword_options
    search_users_kw(name: params[:name])
  end

  private

  def search_users(opts)
    # todoruleid: ruby-rails-sql-injection
    User.where("name LIKE '%#{opts[:name]}%'")
  end

  def search_users_kw(opts)
    # todoruleid: ruby-rails-sql-injection
    User.where("name LIKE '%#{opts[:name]}%'")
  end
end

# A parameter overwritten with a checked value holds that value afterwards.
class SqlSortRewriteController < ApplicationController
  SORTABLE_COLUMNS = %w[name created_at].freeze

  def index
    params[:sort_by] = sanitize_sort_column(params[:sort_by])
    # ok: ruby-rails-sql-injection
    Host.order("#{params[:sort_by]} ASC")
    # ruleid: ruby-rails-sql-injection
    Host.order("#{params[:direction]} ASC")
  end

  def search
    params[:q] = params[:q].strip
    # ruleid: ruby-rails-sql-injection
    Host.where("name = '#{params[:q]}'")
  end

  private

  def sanitize_sort_column(column)
    SORTABLE_COLUMNS.include?(column) ? column : "name"
  end
end

# Hash conditions whose key is an interpolated column name bind their value.
class SqlInterpolatedKeyController < ApplicationController
  def index
    # ok: ruby-rails-sql-injection
    Subscription.where("#{Subscription.table_name}.name" => params[:name])
    # ruleid: ruby-rails-sql-injection
    Subscription.where("#{Subscription.table_name}.name = '#{params[:name]}'")
  end
end

# SQL generated by ActiveRecord from a relation.
class SqlGeneratedRelationController < ApplicationController
  def latest
    reaction_sql = Reaction.where("user_name = ?", params[:name]).select("MAX(reactions.id)").to_sql
    # ok: ruby-rails-sql-injection
    ApplicationRecord.connection.select_rows("SELECT (#{reaction_sql})")
    # ruleid: ruby-rails-sql-injection
    ApplicationRecord.connection.select_rows("SELECT #{params[:column]} FROM reactions")
  end
end

# A digest unpacked into a number holds no request text.
class SqlAdvisoryLockController < ApplicationController
  def lock
    key = Digest::SHA256.digest("survey:#{params[:survey_id]}").unpack1("q>")
    # ok: ruby-rails-sql-injection
    Survey.connection.execute("SELECT pg_advisory_xact_lock(#{key})")
    # ruleid: ruby-rails-sql-injection
    Survey.connection.execute("SELECT pg_advisory_xact_lock(#{params[:survey_id]})")
  end
end

# Sidekiq::Web and its extensions, StimulusReflex reflexes.
module UniqueJobsWebExtension
  def self.registered(app)
    app.get "/locks" do
      # ruleid: ruby-rails-sql-injection
      Lock.where("digest LIKE '#{params[:filter]}%'")
    end

    app.get("/locks/:digest") do
      # ruleid: ruby-rails-sql-injection
      Lock.where("digest = '#{route_params[:digest]}'")
      # ok: ruby-rails-sql-injection
      Lock.where(digest: route_params[:digest])
    end
  end
end

class QueuesWebApplication
  extend Sidekiq::WebRouter

  get "/queues/:name" do
    count = url_params("count")
    # ruleid: ruby-rails-sql-injection
    Job.order("#{count} DESC")
    # ok: ruby-rails-sql-injection
    Job.limit(count.to_i)
  end
end

class TaskReflex < ApplicationReflex
  def sort
    # ruleid: ruby-rails-sql-injection
    Task.order("#{element.dataset[:column]} ASC")
    # ruleid: ruby-rails-sql-injection
    Task.where("title LIKE '%#{params[:q]}%'")
    # ok: ruby-rails-sql-injection
    Task.where(id: element.dataset[:id])
  end
end

class LocalElementBuilder
  def build(element)
    # ok: ruby-rails-sql-injection
    Task.where("kind = '#{element}'")
  end
end
