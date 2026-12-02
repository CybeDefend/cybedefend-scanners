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
