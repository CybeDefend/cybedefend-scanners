# Annotated test file for ruby-path-traversal. Deliberately vulnerable: do not run.
require "fileutils"

class DownloadsController < ApplicationController
  BASE_DIR = Rails.root.join("public", "downloads")

  def send_file_direct
    # ruleid: ruby-path-traversal
    send_file params[:path]
  end

  def send_file_joined
    path = Rails.root.join("public", "downloads", params[:name])
    # ruleid: ruby-path-traversal
    send_file(path, disposition: "attachment")
  end

  def file_read_interpolated
    # ruleid: ruby-path-traversal
    content = File.read("/var/app/reports/#{params[:report]}.csv")
    render plain: content
  end

  def file_open_join
    # ruleid: ruby-path-traversal
    File.open(File.join("uploads", cookies[:file]), "rb") { |f| f.read }
  end

  def file_write
    # ruleid: ruby-path-traversal
    File.write("tmp/#{params[:filename]}", request.raw_post)
  end

  def io_readlines
    # ruleid: ruby-path-traversal
    IO.readlines(params[:log])
  end

  def delete_file
    # ruleid: ruby-path-traversal
    FileUtils.rm_rf(File.join("tmp", params[:dir]))
  end

  def copy_destination
    # ruleid: ruby-path-traversal
    FileUtils.cp("template.txt", "exports/#{params[:target]}")
  end

  def glob
    # ruleid: ruby-path-traversal
    Dir.glob("#{params[:folder]}/*.pdf")
  end

  def pathname_read
    # ruleid: ruby-path-traversal
    Pathname.new(params[:file]).read
  end

  def original_filename_from_upload
    upload = params[:attachment]
    # ruleid: ruby-path-traversal
    File.open(Rails.root.join("storage", upload.original_filename), "wb") { |f| f.write(upload.read) }
  end

  def record_method_with_request_option
    tbnail = @attachment.thumbnail(size: params[:size])
    # ok: ruby-path-traversal
    send_file(tbnail, disposition: "inline")
  end

  def ivar_directory_join
    # ruleid: ruby-path-traversal
    File.read(@base_dir.join(params[:file]))
  end

  def store_lookup_with_options
    store = BackupStore.create
    backup = store.file(params.fetch(:id), include_download_source: true)
    # ok: ruby-path-traversal
    send_file backup.source
  end

  def helper_result
    # ok: ruby-path-traversal
    send_file resolve_download(params[:name])
  end

  # The helper is followed: it returns the path of a stored record.
  def resolve_download(name)
    Download.find_by!(name: name).path
  end

  def existence_is_not_validation
    if File.exist?(params[:path])
      # ruleid: ruby-path-traversal
      send_file params[:path]
    end
  end

  def basename_only
    # ok: ruby-path-traversal
    send_file BASE_DIR.join(File.basename(params[:name]))
  end

  def uploaded_tempfile
    # ok: ruby-path-traversal
    File.read(params[:attachment].path)
  end

  def numeric_id
    # ok: ruby-path-traversal
    File.read("reports/#{params[:id].to_i}.csv")
  end

  def record_lookup
    doc = Document.find(params[:id])
    # ok: ruby-path-traversal
    send_file doc.storage_path
  end

  def allowlisted
    name = %w[terms.pdf privacy.pdf].include?(params[:doc]) ? params[:doc] : "terms.pdf"
    # ok: ruby-path-traversal
    send_file BASE_DIR.join(name)
  end

  def constant_path
    # ok: ruby-path-traversal
    File.read(Rails.root.join("config", "settings.yml"))
  end

  def written_content_is_not_the_path
    # ok: ruby-path-traversal
    File.write(Rails.root.join("tmp", "last_request.txt"), params[:body])
  end

  def containment_checked
    path = File.expand_path("public/assets/#{params[:path]}")
    raise ActionController::RoutingError, "Not Found" unless path.start_with?(Rails.root.join("public/assets").to_s)
    # ok: ruby-path-traversal
    send_file(path)
  end

  def expanded_but_not_checked
    path = File.expand_path("public/assets/#{params[:path]}")
    # ruleid: ruby-path-traversal
    send_file(path)
  end

  def copy_source_constant_destination_safe
    # ok: ruby-path-traversal
    FileUtils.cp("template.txt", "exports/report.txt")
  end
end

class FilesApp < Sinatra::Base
  get "/files/:name" do
    # ruleid: ruby-path-traversal
    send_file File.join(settings.public_folder, params[:name])
  end
end

# Adversarial cases (evasions and their safe twins).
class ExtraPathProbeController < ApplicationController
  ROOT = Rails.root.join("storage", "docs").to_s

  def a
    # ruleid: ruby-path-traversal
    send_file Rails.root.join("storage", "docs", params[:name])
  end

  def b
    # ruleid: ruby-path-traversal
    send_file "#{Rails.root}/storage/#{params[:name]}"
    # ruleid: ruby-path-traversal
    render plain: File.read(File.join(ROOT, params[:name]))
  end

  def pathname_chain
    # ruleid: ruby-path-traversal
    body = Rails.root.join("storage", params[:name]).read
    # ruleid: ruby-path-traversal
    lines = Pathname.new(ROOT).join(params[:name]).readlines
    render plain: body + lines.join
  end

  def send_data_read
    # ruleid: ruby-path-traversal
    send_data File.binread("/srv/exports/" + params[:file]), filename: "export.csv"
  end

  def delete_it
    # ruleid: ruby-path-traversal
    FileUtils.rm_f(File.join("tmp/cache", params[:key]))
    # ruleid: ruby-path-traversal
    File.delete("tmp/cache/#{cookies[:cache_key]}")
  end

  def weak_strip
    name = params[:name].gsub("../", "")
    # ruleid: ruby-path-traversal
    send_file File.join(ROOT, name)
  end

  def basename_ok
    # ok: ruby-path-traversal
    send_file File.join(ROOT, File.basename(params[:name]))
    # ok: ruby-path-traversal
    send_file Rails.root.join("storage", Pathname.new(params[:name]).basename)
  end

  def contain_ok
    path = File.expand_path(params[:name], ROOT)
    return head(:forbidden) unless path.start_with?(ROOT + "/")
    # ok: ruby-path-traversal
    send_file path
  end

  def contain_ok2
    path = File.realpath(File.join(ROOT, params[:name]))
    raise ActionController::RoutingError, "nope" unless path.start_with?(ROOT)
    # ok: ruby-path-traversal
    send_file path
  end

  def contain_ok3
    path = Pathname.new(ROOT).join(params[:name]).cleanpath
    if path.to_s.start_with?(ROOT)
      # ok: ruby-path-traversal
      send_file path
    else
      head :forbidden
    end
  end

  def id_ok
    # ok: ruby-path-traversal
    send_file Rails.root.join("storage", "#{params[:id].to_i}.pdf")
    doc = Document.find(params[:id])
    # ok: ruby-path-traversal
    send_file doc.file_path
  end

  def tempfile_ok
    # ok: ruby-path-traversal
    data = File.read(params[:doc].path)
    # ok: ruby-path-traversal
    data2 = File.read(params[:doc].tempfile.path)
    # ok: ruby-path-traversal
    data3 = params[:doc].read
    render plain: data + data2 + data3
  end

  def allow_ok
    name = %w[terms privacy].include?(params[:page]) ? params[:page] : "terms"
    # ok: ruby-path-traversal
    render plain: File.read(Rails.root.join("legal", "#{name}.md"))
  end

  def regex_ok
    # The check is on params[:name] itself, not on a variable.
    return head(:bad_request) unless params[:name].match?(/\A[\w-]+\.pdf\z/)
    # ok: ruby-path-traversal
    send_file File.join(ROOT, params[:name])
  end

  def regex_operator_ok
    raise ActionController::BadRequest if params[:name] !~ /\A[a-z0-9_]+\z/
    # ok: ruby-path-traversal
    send_file File.join(ROOT, "#{params[:name]}.pdf")
  end

  def regex_other_key
    # The validated key is :name: :dir is still request text.
    return head(:bad_request) unless params[:name].match?(/\A[\w-]+\.pdf\z/)
    # ruleid: ruby-path-traversal
    send_file File.join(ROOT, params[:dir], params[:name])
  end

  def regex_unanchored
    # A regex that is not anchored at both ends, or that allows any character, validates nothing.
    return head(:bad_request) unless params[:name].match?(/\.pdf\z/)
    # ruleid: ruby-path-traversal
    send_file File.join(ROOT, params[:name])
  end

  def regex_wildcard
    return head(:bad_request) unless params[:name] =~ /\A.*\.pdf\z/
    # ruleid: ruby-path-traversal
    send_file File.join(ROOT, params[:name])
  end

  def regex_var_ok
    name = params[:name]
    return head(:bad_request) unless name.match?(/\A[\w-]+\.pdf\z/)
    # ok: ruby-path-traversal
    send_file File.join(ROOT, name)
  end

  def regex_wildcard
    name = params[:name]
    return head(:bad_request) unless name.match?(/\A.+\.pdf\z/)
    # ruleid: ruby-path-traversal
    send_file File.join(ROOT, name)
  end
end

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class PathTraversalFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-path-traversal
    send_file @loaded
  end

  def record_set_by_filter
    # ok: ruby-path-traversal
    send_file @record.name
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-path-traversal
    send_file v
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-path-traversal
    send_file v
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-path-traversal
    send_file v
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-path-traversal
    send_file v
  end

  def sink_in_service_object
    PathTraversalFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    PathTraversalFlowService.run(params[:value])
  end

  def number_given_to_class_method
    PathTraversalFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-path-traversal
    send_file v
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

class PathTraversalFlowService
  def self.run(v)
    # ruleid: ruby-path-traversal
    send_file v
  end

  def self.run_checked(v)
    # ok: ruby-path-traversal
    send_file v
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-path-traversal
    send_file @value
  end
end

# A page cache keyed by the requested path: Rack keeps the ".." segments.
class PathStaticCacheCommand
  attr_accessor :request, :document_root

  def cache_page(data)
    path = File.join(document_root, request.path_info.sub(/\.html$/, '') + '.html')
    # ruleid: ruby-path-traversal
    File.open(path, 'wb') { |f| f.write(data) }
  end

  def cache_page_checked(data)
    path = File.join(document_root, File.basename(request.path_info) + '.html')
    # ok: ruby-path-traversal
    File.open(path, 'wb') { |f| f.write(data) }
  end
end
