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
